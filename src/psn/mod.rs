pub mod client;
pub mod parser;

use crate::model::{
    DecisionAction, DecisionRequest, DecisionResponse, Lang, ResponseSource, RiskLevel,
    SessionGrant,
};
use crate::psn::parser::{parse_psn_reply, PsnCommand};
use crate::sanitizer::{chunk_psn_detail, format_psn_prompt, sanitize_for_psn, PSN_MAX_CHARS};
use crate::store::{ResolveOutcome, Store};
use async_trait::async_trait;
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{broadcast, watch, Notify};
use tokio::time::Instant;
use tracing::{debug, warn};
use uuid::Uuid;

pub type PsnResult<T> = std::result::Result<T, PsnError>;

const MAX_SEEN_IDS: usize = 1024;
const TOKEN_WARNING_DAYS_THRESHOLD: i64 = 5;
const CLOCK_SKEW_GRACE_MS: i64 = 2_000;

#[derive(Debug, thiserror::Error)]
pub enum PsnError {
    #[error("PSN rate limited; retry after {0:?}")]
    RateLimited(Duration),
    #[error("PSN authentication expired or rejected")]
    AuthExpired,
    #[error("PSN HTTP error: {0}")]
    Http(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsnMessage {
    pub id: String,
    pub sender_online_id: String,
    pub body: String,
    pub created_at_ms: i64,
}

/// Persisted OAuth token state (`access_expires_at` and `refresh_expires_at` are UTC epoch seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsnTokenState {
    pub access_token: String,
    pub refresh_token: String,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
}

impl PsnTokenState {
    pub fn from_oauth_response(
        access_token: String,
        refresh_token: String,
        expires_in_secs: i64,
        refresh_expires_in_secs: i64,
        now_secs: i64,
    ) -> Self {
        Self {
            access_token,
            refresh_token,
            access_expires_at: now_secs.saturating_add(expires_in_secs),
            refresh_expires_at: now_secs.saturating_add(refresh_expires_in_secs),
        }
    }

    pub fn is_access_expired(&self, now_secs: i64) -> bool {
        self.access_expires_at <= now_secs.saturating_add(60)
    }

    pub fn days_until_refresh_expiry(&self, now_secs: i64) -> i64 {
        self.refresh_expires_at
            .saturating_sub(now_secs)
            .div_euclid(86_400)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsnGroupSummary {
    pub group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    pub member_online_ids: Vec<String>,
}

#[async_trait]
pub trait PsnTransport: Send + Sync {
    async fn is_user_online_on_playstation(
        &self,
        online_id: &str,
        allowed_platforms: &[String],
    ) -> PsnResult<bool>;

    async fn send_group_message(&self, group_id: &str, body: &str) -> PsnResult<()>;

    async fn get_group_messages(&self, group_id: &str, limit: usize) -> PsnResult<Vec<PsnMessage>>;

    fn refresh_token_days_remaining(&self) -> Option<i64>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PsnHealth {
    Healthy,
    Disabled,
    Cooldown { until_ms: i64 },
    AuthExpired,
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsnBridgeEvent {
    Resolved {
        request_id: String,
        response: DecisionResponse,
    },
    HandoffPhone {
        request_id: String,
        short_id: u32,
    },
    HealthChanged(PsnHealth),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsnPollConfig {
    pub fast_min: Duration,
    pub fast_max: Duration,
    pub fast_window: Duration,
    pub slow_min: Duration,
    pub slow_max: Duration,
    pub default_cooldown: Duration,
    pub fetch_limit: usize,
}

impl Default for PsnPollConfig {
    fn default() -> Self {
        Self {
            fast_min: Duration::from_secs(4),
            fast_max: Duration::from_secs(7),
            fast_window: Duration::from_secs(120),
            slow_min: Duration::from_secs(12),
            slow_max: Duration::from_secs(15),
            default_cooldown: Duration::from_secs(60),
            fetch_limit: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsnBridgeConfig {
    pub group_id: String,
    pub main_online_id: String,
    pub bot_online_id: Option<String>,
    pub platforms: Vec<String>,
    pub lang: Lang,
    pub poll: PsnPollConfig,
}

struct SeenMessageTracker {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl SeenMessageTracker {
    fn new() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn insert_if_new(&mut self, id: String) -> bool {
        if !self.set.insert(id.clone()) {
            return false;
        }
        self.order.push_back(id);
        while self.order.len() > MAX_SEEN_IDS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        true
    }
}

pub struct PsnBridge {
    transport: Arc<dyn PsnTransport>,
    store: Arc<Store>,
    config: PsnBridgeConfig,
    health: RwLock<PsnHealth>,
    wake_notify: Notify,
    seen: Mutex<SeenMessageTracker>,
    watermark_ms: AtomicI64,
    detail_cursors: Mutex<HashMap<String, usize>>,
    event_tx: broadcast::Sender<PsnBridgeEvent>,
}

impl PsnBridge {
    pub fn new(
        transport: Arc<dyn PsnTransport>,
        store: Arc<Store>,
        config: PsnBridgeConfig,
    ) -> Self {
        let (event_tx, _) = broadcast::channel(128);
        let watermark = now_ms().saturating_sub(CLOCK_SKEW_GRACE_MS);
        Self {
            transport,
            store,
            config,
            health: RwLock::new(PsnHealth::Healthy),
            wake_notify: Notify::new(),
            seen: Mutex::new(SeenMessageTracker::new()),
            watermark_ms: AtomicI64::new(watermark),
            detail_cursors: Mutex::new(HashMap::new()),
            event_tx,
        }
    }

    pub fn with_watermark_ms(self, watermark_ms: i64) -> Self {
        self.watermark_ms.store(watermark_ms, Ordering::SeqCst);
        self
    }

    pub fn seed_seen_ids<I: IntoIterator<Item = String>>(&self, ids: I) {
        if let Ok(mut tracker) = self.seen.lock() {
            for id in ids {
                tracker.insert_if_new(id);
            }
        }
    }

    pub fn health(&self) -> PsnHealth {
        self.health
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| PsnHealth::Error {
                message: "health lock poisoned".to_string(),
            })
    }

    fn reset_cooldown_if_matching(&self, expected_until_ms: i64) {
        let changed = match self.health.write() {
            Ok(mut guard) => {
                if *guard
                    == (PsnHealth::Cooldown {
                        until_ms: expected_until_ms,
                    })
                {
                    *guard = PsnHealth::Healthy;
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };

        if changed {
            let _ = self
                .event_tx
                .send(PsnBridgeEvent::HealthChanged(PsnHealth::Healthy));
            self.wake_notify.notify_one();
        }
    }

    pub fn set_health(&self, next: PsnHealth) {
        let changed = match self.health.write() {
            Ok(mut guard) => {
                if *guard != next {
                    *guard = next.clone();
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };

        if changed {
            let _ = self
                .event_tx
                .send(PsnBridgeEvent::HealthChanged(next.clone()));
            if matches!(next, PsnHealth::Healthy) {
                self.wake_notify.notify_one();
            }
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<PsnBridgeEvent> {
        self.event_tx.subscribe()
    }

    pub fn notify_new_decision(&self) {
        self.wake_notify.notify_one();
    }

    pub fn notify_queue_changed(&self) {
        self.wake_notify.notify_one();
    }

    pub fn refresh_token_days_remaining(&self) -> Option<i64> {
        self.transport.refresh_token_days_remaining()
    }

    pub fn needs_token_renewal_warning(&self) -> Option<i64> {
        let days = self.transport.refresh_token_days_remaining()?;
        (days <= TOKEN_WARNING_DAYS_THRESHOLD).then_some(days)
    }

    pub async fn is_main_user_online(&self) -> PsnResult<bool> {
        let res = self
            .transport
            .is_user_online_on_playstation(&self.config.main_online_id, &self.config.platforms)
            .await;
        self.record_transport_outcome(&res);
        res
    }

    pub async fn send_decision_prompt(&self, req: &DecisionRequest) -> PsnResult<()> {
        let prompt = format_psn_prompt(req, self.config.lang);
        let res = self
            .transport
            .send_group_message(&self.config.group_id, &prompt)
            .await;
        self.record_transport_outcome(&res);
        if res.is_ok() {
            self.notify_new_decision();
        }
        res
    }

    pub async fn send_resolution_sync(
        &self,
        req: &DecisionRequest,
        source: ResponseSource,
    ) -> PsnResult<()> {
        let source_label = match (self.config.lang, source) {
            (Lang::En, ResponseSource::Iphone) => "mobile",
            (Lang::En, ResponseSource::MacCli) => "Mac",
            (Lang::En, ResponseSource::PlayStation) => "PlayStation",
            (Lang::En, ResponseSource::SessionGrant) => "session grant",
            (Lang::En, ResponseSource::Timeout) => "timeout",
            (Lang::Id, ResponseSource::Iphone) => "HP",
            (Lang::Id, ResponseSource::MacCli) => "Mac",
            (Lang::Id, ResponseSource::PlayStation) => "PlayStation",
            (Lang::Id, ResponseSource::SessionGrant) => "izin sesi",
            (Lang::Id, ResponseSource::Timeout) => "timeout",
        };
        let msg = match self.config.lang {
            Lang::En => format!("[OK #{} resolved via {}]", req.short_id, source_label),
            Lang::Id => format!("[OK #{} selesai via {}]", req.short_id, source_label),
        };
        let res = self
            .transport
            .send_group_message(&self.config.group_id, &msg)
            .await;
        self.record_transport_outcome(&res);
        self.cleanup_detail_cursor(&req.id);
        self.notify_queue_changed();
        res
    }

    /// Executes a single poll iteration against PSN and processes any new replies.
    pub async fn poll_once(&self) -> PsnResult<usize> {
        let messages = self
            .transport
            .get_group_messages(&self.config.group_id, self.config.poll.fetch_limit)
            .await;

        let messages = match messages {
            Ok(msgs) => {
                if matches!(self.health(), PsnHealth::Error { .. }) {
                    self.set_health(PsnHealth::Healthy);
                }
                msgs
            }
            Err(err) => {
                self.handle_transport_error(&err);
                return Err(err);
            }
        };

        let watermark = self.watermark_ms.load(Ordering::SeqCst);
        let mut processed = 0usize;

        for msg in messages {
            if !self.mark_seen_if_new(&msg.id) {
                continue;
            }
            if self.is_bot_sender(&msg.sender_online_id) {
                continue;
            }
            if !self.is_authorized_sender(&msg.sender_online_id) {
                continue;
            }
            if msg.created_at_ms < watermark {
                continue;
            }

            let Some(cmd) = parse_psn_reply(&msg.body) else {
                continue;
            };

            self.handle_command(cmd).await;
            processed += 1;
        }

        Ok(processed)
    }

    /// Zero-Idle Smart Polling loop:
    /// - Performs 0 requests when `PENDING == 0` (sleeps on `Notify`).
    /// - Polls with randomized jitter (`fast_min..=fast_max`) for `fast_window` (default 2m),
    ///   then backs off to `slow_min..=slow_max` (default 12–15s).
    /// - Immediately stops polling when resolved externally and `PENDING == 0`.
    /// - Transitions cleanly into `Cooldown` / `AuthExpired` / `Error` without panicking or exiting.
    pub async fn run_polling_loop(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut active_since: Option<Instant> = None;
        let mut next_poll_deadline: Option<Instant> = None;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            match self.health() {
                PsnHealth::Disabled | PsnHealth::AuthExpired => {
                    active_since = None;
                    next_poll_deadline = None;
                    tokio::select! {
                        _ = self.wake_notify.notified() => {}
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }
                    continue;
                }
                PsnHealth::Cooldown { until_ms } => {
                    active_since = None;
                    next_poll_deadline = None;
                    let remaining_ms = until_ms.saturating_sub(now_ms());
                    if remaining_ms > 0 {
                        let sleep_dur = Duration::from_millis(remaining_ms as u64);
                        tokio::select! {
                            _ = tokio::time::sleep(sleep_dur) => {
                                self.reset_cooldown_if_matching(until_ms);
                            }
                            res = shutdown_rx.changed() => {
                                if res.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    } else {
                        self.reset_cooldown_if_matching(until_ms);
                    }
                    continue;
                }
                PsnHealth::Healthy | PsnHealth::Error { .. } => {}
            }

            let pending_empty = match self.store.list_pending() {
                Ok(list) => list.is_empty(),
                Err(err) => {
                    warn!("PsnBridge failed to list pending decisions: {err}");
                    true
                }
            };

            if pending_empty {
                active_since = None;
                next_poll_deadline = None;
                tokio::select! {
                    _ = self.wake_notify.notified() => {}
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                continue;
            }

            let started = *active_since.get_or_insert_with(Instant::now);
            let deadline = *next_poll_deadline
                .get_or_insert_with(|| Instant::now() + self.compute_poll_delay(started.elapsed()));

            let ready_to_poll = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => true,
                _ = self.wake_notify.notified() => false,
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    false
                }
            };

            if !ready_to_poll {
                // Re-evaluate queue state immediately without starving the existing deadline.
                continue;
            }

            next_poll_deadline = None;

            // Double-check queue before hitting PSN so external resolution suppresses the poll.
            let still_pending = self
                .store
                .list_pending()
                .map(|list| !list.is_empty())
                .unwrap_or(false);
            if !still_pending {
                active_since = None;
                continue;
            }

            match self.poll_once().await {
                Ok(count) => {
                    if count > 0 {
                        debug!("PsnBridge processed {count} command(s)");
                    }
                }
                Err(err) => {
                    warn!("PsnBridge poll failed (continuing safely): {err}");
                }
            }
        }
    }

    fn compute_poll_delay(&self, active_elapsed: Duration) -> Duration {
        let (min_d, max_d) = if active_elapsed < self.config.poll.fast_window {
            (self.config.poll.fast_min, self.config.poll.fast_max)
        } else {
            (self.config.poll.slow_min, self.config.poll.slow_max)
        };
        let min_ms = min_d.as_millis() as u64;
        let max_ms = (max_d.as_millis() as u64).max(min_ms);
        if min_ms == max_ms {
            Duration::from_millis(min_ms)
        } else {
            let jitter_ms = rand::rng().random_range(min_ms..=max_ms);
            Duration::from_millis(jitter_ms)
        }
    }

    fn mark_seen_if_new(&self, id: &str) -> bool {
        match self.seen.lock() {
            Ok(mut tracker) => tracker.insert_if_new(id.to_string()),
            Err(_) => true,
        }
    }

    fn is_bot_sender(&self, sender: &str) -> bool {
        self.config
            .bot_online_id
            .as_deref()
            .is_some_and(|bot| !bot.is_empty() && bot.eq_ignore_ascii_case(sender.trim()))
    }

    fn is_authorized_sender(&self, sender: &str) -> bool {
        let expected = self.config.main_online_id.trim();
        if expected.is_empty() {
            return false;
        }
        sender.trim().eq_ignore_ascii_case(expected)
    }

    fn record_transport_outcome<T>(&self, res: &PsnResult<T>) {
        match res {
            Ok(_) => {
                if matches!(self.health(), PsnHealth::Error { .. }) {
                    self.set_health(PsnHealth::Healthy);
                }
            }
            Err(err) => self.handle_transport_error(err),
        }
    }

    fn handle_transport_error(&self, err: &PsnError) {
        match err {
            PsnError::RateLimited(retry_after) => {
                let dur = if retry_after.is_zero() {
                    self.config.poll.default_cooldown
                } else {
                    *retry_after
                };
                let until_ms = now_ms().saturating_add(dur.as_millis() as i64);
                self.set_health(PsnHealth::Cooldown { until_ms });
            }
            PsnError::AuthExpired => {
                self.set_health(PsnHealth::AuthExpired);
            }
            PsnError::Http(msg) => {
                self.set_health(PsnHealth::Error {
                    message: msg.clone(),
                });
            }
        }
    }

    async fn handle_command(&self, cmd: PsnCommand) {
        let pending = match self.store.list_pending() {
            Ok(list) => list,
            Err(err) => {
                warn!("PsnBridge failed to list pending decisions during command: {err}");
                return;
            }
        };

        if matches!(cmd, PsnCommand::Status) {
            let status_msg = format_status_message(&pending, self.config.lang);
            let _ = self.send_reply(&status_msg).await;
            return;
        }

        let target_short_id = match &cmd {
            PsnCommand::Allow { target, .. }
            | PsnCommand::AllowSession { target }
            | PsnCommand::Deny { target }
            | PsnCommand::Option { target, .. }
            | PsnCommand::Detail { target }
            | PsnCommand::HandoffPhone { target } => *target,
            PsnCommand::Status => None,
        };

        let target_req = match target_short_id {
            Some(short_id) => pending.iter().find(|r| r.short_id == short_id),
            None => pending.first(),
        };

        let Some(req) = target_req else {
            return;
        };

        match cmd {
            PsnCommand::Allow { force_high, .. } => {
                if req.risk == RiskLevel::High && !force_high {
                    let warning = match self.config.lang {
                        Lang::En => format!(
                            "[! HIGH RISK] #{} requires 'y!' to confirm or review diff on mobile",
                            req.short_id
                        ),
                        Lang::Id => format!(
                            "[! HIGH RISK] #{} butuh 'y!' untuk konfirmasi atau cek diff di HP",
                            req.short_id
                        ),
                    };
                    let _ = self.send_reply(&warning).await;
                    return;
                }

                let resp = DecisionResponse {
                    request_id: req.id.clone(),
                    action: DecisionAction::Allow,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::PlayStation,
                    resolved_at: now_ms(),
                };
                self.resolve_and_ack(req, resp, false).await;
            }
            PsnCommand::AllowSession { .. } => {
                if req.risk == RiskLevel::High {
                    let warning = match self.config.lang {
                        Lang::En => format!(
                            "[! HIGH RISK] #{} cannot use session allow. Reply 'y!' or check mobile",
                            req.short_id
                        ),
                        Lang::Id => format!(
                            "[! HIGH RISK] #{} tidak bisa izin sesi. Balas 'y!' atau cek di HP",
                            req.short_id
                        ),
                    };
                    let _ = self.send_reply(&warning).await;
                    return;
                }

                let resp = DecisionResponse {
                    request_id: req.id.clone(),
                    action: DecisionAction::AllowSession,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::PlayStation,
                    resolved_at: now_ms(),
                };
                self.resolve_and_ack(req, resp, true).await;
            }
            PsnCommand::Deny { .. } => {
                let resp = DecisionResponse {
                    request_id: req.id.clone(),
                    action: DecisionAction::Deny,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::PlayStation,
                    resolved_at: now_ms(),
                };
                self.resolve_and_ack(req, resp, false).await;
            }
            PsnCommand::Option { choice, .. } => {
                let selected_text = req
                    .options
                    .as_ref()
                    .and_then(|opts| opts.get((choice as usize).saturating_sub(1)))
                    .cloned();

                let Some(text) = selected_text else {
                    let msg = match self.config.lang {
                        Lang::En => {
                            format!("[#{}] Option {} is not available", req.short_id, choice)
                        }
                        Lang::Id => format!("[#{}] Opsi {} tidak tersedia", req.short_id, choice),
                    };
                    let _ = self.send_reply(&msg).await;
                    return;
                };

                let resp = DecisionResponse {
                    request_id: req.id.clone(),
                    action: DecisionAction::Answer,
                    selected_option: Some(choice),
                    text: Some(text),
                    source: ResponseSource::PlayStation,
                    resolved_at: now_ms(),
                };
                self.resolve_and_ack(req, resp, false).await;
            }
            PsnCommand::Detail { .. } => {
                let idx = self.next_detail_index(&req.id);
                if let Some(chunk) = chunk_psn_detail(&req.detail, idx, self.config.lang) {
                    self.set_detail_index(&req.id, idx + 1);
                    let _ = self.send_reply(&chunk).await;
                } else {
                    self.set_detail_index(&req.id, 0);
                    let msg = if idx == 0 {
                        match self.config.lang {
                            Lang::En => format!("[#{}] No additional detail", req.short_id),
                            Lang::Id => format!("[#{}] Tidak ada rincian tambahan", req.short_id),
                        }
                    } else {
                        match self.config.lang {
                            Lang::En => {
                                format!("[#{}] End of detail (reply d to repeat)", req.short_id)
                            }
                            Lang::Id => {
                                format!("[#{}] Akhir rincian (balas d untuk ulang)", req.short_id)
                            }
                        }
                    };
                    let _ = self.send_reply(&msg).await;
                }
            }
            PsnCommand::HandoffPhone { .. } => {
                let _ = self.event_tx.send(PsnBridgeEvent::HandoffPhone {
                    request_id: req.id.clone(),
                    short_id: req.short_id,
                });
                let msg = match self.config.lang {
                    Lang::En => format!("[#{}] Priority alert sent to mobile", req.short_id),
                    Lang::Id => format!("[#{}] Notifikasi prioritas dikirim ke HP", req.short_id),
                };
                let _ = self.send_reply(&msg).await;
            }
            PsnCommand::Status => {}
        }
    }

    async fn resolve_and_ack(
        &self,
        req: &DecisionRequest,
        mut resp: DecisionResponse,
        record_session_grant: bool,
    ) -> bool {
        let has_valid_scope = req
            .scope_pattern
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let allow_grant = record_session_grant && req.risk != RiskLevel::High && has_valid_scope;

        if resp.action == DecisionAction::AllowSession && !allow_grant {
            resp.action = DecisionAction::Allow;
        }

        match self.store.resolve_decision(&req.id, &resp) {
            Ok(ResolveOutcome::Resolved(_)) => {
                if allow_grant {
                    if let Some(tool_name) = req.tool_name.clone() {
                        let grant = SessionGrant {
                            id: Uuid::new_v4().to_string(),
                            agent: req.agent,
                            session_id: req.session_id.clone(),
                            tool_name,
                            scope_pattern: req.scope_pattern.clone(),
                            created_at: now_ms(),
                        };
                        if let Err(err) = self.store.add_session_grant(grant) {
                            warn!("PsnBridge failed to record session grant: {err}");
                        }
                    }
                }
                self.cleanup_detail_cursor(&req.id);
                let _ = self.event_tx.send(PsnBridgeEvent::Resolved {
                    request_id: req.id.clone(),
                    response: resp.clone(),
                });
                let ack = format_resolution_ack(req.short_id, &resp, self.config.lang);
                let _ = self.send_reply(&ack).await;
                self.notify_queue_changed();
                true
            }
            Ok(ResolveOutcome::AlreadyResolved | ResolveOutcome::NotFound) => false,
            Err(err) => {
                warn!("PsnBridge failed to resolve decision {}: {err}", req.id);
                false
            }
        }
    }

    async fn send_reply(&self, body: &str) -> PsnResult<()> {
        let res = self
            .transport
            .send_group_message(&self.config.group_id, body)
            .await;
        self.record_transport_outcome(&res);
        res
    }

    fn next_detail_index(&self, request_id: &str) -> usize {
        self.detail_cursors
            .lock()
            .ok()
            .and_then(|map| map.get(request_id).copied())
            .unwrap_or(0)
    }

    fn set_detail_index(&self, request_id: &str, idx: usize) {
        if let Ok(mut map) = self.detail_cursors.lock() {
            map.insert(request_id.to_string(), idx);
        }
    }

    fn cleanup_detail_cursor(&self, request_id: &str) {
        if let Ok(mut map) = self.detail_cursors.lock() {
            map.remove(request_id);
        }
    }
}

fn format_resolution_ack(short_id: u32, resp: &DecisionResponse, lang: Lang) -> String {
    match (lang, resp.action) {
        (Lang::En, DecisionAction::Allow) => format!("[OK #{short_id} Allowed]"),
        (Lang::En, DecisionAction::AllowSession) => format!("[OK #{short_id} Allowed (session)]"),
        (Lang::En, DecisionAction::Deny) => format!("[OK #{short_id} Denied]"),
        (Lang::En, DecisionAction::Answer) => match resp.selected_option {
            Some(choice) => format!("[OK #{short_id} Selected {choice}]"),
            None => format!("[OK #{short_id} Answered]"),
        },
        (Lang::En, DecisionAction::Continue) => format!("[OK #{short_id} Continued]"),
        (Lang::En, DecisionAction::DeferLocal) => format!("[OK #{short_id} Handed off to Mac]"),
        (Lang::Id, DecisionAction::Allow) => format!("[OK #{short_id} Diizinkan]"),
        (Lang::Id, DecisionAction::AllowSession) => format!("[OK #{short_id} Diizinkan (sesi)]"),
        (Lang::Id, DecisionAction::Deny) => format!("[OK #{short_id} Ditolak]"),
        (Lang::Id, DecisionAction::Answer) => match resp.selected_option {
            Some(choice) => format!("[OK #{short_id} Dipilih {choice}]"),
            None => format!("[OK #{short_id} Dijawab]"),
        },
        (Lang::Id, DecisionAction::Continue) => format!("[OK #{short_id} Dilanjutkan]"),
        (Lang::Id, DecisionAction::DeferLocal) => format!("[OK #{short_id} Dialihkan ke Mac]"),
    }
}

fn format_status_message(pending: &[DecisionRequest], lang: Lang) -> String {
    if pending.is_empty() {
        return match lang {
            Lang::En => "[Status] No pending requests".to_string(),
            Lang::Id => "[Status] Tidak ada antrean".to_string(),
        };
    }

    let entries: Vec<String> = pending
        .iter()
        .map(|req| {
            let summary = sanitize_for_psn(&req.summary).replace('\n', " ");
            let short_summary: String = summary.chars().take(40).collect();
            format!(
                "#{} {} {}: {}",
                req.short_id,
                req.agent.display_name(),
                req.risk.short_label(),
                short_summary
            )
        })
        .collect();

    let combined = format!("[Status {}] {}", pending.len(), entries.join(" | "));
    if combined.chars().count() <= PSN_MAX_CHARS {
        combined
    } else {
        let prefix: String = combined.chars().take(PSN_MAX_CHARS - 3).collect();
        format!("{prefix}...")
    }
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AgentKind, DecisionAction, DecisionKind, RequestStatus, RiskLevel};
    use crate::store::NewDecision;
    use chrono::Utc;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tempfile::TempDir;

    struct MockPsnTransport {
        sent: Mutex<Vec<String>>,
        incoming: Mutex<VecDeque<PsnResult<Vec<PsnMessage>>>>,
        get_calls: AtomicUsize,
        days_remaining: Mutex<Option<i64>>,
    }

    impl MockPsnTransport {
        fn new() -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                incoming: Mutex::new(VecDeque::new()),
                get_calls: AtomicUsize::new(0),
                days_remaining: Mutex::new(Some(30)),
            }
        }

        fn push_poll_result(&self, res: PsnResult<Vec<PsnMessage>>) {
            self.incoming.lock().unwrap().push_back(res);
        }

        fn set_days_remaining(&self, days: Option<i64>) {
            *self.days_remaining.lock().unwrap() = days;
        }

        fn sent_messages(&self) -> Vec<String> {
            self.sent.lock().unwrap().clone()
        }

        fn get_call_count(&self) -> usize {
            self.get_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl PsnTransport for MockPsnTransport {
        async fn is_user_online_on_playstation(
            &self,
            _online_id: &str,
            _allowed_platforms: &[String],
        ) -> PsnResult<bool> {
            Ok(true)
        }

        async fn send_group_message(&self, _group_id: &str, body: &str) -> PsnResult<()> {
            self.sent.lock().unwrap().push(body.to_string());
            Ok(())
        }

        async fn get_group_messages(
            &self,
            _group_id: &str,
            _limit: usize,
        ) -> PsnResult<Vec<PsnMessage>> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(next) = self.incoming.lock().unwrap().pop_front() {
                next
            } else {
                Ok(Vec::new())
            }
        }

        fn refresh_token_days_remaining(&self) -> Option<i64> {
            *self.days_remaining.lock().unwrap()
        }
    }

    fn test_bridge(
        transport: Arc<MockPsnTransport>,
        poll: PsnPollConfig,
    ) -> (TempDir, Arc<Store>, Arc<PsnBridge>) {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(&tmp.path().join("hub.db")).unwrap());
        let cfg = PsnBridgeConfig {
            group_id: "grp-test".to_string(),
            main_online_id: "main_player".to_string(),
            bot_online_id: Some("bot_account".to_string()),
            platforms: vec!["PS5".to_string(), "PS4".to_string()],
            lang: Lang::En,
            poll,
        };
        let bridge = Arc::new(PsnBridge::new(transport, Arc::clone(&store), cfg));
        (tmp, store, bridge)
    }

    fn fast_poll_config() -> PsnPollConfig {
        PsnPollConfig {
            fast_min: Duration::from_millis(15),
            fast_max: Duration::from_millis(25),
            fast_window: Duration::from_millis(80),
            slow_min: Duration::from_millis(30),
            slow_max: Duration::from_millis(40),
            default_cooldown: Duration::from_millis(60),
            fetch_limit: 5,
        }
    }

    fn make_decision(risk: RiskLevel) -> NewDecision {
        NewDecision {
            id: None,
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-1".to_string(),
            project_name: "demo-app".to_string(),
            tool_name: Some("Bash".to_string()),
            scope_pattern: Some("npm test".to_string()),
            summary: "Run: rm -rf ./build".to_string(),
            detail: "rm -rf ./build".to_string(),
            options: None,
            risk,
            blocking: true,
            ttl_ms: 540_000,
        }
    }

    #[tokio::test]
    async fn high_risk_rejects_bare_y_and_accepts_y_bang() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, store, bridge) = test_bridge(Arc::clone(&transport), fast_poll_config());
        let mut events = bridge.subscribe_events();

        let req = store
            .create_decision(make_decision(RiskLevel::High))
            .unwrap();
        let now = Utc::now().timestamp_millis();

        // Bare `y` must keep HIGH risk PENDING and send `[! HIGH RISK]` warning.
        transport.push_poll_result(Ok(vec![PsnMessage {
            id: "msg-1".to_string(),
            sender_online_id: "main_player".to_string(),
            body: "y".to_string(),
            created_at_ms: now + 100,
        }]));
        bridge.poll_once().await.unwrap();

        let after_y = store.get_decision(&req.id).unwrap().unwrap();
        assert_eq!(after_y.request.status, RequestStatus::Pending);
        assert!(
            transport
                .sent_messages()
                .iter()
                .any(|m| m.contains("[! HIGH RISK]")),
            "expected [! HIGH RISK] warning, got: {:?}",
            transport.sent_messages()
        );

        // `a` (AllowSession) on HIGH risk must also be rejected and create no grant.
        transport.push_poll_result(Ok(vec![PsnMessage {
            id: "msg-1b".to_string(),
            sender_online_id: "main_player".to_string(),
            body: "a".to_string(),
            created_at_ms: now + 150,
        }]));
        bridge.poll_once().await.unwrap();
        assert_eq!(
            store.get_decision(&req.id).unwrap().unwrap().request.status,
            RequestStatus::Pending
        );
        assert!(store.list_grants().unwrap().is_empty());

        // `y!` must resolve the HIGH risk decision.
        transport.push_poll_result(Ok(vec![PsnMessage {
            id: "msg-2".to_string(),
            sender_online_id: "main_player".to_string(),
            body: "y!".to_string(),
            created_at_ms: now + 200,
        }]));
        bridge.poll_once().await.unwrap();

        let after_bang = store.get_decision(&req.id).unwrap().unwrap();
        assert_eq!(after_bang.request.status, RequestStatus::Resolved);
        let resp = after_bang.response.expect("response must be recorded");
        assert_eq!(resp.action, DecisionAction::Allow);
        assert_eq!(resp.source, ResponseSource::PlayStation);

        let evt = events.try_recv().expect("expected Resolved event");
        assert!(matches!(
            evt,
            PsnBridgeEvent::Resolved { request_id, .. } if request_id == req.id
        ));
    }

    #[tokio::test]
    async fn zero_idle_polling_does_zero_requests_when_empty() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, store, bridge) = test_bridge(Arc::clone(&transport), fast_poll_config());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let loop_bridge = Arc::clone(&bridge);
        let handle = tokio::spawn(async move {
            loop_bridge.run_polling_loop(shutdown_rx).await;
        });

        // Empty queue: zero calls to get_group_messages.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(transport.get_call_count(), 0);

        // Create pending decision and notify -> polling starts.
        let req = store
            .create_decision(make_decision(RiskLevel::Medium))
            .unwrap();
        bridge.notify_new_decision();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let polls_while_pending = transport.get_call_count();
        assert!(
            polls_while_pending >= 1,
            "expected polling while pending, got {polls_while_pending}"
        );

        // Resolve externally -> polling stops immediately.
        store
            .resolve_decision(
                &req.id,
                &DecisionResponse {
                    request_id: req.id.clone(),
                    action: DecisionAction::Allow,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::Iphone,
                    resolved_at: Utc::now().timestamp_millis(),
                },
            )
            .unwrap();
        bridge.notify_queue_changed();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let count_after_resolve = transport.get_call_count();
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(
            transport.get_call_count(),
            count_after_resolve,
            "polling should stop once queue is empty"
        );

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    async fn wait_until<F>(timeout: Duration, mut cond: F) -> bool
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn psn_429_or_auth_error_enters_cooldown_without_panic() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, store, bridge) = test_bridge(Arc::clone(&transport), fast_poll_config());
        let _req = store
            .create_decision(make_decision(RiskLevel::Medium))
            .unwrap();

        transport.push_poll_result(Err(PsnError::RateLimited(Duration::from_millis(60))));
        transport.push_poll_result(Err(PsnError::AuthExpired));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let loop_bridge = Arc::clone(&bridge);
        let handle = tokio::spawn(async move {
            loop_bridge.run_polling_loop(shutdown_rx).await;
        });

        bridge.notify_new_decision();
        assert!(
            wait_until(Duration::from_millis(500), || {
                matches!(bridge.health(), PsnHealth::Cooldown { .. })
            })
            .await,
            "expected Cooldown after 429, got {:?}",
            bridge.health()
        );

        // Wait for cooldown to expire and next poll to hit AuthExpired.
        assert!(
            wait_until(Duration::from_millis(500), || {
                bridge.health() == PsnHealth::AuthExpired
            })
            .await,
            "expected AuthExpired after cooldown, got {:?}",
            bridge.health()
        );

        // While AuthExpired, polling must pause without terminating the task.
        let count_at_auth_expired = transport.get_call_count();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(transport.get_call_count(), count_at_auth_expired);
        assert!(!handle.is_finished());

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn cooldown_cas_does_not_overwrite_concurrent_health_transition() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, store, bridge) = test_bridge(Arc::clone(&transport), fast_poll_config());
        let _req = store
            .create_decision(make_decision(RiskLevel::Medium))
            .unwrap();

        let until_ms = now_ms() + 80;
        bridge.set_health(PsnHealth::Cooldown { until_ms });

        // Concurrently transition to AuthExpired before cooldown expires.
        bridge.set_health(PsnHealth::AuthExpired);
        // Stale cooldown reset must NOT overwrite AuthExpired back to Healthy.
        bridge.reset_cooldown_if_matching(until_ms);
        assert_eq!(bridge.health(), PsnHealth::AuthExpired);

        // Newer cooldown must NOT be cleared by an older cooldown's until_ms.
        let newer_until = until_ms + 5_000;
        bridge.set_health(PsnHealth::Cooldown {
            until_ms: newer_until,
        });
        bridge.reset_cooldown_if_matching(until_ms);
        assert_eq!(
            bridge.health(),
            PsnHealth::Cooldown {
                until_ms: newer_until
            }
        );

        // Exact matching until_ms resets cleanly to Healthy.
        bridge.reset_cooldown_if_matching(newer_until);
        assert_eq!(bridge.health(), PsnHealth::Healthy);
    }

    #[tokio::test]
    async fn empty_main_online_id_fails_closed_and_unscoped_allow_session_downgrades() {
        // 1. Empty main_online_id must reject all senders (fail closed).
        let transport = Arc::new(MockPsnTransport::new());
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(&tmp.path().join("hub.db")).unwrap());
        let cfg = PsnBridgeConfig {
            group_id: "grp-test".to_string(),
            main_online_id: "   ".to_string(),
            bot_online_id: None,
            platforms: vec!["PS5".to_string()],
            lang: Lang::En,
            poll: fast_poll_config(),
        };
        let empty_id_bridge = Arc::new(PsnBridge::new(
            Arc::clone(&transport) as Arc<dyn PsnTransport>,
            Arc::clone(&store),
            cfg,
        ));
        let req = store
            .create_decision(make_decision(RiskLevel::Medium))
            .unwrap();
        let now = Utc::now().timestamp_millis();
        transport.push_poll_result(Ok(vec![PsnMessage {
            id: "any-1".to_string(),
            sender_online_id: "anyone".to_string(),
            body: "y".to_string(),
            created_at_ms: now + 10,
        }]));
        assert_eq!(empty_id_bridge.poll_once().await.unwrap(), 0);
        assert_eq!(
            store.get_decision(&req.id).unwrap().unwrap().request.status,
            RequestStatus::Pending
        );

        // 2. AllowSession (`a`) on unscoped decision downgrades to Allow and creates NO grant.
        let transport2 = Arc::new(MockPsnTransport::new());
        let (_tmp2, store2, bridge2) = test_bridge(Arc::clone(&transport2), fast_poll_config());
        let mut unscoped = make_decision(RiskLevel::Medium);
        unscoped.scope_pattern = None;
        let req2 = store2.create_decision(unscoped).unwrap();
        transport2.push_poll_result(Ok(vec![PsnMessage {
            id: "a-unscoped".to_string(),
            sender_online_id: "main_player".to_string(),
            body: "a".to_string(),
            created_at_ms: now + 20,
        }]));
        assert_eq!(bridge2.poll_once().await.unwrap(), 1);
        let resolved = store2.get_decision(&req2.id).unwrap().unwrap();
        assert_eq!(resolved.request.status, RequestStatus::Resolved);
        assert_eq!(resolved.response.unwrap().action, DecisionAction::Allow);
        assert!(store2.list_grants().unwrap().is_empty());
    }

    #[test]
    fn token_expiry_warning_triggers_at_55_days() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, _store, bridge) = test_bridge(Arc::clone(&transport), fast_poll_config());

        transport.set_days_remaining(Some(6));
        assert_eq!(bridge.needs_token_renewal_warning(), None);

        transport.set_days_remaining(Some(5));
        assert_eq!(bridge.needs_token_renewal_warning(), Some(5));

        transport.set_days_remaining(Some(0));
        assert_eq!(bridge.needs_token_renewal_warning(), Some(0));

        transport.set_days_remaining(None);
        assert_eq!(bridge.needs_token_renewal_warning(), None);

        // Verify PsnTokenState math for 60-day token at day 55.
        let now_secs = 1_700_000_000i64;
        let state =
            PsnTokenState::from_oauth_response("a".into(), "r".into(), 3600, 60 * 86_400, now_secs);
        assert_eq!(state.days_until_refresh_expiry(now_secs + 54 * 86_400), 6);
        assert_eq!(state.days_until_refresh_expiry(now_secs + 55 * 86_400), 5);
    }

    #[tokio::test]
    async fn ignores_bot_messages_old_history_and_duplicates() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, store, bridge) = test_bridge(Arc::clone(&transport), fast_poll_config());

        let req = store
            .create_decision(make_decision(RiskLevel::Medium))
            .unwrap();
        let now = Utc::now().timestamp_millis();

        // Bot's own message and old history from 10 minutes ago must both be ignored.
        transport.push_poll_result(Ok(vec![
            PsnMessage {
                id: "old-1".to_string(),
                sender_online_id: "main_player".to_string(),
                body: "y".to_string(),
                created_at_ms: now - 600_000,
            },
            PsnMessage {
                id: "bot-1".to_string(),
                sender_online_id: "BOT_ACCOUNT".to_string(),
                body: "y".to_string(),
                created_at_ms: now + 10,
            },
        ]));
        assert_eq!(bridge.poll_once().await.unwrap(), 0);
        assert_eq!(
            store.get_decision(&req.id).unwrap().unwrap().request.status,
            RequestStatus::Pending
        );

        // Same message ID returned on two polls must only be processed once.
        let user_msg = PsnMessage {
            id: "u-1".to_string(),
            sender_online_id: "main_player".to_string(),
            body: "s".to_string(),
            created_at_ms: now + 20,
        };
        transport.push_poll_result(Ok(vec![user_msg.clone()]));
        transport.push_poll_result(Ok(vec![user_msg]));
        assert_eq!(bridge.poll_once().await.unwrap(), 1);
        assert_eq!(bridge.poll_once().await.unwrap(), 0);
        assert_eq!(transport.sent_messages().len(), 1);
    }

    #[tokio::test]
    async fn detail_pagination_handoff_option_and_medium_session_grant() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, store, bridge) = test_bridge(Arc::clone(&transport), fast_poll_config());
        let mut events = bridge.subscribe_events();

        let mut q = make_decision(RiskLevel::Medium);
        q.kind = DecisionKind::UserQuestion;
        q.options = Some(vec![
            "SQLite".to_string(),
            "Postgres".to_string(),
            "Redis".to_string(),
        ]);
        q.detail = "Long detail text for chunk pagination. ".repeat(15);
        let req1 = store.create_decision(q).unwrap();

        let req2 = store
            .create_decision(make_decision(RiskLevel::Medium))
            .unwrap();
        let now = Utc::now().timestamp_millis();

        // Detail chunk 1, then handoff phone, then choose option 2 on #1, then `2 a` on #2.
        transport.push_poll_result(Ok(vec![
            PsnMessage {
                id: "m-d1".into(),
                sender_online_id: "main_player".into(),
                body: "d".into(),
                created_at_ms: now + 10,
            },
            PsnMessage {
                id: "m-i".into(),
                sender_online_id: "main_player".into(),
                body: "i".into(),
                created_at_ms: now + 20,
            },
            PsnMessage {
                id: "m-opt".into(),
                sender_online_id: "main_player".into(),
                body: "2".into(),
                created_at_ms: now + 30,
            },
            PsnMessage {
                id: "m-a".into(),
                sender_online_id: "main_player".into(),
                body: format!("{} a", req2.short_id),
                created_at_ms: now + 40,
            },
        ]));
        assert_eq!(bridge.poll_once().await.unwrap(), 4);

        let rec1 = store.get_decision(&req1.id).unwrap().unwrap();
        assert_eq!(rec1.request.status, RequestStatus::Resolved);
        assert_eq!(rec1.response.as_ref().unwrap().selected_option, Some(2));
        assert_eq!(
            rec1.response.as_ref().unwrap().text.as_deref(),
            Some("Postgres")
        );

        let rec2 = store.get_decision(&req2.id).unwrap().unwrap();
        assert_eq!(rec2.request.status, RequestStatus::Resolved);
        assert_eq!(
            rec2.response.as_ref().unwrap().action,
            DecisionAction::AllowSession
        );
        assert_eq!(store.list_grants().unwrap().len(), 1);

        let mut saw_handoff = false;
        while let Ok(evt) = events.try_recv() {
            if matches!(evt, PsnBridgeEvent::HandoffPhone { request_id, .. } if request_id == req1.id)
            {
                saw_handoff = true;
            }
        }
        assert!(saw_handoff, "expected HandoffPhone event");
    }

    #[tokio::test]
    async fn poll_delay_backoff_and_prompt_and_resolution_sync() {
        let transport = Arc::new(MockPsnTransport::new());
        let (_tmp, store, bridge) = test_bridge(Arc::clone(&transport), PsnPollConfig::default());

        for _ in 0..20 {
            let fast = bridge.compute_poll_delay(Duration::from_secs(30));
            assert!(fast >= Duration::from_secs(4) && fast <= Duration::from_secs(7));
            let slow = bridge.compute_poll_delay(Duration::from_secs(125));
            assert!(slow >= Duration::from_secs(12) && slow <= Duration::from_secs(15));
        }

        let req = store
            .create_decision(make_decision(RiskLevel::Medium))
            .unwrap();
        bridge.send_decision_prompt(&req).await.unwrap();
        bridge
            .send_resolution_sync(&req, ResponseSource::Iphone)
            .await
            .unwrap();

        let sent = transport.sent_messages();
        assert_eq!(sent.len(), 2);
        assert!(sent[0].chars().count() <= PSN_MAX_CHARS);
        assert!(sent[0].contains("#1"));
        assert!(sent[1].contains("[OK #1 resolved via mobile]"));
    }

    #[tokio::test]
    async fn ignores_unauthorized_third_party_senders_and_allows_main_online_id() {
        let transport = Arc::new(MockPsnTransport::new());
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(&tmp.path().join("hub.db")).unwrap());
        let cfg = PsnBridgeConfig {
            group_id: "grp-test".to_string(),
            main_online_id: "main_player".to_string(),
            // Even when bot_online_id is None, only main_online_id may resolve decisions.
            bot_online_id: None,
            platforms: vec!["PS5".to_string(), "PS4".to_string()],
            lang: Lang::En,
            poll: fast_poll_config(),
        };
        let bridge = Arc::new(PsnBridge::new(transport.clone(), Arc::clone(&store), cfg));

        let req = store
            .create_decision(make_decision(RiskLevel::High))
            .unwrap();
        let now = Utc::now().timestamp_millis();

        // Third-party stranger and bot account sending `y!` must be ignored.
        transport.push_poll_result(Ok(vec![
            PsnMessage {
                id: "intruder-1".to_string(),
                sender_online_id: "random_third_party".to_string(),
                body: "y!".to_string(),
                created_at_ms: now + 10,
            },
            PsnMessage {
                id: "bot-no-id-1".to_string(),
                sender_online_id: "bot_account".to_string(),
                body: "y!".to_string(),
                created_at_ms: now + 20,
            },
        ]));
        assert_eq!(bridge.poll_once().await.unwrap(), 0);
        assert_eq!(
            store.get_decision(&req.id).unwrap().unwrap().request.status,
            RequestStatus::Pending
        );

        // Authorized main_online_id (case-insensitive, trimmed) resolves normally.
        transport.push_poll_result(Ok(vec![PsnMessage {
            id: "owner-1".to_string(),
            sender_online_id: "  MAIN_PLAYER ".to_string(),
            body: "y!".to_string(),
            created_at_ms: now + 30,
        }]));
        assert_eq!(bridge.poll_once().await.unwrap(), 1);
        assert_eq!(
            store.get_decision(&req.id).unwrap().unwrap().request.status,
            RequestStatus::Resolved
        );
    }
}

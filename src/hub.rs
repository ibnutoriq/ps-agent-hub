use crate::config::{write_secret_file, HubConfig};
use crate::model::{
    AgentKind, DecisionAction, DecisionKind, DecisionRequest, DecisionResponse, Lang,
    ResponseSource, RiskLevel, RoutingMode, SessionGrant,
};
use crate::platform::PlatformHost;
use crate::psn::{PsnBridge, PsnBridgeEvent, PsnHealth};
use crate::push::{PushNotificationPayload, PushUrgency, WebPushService};
use crate::risk::{classify_risk, extract_scope_pattern, summarize_request};
use crate::store::{DecisionRecord, NewDecision, PushSubscriptionRecord, ResolveOutcome, Store};
use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use uuid::Uuid;

const AUTH_FILE_NAME: &str = "auth.json";
const PRESENCE_CACHE_TTL: Duration = Duration::from_secs(60);
pub const PRESENCE_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const TOKEN_WARNING_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const TOKEN_WARNING_COOLDOWN: Duration = Duration::from_secs(24 * 3600);
const DISPATCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SESSION_TTL_MS: i64 = 30 * 86_400 * 1000;
const RECENT_HISTORY_LIMIT: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFile {
    pub hook_token: String,
}

pub fn load_or_create_hook_token(home: &Path) -> Result<String> {
    let path = home.join(AUTH_FILE_NAME);
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let auth: AuthFile = serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            if auth.hook_token.trim().is_empty() {
                anyhow::bail!("hook_token in {} is empty", path.display());
            }
            Ok(auth.hook_token)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut bytes = [0u8; 32];
            rand::rng().fill_bytes(&mut bytes);
            let token = URL_SAFE_NO_PAD.encode(bytes);
            let auth = AuthFile {
                hook_token: token.clone(),
            };
            let serialized =
                serde_json::to_vec_pretty(&auth).context("failed to serialize auth.json")?;
            write_secret_file(&path, &serialized)?;
            Ok(token)
        }
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum InterceptDecision {
    LocalPassThrough,
    Remote { send_psn: bool, send_push: bool },
}

impl InterceptDecision {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShouldInterceptResponse {
    pub intercept: bool,
    pub mode: RoutingMode,
    pub send_psn: bool,
    pub send_push: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingHookEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub agent: AgentKind,
    pub kind: DecisionKind,
    pub session_id: String,
    pub project_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<RiskLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStateSnapshot {
    pub mode: RoutingMode,
    pub lang: Lang,
    pub idle_seconds: u64,
    pub idle_threshold_secs: u64,
    pub psn_health: PsnHealth,
    pub psn_token_days_remaining: Option<i64>,
    pub psn_token_renewal_warning: bool,
    pub pending: Vec<DecisionRequest>,
    pub recent: Vec<DecisionRecord>,
    pub grants: Vec<SessionGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubEvent {
    DecisionCreated {
        request: DecisionRequest,
    },
    DecisionResolved {
        request_id: String,
        response: DecisionResponse,
    },
    DecisionExpired {
        request_id: String,
        short_id: u32,
    },
    HandoffPhone {
        request_id: String,
        short_id: u32,
    },
    ModeChanged {
        mode: RoutingMode,
    },
    PsnHealthChanged {
        health: PsnHealth,
    },
    TokenRenewalWarning {
        days_remaining: i64,
    },
}

impl HubEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::DecisionCreated { .. } => "decision_created",
            Self::DecisionResolved { .. } => "decision_resolved",
            Self::DecisionExpired { .. } => "decision_expired",
            Self::HandoffPhone { .. } => "handoff_phone",
            Self::ModeChanged { .. } => "mode_changed",
            Self::PsnHealthChanged { .. } => "psn_health_changed",
            Self::TokenRenewalWarning { .. } => "token_renewal_warning",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CachedPresence {
    online: bool,
    checked_at: Instant,
}

pub struct Hub {
    home_dir: PathBuf,
    config: RwLock<HubConfig>,
    store: Arc<Store>,
    platform: Arc<dyn PlatformHost>,
    psn: Option<Arc<PsnBridge>>,
    push: Arc<WebPushService>,
    hook_token: String,
    waiters: Mutex<HashMap<String, oneshot::Sender<DecisionResponse>>>,
    psn_notified_ids: Mutex<HashSet<String>>,
    presence_cache: Mutex<Option<CachedPresence>>,
    presence_check_timeout: Duration,
    last_token_warning_at: Mutex<Option<Instant>>,
    event_tx: broadcast::Sender<HubEvent>,
}

impl Hub {
    pub fn new(
        home_dir: PathBuf,
        config: HubConfig,
        store: Arc<Store>,
        platform: Arc<dyn PlatformHost>,
        psn: Option<Arc<PsnBridge>>,
        push: Arc<WebPushService>,
    ) -> Result<Self> {
        let hook_token = load_or_create_hook_token(&home_dir)?;
        let (event_tx, _) = broadcast::channel(256);

        Ok(Self {
            home_dir,
            config: RwLock::new(config),
            store,
            platform,
            psn,
            push,
            hook_token,
            waiters: Mutex::new(HashMap::new()),
            psn_notified_ids: Mutex::new(HashSet::new()),
            presence_cache: Mutex::new(None),
            presence_check_timeout: PRESENCE_CHECK_TIMEOUT,
            last_token_warning_at: Mutex::new(None),
            event_tx,
        })
    }

    pub fn with_presence_check_timeout(mut self, timeout: Duration) -> Self {
        self.presence_check_timeout = timeout;
        self
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn hook_token(&self) -> &str {
        &self.hook_token
    }

    pub fn verify_hook_token(&self, candidate: &str) -> bool {
        constant_time_eq(self.hook_token.as_bytes(), candidate.as_bytes())
    }

    pub fn config(&self) -> HubConfig {
        self.config
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| HubConfig::default())
    }

    pub fn mode(&self) -> RoutingMode {
        self.config().mode
    }

    pub fn set_mode(&self, mode: RoutingMode) -> Result<()> {
        let updated = {
            let mut guard = self
                .config
                .write()
                .map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
            guard.mode = mode;
            guard.clone()
        };
        if let Err(err) = updated.save(&self.home_dir) {
            warn!("failed to persist updated mode to config.json: {err}");
        }
        let _ = self.event_tx.send(HubEvent::ModeChanged { mode });
        Ok(())
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn psn(&self) -> Option<&Arc<PsnBridge>> {
        self.psn.as_ref()
    }

    pub fn push(&self) -> &Arc<WebPushService> {
        &self.push
    }

    pub fn vapid_public_key(&self) -> &str {
        self.push.public_key()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<HubEvent> {
        self.event_tx.subscribe()
    }

    pub fn create_pairing_token(&self, ttl_ms: i64) -> Result<String> {
        self.store.create_pairing_token(ttl_ms)
    }

    pub fn consume_pairing_token(&self, token: &str) -> Result<Option<String>> {
        self.store
            .consume_pairing_token(token, DEFAULT_SESSION_TTL_MS)
    }

    pub fn validate_session_cookie(&self, cookie: &str) -> Result<bool> {
        self.store.validate_session_cookie(cookie)
    }

    pub fn save_push_subscription(&self, sub: &PushSubscriptionRecord) -> Result<()> {
        self.push.subscribe(sub)
    }

    pub fn list_grants(&self) -> Result<Vec<SessionGrant>> {
        self.store.list_grants()
    }

    pub fn revoke_grant(&self, id: &str) -> Result<bool> {
        self.store.revoke_grant(id)
    }

    pub fn state_snapshot(&self) -> Result<HubStateSnapshot> {
        let cfg = self.config();
        let idle_seconds = self.platform.hid_idle_seconds().unwrap_or(0);
        let psn_health = self
            .psn
            .as_ref()
            .map(|p| p.health())
            .unwrap_or(PsnHealth::Disabled);
        let psn_token_days_remaining = self
            .psn
            .as_ref()
            .and_then(|p| p.refresh_token_days_remaining());
        let psn_token_renewal_warning = self
            .psn
            .as_ref()
            .and_then(|p| p.needs_token_renewal_warning())
            .is_some();

        Ok(HubStateSnapshot {
            mode: cfg.mode,
            lang: cfg.lang,
            idle_seconds,
            idle_threshold_secs: cfg.idle_threshold_secs,
            psn_health,
            psn_token_days_remaining,
            psn_token_renewal_warning,
            pending: self.store.list_pending()?,
            recent: self.store.list_recent(RECENT_HISTORY_LIMIT)?,
            grants: self.store.list_grants()?,
        })
    }

    /// Evaluates whether an incoming agent hook should be intercepted remotely.
    ///
    /// In `RoutingMode::Auto`, PSN presence is NEVER polled in the background and
    /// is ONLY checked (with a 60s cache) when `hid_idle_seconds() >= idle_threshold_secs`.
    pub async fn should_intercept(&self) -> InterceptDecision {
        let cfg = self.config();
        match cfg.mode {
            RoutingMode::Off => InterceptDecision::LocalPassThrough,
            RoutingMode::Ps => InterceptDecision::Remote {
                send_psn: true,
                send_push: true,
            },
            RoutingMode::Iphone => InterceptDecision::Remote {
                send_psn: false,
                send_push: true,
            },
            RoutingMode::Auto => {
                let idle_secs = match self.platform.hid_idle_seconds() {
                    Ok(secs) => secs,
                    Err(err) => {
                        warn!("failed to read HID idle time (failing closed to local): {err}");
                        return InterceptDecision::LocalPassThrough;
                    }
                };
                if idle_secs < cfg.idle_threshold_secs {
                    return InterceptDecision::LocalPassThrough;
                }

                if self.is_playstation_online_cached().await {
                    InterceptDecision::Remote {
                        send_psn: true,
                        send_push: true,
                    }
                } else {
                    InterceptDecision::LocalPassThrough
                }
            }
        }
    }

    pub async fn should_intercept_response(&self) -> ShouldInterceptResponse {
        let mode = self.mode();
        let decision = self.should_intercept().await;
        match decision {
            InterceptDecision::LocalPassThrough => ShouldInterceptResponse {
                intercept: false,
                mode,
                send_psn: false,
                send_push: false,
            },
            InterceptDecision::Remote {
                send_psn,
                send_push,
            } => ShouldInterceptResponse {
                intercept: true,
                mode,
                send_psn,
                send_push,
            },
        }
    }

    async fn is_playstation_online_cached(&self) -> bool {
        let Some(ref psn) = self.psn else {
            return false;
        };

        if let Ok(cache) = self.presence_cache.lock() {
            if let Some(entry) = *cache {
                if entry.checked_at.elapsed() < PRESENCE_CACHE_TTL {
                    return entry.online;
                }
            }
        }

        // Skip querying PSN if currently disabled, auth-expired, or actively cooling down.
        match psn.health() {
            PsnHealth::Disabled | PsnHealth::AuthExpired => return false,
            PsnHealth::Cooldown { until_ms } if until_ms > now_ms() => return false,
            _ => {}
        }

        match tokio::time::timeout(self.presence_check_timeout, psn.is_main_user_online()).await {
            Ok(Ok(online)) => {
                if let Ok(mut cache) = self.presence_cache.lock() {
                    *cache = Some(CachedPresence {
                        online,
                        checked_at: Instant::now(),
                    });
                }
                online
            }
            Ok(Err(err)) => {
                warn!("PSN presence check failed (falling back to local): {err}");
                false
            }
            Err(_) => {
                warn!(
                    "PSN presence check timed out after {:?} (falling back to local)",
                    self.presence_check_timeout
                );
                false
            }
        }
    }

    pub async fn submit_and_wait(&self, input: IncomingHookEvent) -> Result<DecisionResponse> {
        let cfg = self.config();
        let blocking = if input.kind == DecisionKind::TurnStopInfo {
            false
        } else {
            input.blocking.unwrap_or(true)
        };

        let cmd_opt = input.command.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let file_opt = input
            .file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut computed_risk = match (cmd_opt, file_opt) {
            (Some(cmd), Some(fp)) => classify_risk(input.kind, input.tool_name.as_deref(), cmd)
                .max(classify_risk(input.kind, input.tool_name.as_deref(), fp)),
            (Some(cmd), None) => classify_risk(input.kind, input.tool_name.as_deref(), cmd),
            (None, Some(fp)) => classify_risk(input.kind, input.tool_name.as_deref(), fp)
                .max(classify_risk(input.kind, input.tool_name.as_deref(), &input.detail)),
            (None, None) => classify_risk(input.kind, input.tool_name.as_deref(), &input.detail),
        };
        // Never allow an incoming event to downgrade a HIGH risk classification.
        if let Some(provided) = input.risk {
            computed_risk = computed_risk.max(provided);
        }
        let risk = computed_risk;

        let scope_pattern = input.scope_pattern.clone().or_else(|| {
            extract_scope_pattern(
                input.tool_name.as_deref(),
                input.command.as_deref(),
                &input.project_name,
            )
        });

        let summary = input
            .summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                summarize_request(
                    input.tool_name.as_deref(),
                    input.command.as_deref(),
                    input.file_path.as_deref(),
                    &input.detail,
                )
            });

        // Step 1: Check session grants first (HIGH risk ALWAYS returns false in Store!).
        if input.kind == DecisionKind::ToolApproval {
            if let Some(ref tool_name) = input.tool_name {
                if self.store.has_matching_grant(
                    input.agent,
                    &input.session_id,
                    tool_name,
                    scope_pattern.as_deref(),
                    risk,
                )? {
                    return Ok(DecisionResponse {
                        request_id: input.id.unwrap_or_else(|| Uuid::new_v4().to_string()),
                        action: DecisionAction::Allow,
                        selected_option: None,
                        text: None,
                        source: ResponseSource::SessionGrant,
                        resolved_at: now_ms(),
                    });
                }
            }
        }

        let ttl_ms = input
            .ttl_ms
            .unwrap_or_else(|| (cfg.hook_expiry_secs as i64).saturating_mul(1000));

        let route = self.should_intercept().await;
        let (send_psn, send_push) = match route {
            InterceptDecision::Remote {
                send_psn,
                send_push,
            } => (send_psn, send_push),
            InterceptDecision::LocalPassThrough => {
                if cfg.mode == RoutingMode::Off {
                    (false, false)
                } else {
                    (false, true)
                }
            }
        };

        let req = self.store.create_decision(NewDecision {
            id: input.id,
            agent: input.agent,
            kind: input.kind,
            session_id: input.session_id,
            project_name: input.project_name,
            tool_name: input.tool_name,
            scope_pattern,
            summary,
            detail: input.detail,
            options: input.options,
            risk,
            blocking,
            ttl_ms,
        })?;

        // Step 2: Non-blocking info notifications return immediately without waiting.
        if !blocking {
            let info_resp = DecisionResponse {
                request_id: req.id.clone(),
                action: DecisionAction::Continue,
                selected_option: None,
                text: None,
                source: ResponseSource::MacCli,
                resolved_at: now_ms(),
            };
            // Mark resolved immediately so PENDING count stays 0 (zero idle PSN polling).
            let _ = self.store.resolve_decision(&req.id, &info_resp);
            let _ = self.event_tx.send(HubEvent::DecisionCreated {
                request: req.clone(),
            });
            self.spawn_dispatch_channels(req, send_psn, send_push, false);
            return Ok(info_resp);
        }

        // Step 3: Blocking request — register oneshot waiter BEFORE fanning out.
        let (tx, rx) = oneshot::channel::<DecisionResponse>();
        self.insert_waiter(req.id.clone(), tx);

        if send_psn && self.psn.is_some() {
            self.insert_psn_notified(req.id.clone());
        }

        // Broadcast SSE immediately so mobile clients see it without waiting on PSN/Push HTTP.
        let _ = self.event_tx.send(HubEvent::DecisionCreated {
            request: req.clone(),
        });

        let urgent = req.risk == RiskLevel::High;
        self.spawn_dispatch_channels(req.clone(), send_psn, send_push, urgent);

        let remaining_ms = req.expires_at.saturating_sub(now_ms()).max(0) as u64;
        match tokio::time::timeout(Duration::from_millis(remaining_ms), rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) | Err(_) => {
                self.remove_waiter(&req.id);
                let was_sent_to_psn = self.remove_psn_notified(&req.id);

                let _ = self.store.expire_overdue(now_ms().max(req.expires_at));
                if let Ok(Some(record)) = self.store.get_decision(&req.id) {
                    if let Some(existing_resp) = record.response {
                        return Ok(existing_resp);
                    }
                }

                if was_sent_to_psn {
                    if let Some(ref psn) = self.psn {
                        psn.notify_queue_changed();
                    }
                }
                let _ = self.event_tx.send(HubEvent::DecisionExpired {
                    request_id: req.id.clone(),
                    short_id: req.short_id,
                });

                Ok(DecisionResponse {
                    request_id: req.id,
                    action: DecisionAction::DeferLocal,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::Timeout,
                    resolved_at: now_ms(),
                })
            }
        }
    }

    fn spawn_dispatch_channels(
        &self,
        req: DecisionRequest,
        send_psn: bool,
        send_push: bool,
        urgent: bool,
    ) {
        if send_psn {
            if let Some(psn) = self.psn.clone() {
                let req_psn = req.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(
                        DISPATCH_TIMEOUT,
                        psn.send_decision_prompt(&req_psn),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            warn!(
                                "PSN prompt dispatch failed for {} (non-fatal, mobile still active): {err}",
                                req_psn.id
                            );
                        }
                        Err(_) => {
                            warn!(
                                "PSN prompt dispatch timed out for {} (non-fatal, mobile still active)",
                                req_psn.id
                            );
                        }
                    }
                });
            }
        }

        if send_push {
            let push = Arc::clone(&self.push);
            tokio::spawn(async move {
                if tokio::time::timeout(DISPATCH_TIMEOUT, push.notify_decision(&req, urgent))
                    .await
                    .is_err()
                {
                    warn!("WebPush dispatch timed out for {} (non-fatal)", req.id);
                }
            });
        }
    }

    pub async fn resolve(&self, id: &str, resp: &mut DecisionResponse) -> Result<ResolveOutcome> {
        resp.request_id = id.to_string();
        if resp.resolved_at == 0 {
            resp.resolved_at = now_ms();
        }

        // Never propagate AllowSession on a HIGH risk decision or when scope_pattern is absent/empty
        // (e.g. chained shell commands), preventing wildcard session grant privilege escalation.
        if resp.action == DecisionAction::AllowSession {
            if let Ok(Some(record)) = self.store.get_decision(id) {
                let has_valid_scope = record
                    .request
                    .scope_pattern
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                if record.request.risk == RiskLevel::High || !has_valid_scope {
                    resp.action = DecisionAction::Allow;
                }
            }
        }

        let outcome = self.store.resolve_decision(id, resp)?;
        if let ResolveOutcome::Resolved(ref req) = outcome {
            // Only create session grant for non-HIGH risk requests with an explicit non-empty scope.
            let has_valid_scope = req
                .scope_pattern
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if resp.action == DecisionAction::AllowSession
                && req.risk != RiskLevel::High
                && has_valid_scope
            {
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
                        warn!("failed to persist session grant for {}: {err}", req.id);
                    }
                }
            }

            if let Some(tx) = self.remove_waiter(&req.id) {
                let _ = tx.send(resp.clone());
            }

            let _ = self.event_tx.send(HubEvent::DecisionResolved {
                request_id: req.id.clone(),
                response: resp.clone(),
            });

            let was_sent_to_psn = self.remove_psn_notified(&req.id);
            if was_sent_to_psn {
                if let Some(psn) = self.psn.clone() {
                    // Synchronously notify queue change so PsnBridge stops polling immediately when empty.
                    psn.notify_queue_changed();

                    if resp.source != ResponseSource::PlayStation {
                        let req_sync = req.clone();
                        let source = resp.source;
                        tokio::spawn(async move {
                            match tokio::time::timeout(
                                DISPATCH_TIMEOUT,
                                psn.send_resolution_sync(&req_sync, source),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => {
                                    warn!(
                                        "PSN resolution sync failed for {} (non-fatal): {err}",
                                        req_sync.id
                                    );
                                }
                                Err(_) => {
                                    warn!(
                                        "PSN resolution sync timed out for {} (non-fatal)",
                                        req_sync.id
                                    );
                                }
                            }
                        });
                    }
                }
            }
        }

        Ok(outcome)
    }

    pub async fn handle_psn_bridge_event(&self, event: PsnBridgeEvent) {
        match event {
            PsnBridgeEvent::Resolved {
                request_id,
                response,
            } => {
                self.remove_psn_notified(&request_id);
                if let Some(tx) = self.remove_waiter(&request_id) {
                    let _ = tx.send(response.clone());
                }
                let _ = self.event_tx.send(HubEvent::DecisionResolved {
                    request_id,
                    response,
                });
            }
            PsnBridgeEvent::HandoffPhone {
                request_id,
                short_id,
            } => {
                let _ = self.event_tx.send(HubEvent::HandoffPhone {
                    request_id: request_id.clone(),
                    short_id,
                });

                match self.store.get_decision(&request_id) {
                    Ok(Some(record)) => {
                        let _ = self.push.notify_decision(&record.request, true).await;
                    }
                    _ => {
                        let payload = PushNotificationPayload {
                            title: format!("[URGENT #{short_id}] Review on mobile"),
                            body: "PlayStation requested mobile handoff".to_string(),
                            tag: format!("ps-hub-handoff-{request_id}"),
                            request_id: Some(request_id.clone()),
                            short_id: Some(short_id),
                            risk: None,
                            urgent: true,
                            url: format!("/#decision-{request_id}"),
                        };
                        let _ = self.push.notify_custom(payload, PushUrgency::High).await;
                    }
                }
            }
            PsnBridgeEvent::HealthChanged(health) => {
                let _ = self.event_tx.send(HubEvent::PsnHealthChanged { health });
            }
        }
    }

    pub fn sweep_overdue_decisions(&self) -> Result<usize> {
        let now = now_ms();
        let expired = self.store.expire_overdue(now)?;
        let count = expired.len();
        let mut any_psn_notified = false;

        for req in expired {
            if self.remove_psn_notified(&req.id) {
                any_psn_notified = true;
            }
            if let Some(tx) = self.remove_waiter(&req.id) {
                let _ = tx.send(DecisionResponse {
                    request_id: req.id.clone(),
                    action: DecisionAction::DeferLocal,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::Timeout,
                    resolved_at: now,
                });
            }
            let _ = self.event_tx.send(HubEvent::DecisionExpired {
                request_id: req.id,
                short_id: req.short_id,
            });
        }

        if any_psn_notified {
            if let Some(ref psn) = self.psn {
                psn.notify_queue_changed();
            }
        }

        Ok(count)
    }

    pub async fn check_psn_token_renewal(&self) -> Option<i64> {
        let psn = self.psn.as_ref()?;
        let days_remaining = psn.needs_token_renewal_warning()?;

        let should_notify = match self.last_token_warning_at.lock() {
            Ok(mut guard) => {
                let due = guard
                    .map(|last| last.elapsed() >= TOKEN_WARNING_COOLDOWN)
                    .unwrap_or(true);
                if due {
                    *guard = Some(Instant::now());
                }
                due
            }
            Err(_) => false,
        };

        if should_notify {
            let title = "PSN Token Renewal Needed".to_string();
            let body = format!(
                "PlayStation refresh token expires in {days_remaining} day(s). Run `ps-hub psn-auth` to renew."
            );
            let _ = self.platform.notify_desktop(&title, &body);
            let payload = PushNotificationPayload {
                title,
                body,
                tag: "ps-hub-token-renewal".to_string(),
                request_id: None,
                short_id: None,
                risk: None,
                urgent: false,
                url: "/".to_string(),
            };
            let _ = self.push.notify_custom(payload, PushUrgency::Normal).await;
            let _ = self
                .event_tx
                .send(HubEvent::TokenRenewalWarning { days_remaining });
        }

        Some(days_remaining)
    }

    pub fn spawn_background_tasks(
        self: &Arc<Self>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();

        // 1. Background expiry sweeper (every 5s)
        {
            let hub = Arc::clone(self);
            let mut rx = shutdown_rx.clone();
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(EXPIRY_SWEEP_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            if let Err(err) = hub.sweep_overdue_decisions() {
                                warn!("expiry sweeper error: {err}");
                            }
                        }
                        res = rx.changed() => {
                            if res.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                    }
                }
            }));
        }

        // 2. PSN bridge event relay + zero-idle polling loop + token renewal check
        if let Some(ref psn) = self.psn {
            // Relay PsnBridgeEvent into Hub waiters, SSE, and Web Push
            {
                let hub = Arc::clone(self);
                let mut bridge_rx = psn.subscribe_events();
                let mut rx = shutdown_rx.clone();
                handles.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            evt = bridge_rx.recv() => {
                                match evt {
                                    Ok(event) => hub.handle_psn_bridge_event(event).await,
                                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                        warn!("Hub PSN bridge relay lagged by {skipped} event(s)");
                                    }
                                    Err(broadcast::error::RecvError::Closed) => break,
                                }
                            }
                            res = rx.changed() => {
                                if res.is_err() || *rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }

            // Zero-idle smart PSN polling loop
            {
                let psn_clone = Arc::clone(psn);
                let rx = shutdown_rx.clone();
                handles.push(tokio::spawn(async move {
                    psn_clone.run_polling_loop(rx).await;
                }));
            }

            // 55-day PSN refresh token renewal warning check
            {
                let hub = Arc::clone(self);
                let mut rx = shutdown_rx;
                handles.push(tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(TOKEN_WARNING_CHECK_INTERVAL);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            _ = ticker.tick() => {
                                if let Some(days) = hub.check_psn_token_renewal().await {
                                    info!("PSN refresh token renewal warning: {days} day(s) remaining");
                                }
                            }
                            res = rx.changed() => {
                                if res.is_err() || *rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }
        } else {
            debug!("Hub started without PSN bridge; mobile PWA + Push + SSE only");
        }

        handles
    }

    fn insert_waiter(&self, id: String, tx: oneshot::Sender<DecisionResponse>) {
        if let Ok(mut waiters) = self.waiters.lock() {
            waiters.insert(id, tx);
        }
    }

    fn remove_waiter(&self, id: &str) -> Option<oneshot::Sender<DecisionResponse>> {
        self.waiters.lock().ok().and_then(|mut w| w.remove(id))
    }

    fn insert_psn_notified(&self, id: String) {
        if let Ok(mut set) = self.psn_notified_ids.lock() {
            set.insert(id);
        }
    }

    fn remove_psn_notified(&self, id: &str) -> bool {
        self.psn_notified_ids
            .lock()
            .map(|mut set| set.remove(id))
            .unwrap_or(false)
    }
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

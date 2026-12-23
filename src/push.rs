use crate::config::write_secret_file;
use crate::model::{DecisionRequest, RiskLevel};
use crate::store::{PushSubscriptionRecord, Store};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::warn;
use web_push::{
    ContentEncoding, HyperWebPushClient, PartialVapidSignatureBuilder, SubscriptionInfo, Urgency,
    VapidSignatureBuilder, WebPushClient, WebPushError, WebPushMessageBuilder,
};

const VAPID_FILE_NAME: &str = "vapid.json";
/// Apple rejects contacts on reserved TLDs (`.example`, `localhost`) with 403 `BadJwtToken`.
const DEFAULT_VAPID_SUBJECT: &str = "mailto:noreply@example.com";
/// Earlier default that Apple rejects; replaced on load without rotating the keypair, so
/// existing push subscriptions stay valid.
const REJECTED_VAPID_SUBJECT: &str = "mailto:noreply@ps-agent-hub.example";
const DEFAULT_PUSH_TTL_SECS: u32 = 300;

fn default_vapid_subject() -> String {
    DEFAULT_VAPID_SUBJECT.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VapidKeys {
    /// 32-byte raw P-256 private scalar, base64url (no padding, 43 chars).
    pub private_key: String,
    /// 65-byte uncompressed SEC1 P-256 public key, base64url (no padding, 87 chars).
    pub public_key: String,
    #[serde(default = "default_vapid_subject")]
    pub subject: String,
}

impl VapidKeys {
    pub fn file_path(home: &Path) -> PathBuf {
        home.join(VAPID_FILE_NAME)
    }

    pub fn load_or_generate(home: &Path) -> Result<Self> {
        let path = Self::file_path(home);
        match fs::read_to_string(&path) {
            Ok(raw) => {
                let mut keys: Self = serde_json::from_str(&raw)
                    .with_context(|| format!("failed to parse VAPID keys at {}", path.display()))?;
                let partial = VapidSignatureBuilder::from_base64_no_sub(&keys.private_key)
                    .map_err(|err| {
                        anyhow!("invalid VAPID private key in {}: {err}", path.display())
                    })?;
                let derived_pub = URL_SAFE_NO_PAD.encode(partial.get_public_key());
                let mut changed = false;
                if keys.public_key != derived_pub {
                    keys.public_key = derived_pub;
                    changed = true;
                }
                if keys.subject == REJECTED_VAPID_SUBJECT {
                    keys.subject = default_vapid_subject();
                    changed = true;
                }
                if changed {
                    keys.save(home)?;
                }
                Ok(keys)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let keys = Self::generate()?;
                keys.save(home)?;
                Ok(keys)
            }
            Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
        }
    }

    pub fn generate() -> Result<Self> {
        let mut rng = rand::rng();
        let mut scalar = [0u8; 32];
        for _ in 0..16 {
            rng.fill_bytes(&mut scalar);
            let private_key = URL_SAFE_NO_PAD.encode(scalar);
            if let Ok(partial) = VapidSignatureBuilder::from_base64_no_sub(&private_key) {
                let public_key = URL_SAFE_NO_PAD.encode(partial.get_public_key());
                return Ok(Self {
                    private_key,
                    public_key,
                    subject: default_vapid_subject(),
                });
            }
        }
        Err(anyhow!("failed to generate valid P-256 VAPID keypair"))
    }

    pub fn save(&self, home: &Path) -> Result<()> {
        let path = Self::file_path(home);
        let bytes = serde_json::to_vec_pretty(self).context("failed to serialize VAPID keys")?;
        write_secret_file(&path, &bytes)
    }

    pub fn partial_builder(&self) -> Result<PartialVapidSignatureBuilder> {
        VapidSignatureBuilder::from_base64_no_sub(&self.private_key)
            .map_err(|err| anyhow!("invalid VAPID private key: {err}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushUrgency {
    Normal,
    High,
}

impl From<PushUrgency> for Urgency {
    fn from(value: PushUrgency) -> Self {
        match value {
            PushUrgency::Normal => Urgency::Normal,
            PushUrgency::High => Urgency::High,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushNotificationPayload {
    pub title: String,
    pub body: String,
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<RiskLevel>,
    pub urgent: bool,
    pub url: String,
}

impl PushNotificationPayload {
    pub fn from_decision(req: &DecisionRequest, urgent: bool) -> Self {
        let raw_title = if urgent {
            format!(
                "[URGENT #{}] {} · {} ({})",
                req.short_id,
                req.agent.display_name(),
                req.project_name,
                req.risk.short_label()
            )
        } else {
            format!(
                "[#{}] {} · {} ({})",
                req.short_id,
                req.agent.display_name(),
                req.project_name,
                req.risk.short_label()
            )
        };
        Self {
            title: truncate_chars(&raw_title, 100),
            body: truncate_chars(&req.summary, 240),
            tag: format!("ps-hub-{}", req.id),
            request_id: Some(req.id.clone()),
            short_id: Some(req.short_id),
            risk: Some(req.risk),
            urgent,
            url: format!("/#decision-{}", req.id),
        }
    }
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    if max_chars <= 3 {
        return input.chars().take(max_chars).collect();
    }
    let prefix: String = input.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

#[derive(Debug, thiserror::Error)]
pub enum PushSendError {
    #[error("push subscription expired (HTTP 404/410)")]
    Expired,
    #[error("web push delivery failed: {0}")]
    Failed(String),
}

#[async_trait]
pub trait PushDispatcher: Send + Sync {
    async fn send(
        &self,
        sub: &PushSubscriptionRecord,
        payload: &PushNotificationPayload,
        urgency: PushUrgency,
    ) -> std::result::Result<(), PushSendError>;
}

pub struct RealPushDispatcher {
    partial_vapid: PartialVapidSignatureBuilder,
    subject: String,
    client: HyperWebPushClient,
}

impl RealPushDispatcher {
    pub fn new(keys: &VapidKeys) -> Result<Self> {
        let partial_vapid = keys.partial_builder()?;
        let client = HyperWebPushClient::new()
            .map_err(|err| anyhow!("failed to initialize HyperWebPushClient: {err}"))?;
        Ok(Self {
            partial_vapid,
            subject: keys.subject.clone(),
            client,
        })
    }
}

#[async_trait]
impl PushDispatcher for RealPushDispatcher {
    async fn send(
        &self,
        sub: &PushSubscriptionRecord,
        payload: &PushNotificationPayload,
        urgency: PushUrgency,
    ) -> std::result::Result<(), PushSendError> {
        let sub_info =
            SubscriptionInfo::new(sub.endpoint.clone(), sub.p256dh.clone(), sub.auth.clone());

        let mut sig_builder = self.partial_vapid.clone().add_sub_info(&sub_info);
        sig_builder.add_claim("sub", self.subject.as_str());
        let signature = sig_builder
            .build()
            .map_err(|err| PushSendError::Failed(format!("VAPID signature failed: {err}")))?;

        let content = serde_json::to_vec(payload)
            .map_err(|err| PushSendError::Failed(format!("serialize push payload: {err}")))?;

        let mut msg_builder = WebPushMessageBuilder::new(&sub_info);
        msg_builder.set_payload(ContentEncoding::Aes128Gcm, &content);
        msg_builder.set_vapid_signature(signature);
        msg_builder.set_ttl(DEFAULT_PUSH_TTL_SECS);
        msg_builder.set_urgency(urgency.into());

        let msg = msg_builder
            .build()
            .map_err(|err| PushSendError::Failed(format!("build WebPushMessage failed: {err}")))?;

        match self.client.send(msg).await {
            Ok(()) => Ok(()),
            Err(WebPushError::EndpointNotFound(_) | WebPushError::EndpointNotValid(_)) => {
                Err(PushSendError::Expired)
            }
            Err(err) => Err(PushSendError::Failed(err.to_string())),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPushDispatcher;

#[async_trait]
impl PushDispatcher for NoopPushDispatcher {
    async fn send(
        &self,
        _sub: &PushSubscriptionRecord,
        _payload: &PushNotificationPayload,
        _urgency: PushUrgency,
    ) -> std::result::Result<(), PushSendError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PushBroadcastReport {
    pub attempted: usize,
    pub sent: usize,
    pub pruned: usize,
    pub failed: usize,
}

pub struct WebPushService {
    keys: VapidKeys,
    store: Arc<Store>,
    dispatcher: Arc<dyn PushDispatcher>,
}

impl WebPushService {
    pub fn new(home: &Path, store: Arc<Store>) -> Result<Self> {
        let keys = VapidKeys::load_or_generate(home)?;
        let dispatcher: Arc<dyn PushDispatcher> = Arc::new(RealPushDispatcher::new(&keys)?);
        Ok(Self {
            keys,
            store,
            dispatcher,
        })
    }

    pub fn with_dispatcher(
        home: &Path,
        store: Arc<Store>,
        dispatcher: Arc<dyn PushDispatcher>,
    ) -> Result<Self> {
        let keys = VapidKeys::load_or_generate(home)?;
        Ok(Self {
            keys,
            store,
            dispatcher,
        })
    }

    pub fn noop(home: &Path, store: Arc<Store>) -> Result<Self> {
        Self::with_dispatcher(home, store, Arc::new(NoopPushDispatcher))
    }

    pub fn public_key(&self) -> &str {
        &self.keys.public_key
    }

    pub fn subscribe(&self, sub: &PushSubscriptionRecord) -> Result<()> {
        self.store.save_push_subscription(sub)
    }

    pub async fn notify_decision(
        &self,
        req: &DecisionRequest,
        urgent: bool,
    ) -> PushBroadcastReport {
        let payload = PushNotificationPayload::from_decision(req, urgent);
        let urgency = if urgent || req.risk == RiskLevel::High {
            PushUrgency::High
        } else {
            PushUrgency::Normal
        };
        self.broadcast_payload(&payload, urgency).await
    }

    pub async fn notify_custom(
        &self,
        payload: PushNotificationPayload,
        urgency: PushUrgency,
    ) -> PushBroadcastReport {
        self.broadcast_payload(&payload, urgency).await
    }

    async fn broadcast_payload(
        &self,
        payload: &PushNotificationPayload,
        urgency: PushUrgency,
    ) -> PushBroadcastReport {
        let subs = match self.store.list_push_subscriptions() {
            Ok(list) => list,
            Err(err) => {
                warn!("WebPushService failed to list subscriptions: {err}");
                return PushBroadcastReport::default();
            }
        };

        let mut report = PushBroadcastReport::default();
        for sub in subs {
            report.attempted += 1;
            match self.dispatcher.send(&sub, payload, urgency).await {
                Ok(()) => {
                    report.sent += 1;
                }
                Err(PushSendError::Expired) => {
                    report.pruned += 1;
                    if let Err(err) = self.store.delete_push_subscription(&sub.endpoint) {
                        warn!(
                            "failed to prune expired push subscription {}: {err}",
                            sub.endpoint
                        );
                    }
                }
                Err(PushSendError::Failed(msg)) => {
                    report.failed += 1;
                    warn!("WebPush delivery error for {}: {msg}", sub.endpoint);
                }
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn vapid_keys_generate_persist_and_reload() {
        let tmp = TempDir::new().unwrap();
        let keys1 = VapidKeys::load_or_generate(tmp.path()).unwrap();
        assert_eq!(keys1.private_key.len(), 43);
        assert_eq!(keys1.public_key.len(), 87);
        assert_eq!(keys1.subject, "mailto:noreply@example.com");

        let keys2 = VapidKeys::load_or_generate(tmp.path()).unwrap();
        assert_eq!(keys1, keys2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(VapidKeys::file_path(tmp.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn rejected_vapid_subject_is_migrated_without_rotating_keys() {
        let tmp = TempDir::new().unwrap();
        let mut old = VapidKeys::generate().unwrap();
        old.subject = REJECTED_VAPID_SUBJECT.to_string();
        old.save(tmp.path()).unwrap();

        let migrated = VapidKeys::load_or_generate(tmp.path()).unwrap();
        assert_eq!(migrated.subject, DEFAULT_VAPID_SUBJECT);
        assert_eq!(migrated.private_key, old.private_key);
        assert_eq!(migrated.public_key, old.public_key);

        let on_disk: VapidKeys =
            serde_json::from_str(&fs::read_to_string(VapidKeys::file_path(tmp.path())).unwrap())
                .unwrap();
        assert_eq!(on_disk, migrated);
    }

    #[test]
    fn custom_vapid_subject_is_preserved() {
        let tmp = TempDir::new().unwrap();
        let mut keys = VapidKeys::generate().unwrap();
        keys.subject = "mailto:ops@example.org".to_string();
        keys.save(tmp.path()).unwrap();
        assert_eq!(VapidKeys::load_or_generate(tmp.path()).unwrap(), keys);
    }
}

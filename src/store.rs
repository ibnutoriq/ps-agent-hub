use crate::config::ensure_secure_dir;
use crate::model::{
    AgentKind, DecisionAction, DecisionKind, DecisionRequest, DecisionResponse, RequestStatus,
    ResponseSource, RiskLevel, SessionGrant,
};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const SHORT_ID_RESET_IDLE_MS: i64 = 3_600_000;
const META_LAST_SHORT_ID: &str = "last_short_id";
const META_LAST_DECISION_AT: &str = "last_decision_at";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS decisions (
    id TEXT PRIMARY KEY,
    short_id INTEGER NOT NULL,
    agent TEXT NOT NULL,
    kind TEXT NOT NULL,
    session_id TEXT NOT NULL,
    project_name TEXT NOT NULL,
    tool_name TEXT,
    scope_pattern TEXT,
    summary TEXT NOT NULL,
    detail TEXT NOT NULL,
    options_json TEXT,
    risk TEXT NOT NULL,
    blocking INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL,
    response_action TEXT,
    response_selected_option INTEGER,
    response_text TEXT,
    response_source TEXT,
    resolved_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_decisions_status
    ON decisions(status, created_at);

CREATE INDEX IF NOT EXISTS idx_decisions_short_id
    ON decisions(short_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_decisions_created_at
    ON decisions(created_at DESC);

CREATE TABLE IF NOT EXISTS session_grants (
    id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    session_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    scope_pattern TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_grants_lookup
    ON session_grants(agent, session_id, tool_name);

CREATE TABLE IF NOT EXISTS pairing_tokens (
    token TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    cookie TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    user_agent TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

const SELECT_DECISION_COLUMNS: &str = r#"
    id, short_id, agent, kind, session_id, project_name, tool_name, scope_pattern,
    summary, detail, options_json, risk, blocking, created_at, expires_at, status,
    response_action, response_selected_option, response_text, response_source, resolved_at
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewDecision {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub agent: AgentKind,
    pub kind: DecisionKind,
    pub session_id: String,
    pub project_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_pattern: Option<String>,
    pub summary: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    pub risk: RiskLevel,
    pub blocking: bool,
    pub ttl_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // short-lived return value; boxing would only add noise
pub enum ResolveOutcome {
    Resolved(DecisionRequest),
    AlreadyResolved,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub request: DecisionRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<DecisionResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSubscriptionRecord {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub created_at: i64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_secure_dir(parent)?;
            }
        }

        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open SQLite database {}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .context("failed to set SQLite busy_timeout")?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
        )
        .context("failed to configure SQLite PRAGMAs")?;
        conn.execute_batch(SCHEMA_SQL)
            .context("failed to initialize SQLite schema")?;

        #[cfg(unix)]
        if db_path.exists() {
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(db_path, perms).with_context(|| {
                format!("failed to set 0600 permissions on {}", db_path.display())
            })?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|err| anyhow!("SQLite store mutex poisoned: {err}"))
    }

    pub fn create_decision(&self, req: NewDecision) -> Result<DecisionRequest> {
        self.create_decision_at(req, now_ms())
    }

    pub fn create_decision_at(&self, req: NewDecision, now_ms: i64) -> Result<DecisionRequest> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("failed to begin immediate transaction for create_decision")?;

        let pending_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM decisions WHERE status = 'PENDING'",
                [],
                |row| row.get(0),
            )
            .context("failed to count pending decisions")?;

        let last_short_id: u32 = get_meta_tx(&tx, META_LAST_SHORT_ID)?
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let last_decision_at: Option<i64> =
            get_meta_tx(&tx, META_LAST_DECISION_AT)?.and_then(|v| v.parse::<i64>().ok());

        let short_id = if pending_count == 0
            && last_decision_at
                .is_some_and(|last| now_ms.saturating_sub(last) > SHORT_ID_RESET_IDLE_MS)
        {
            1
        } else {
            last_short_id.saturating_add(1).max(1)
        };

        set_meta_tx(&tx, META_LAST_SHORT_ID, &short_id.to_string())?;
        set_meta_tx(&tx, META_LAST_DECISION_AT, &now_ms.to_string())?;

        let id = req.id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let expires_at = now_ms.saturating_add(req.ttl_ms);
        let options_json = req
            .options
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .context("failed to serialize decision options")?;

        tx.execute(
            r#"
            INSERT INTO decisions (
                id, short_id, agent, kind, session_id, project_name, tool_name, scope_pattern,
                summary, detail, options_json, risk, blocking, created_at, expires_at, status
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13, ?14, ?15, 'PENDING'
            )
            "#,
            params![
                id,
                i64::from(short_id),
                req.agent.as_str(),
                decision_kind_to_str(req.kind),
                req.session_id,
                req.project_name,
                req.tool_name,
                req.scope_pattern,
                req.summary,
                req.detail,
                options_json,
                risk_level_to_str(req.risk),
                i64::from(req.blocking),
                now_ms,
                expires_at,
            ],
        )
        .context("failed to insert decision")?;

        tx.commit().context("failed to commit create_decision")?;

        Ok(DecisionRequest {
            id,
            short_id,
            agent: req.agent,
            kind: req.kind,
            session_id: req.session_id,
            project_name: req.project_name,
            tool_name: req.tool_name,
            scope_pattern: req.scope_pattern,
            summary: req.summary,
            detail: req.detail,
            options: req.options,
            risk: req.risk,
            blocking: req.blocking,
            created_at: now_ms,
            expires_at,
            status: RequestStatus::Pending,
        })
    }

    pub fn resolve_decision(&self, id: &str, resp: &DecisionResponse) -> Result<ResolveOutcome> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("failed to begin immediate transaction for resolve_decision")?;

        let rows_affected = tx
            .execute(
                r#"
                UPDATE decisions
                SET status = 'RESOLVED',
                    response_action = ?2,
                    response_selected_option = ?3,
                    response_text = ?4,
                    response_source = ?5,
                    resolved_at = ?6
                WHERE id = ?1 AND status = 'PENDING'
                "#,
                params![
                    id,
                    decision_action_to_str(resp.action),
                    resp.selected_option.map(i64::from),
                    resp.text,
                    response_source_to_str(resp.source),
                    resp.resolved_at,
                ],
            )
            .context("failed to execute atomic resolve_decision UPDATE")?;

        let outcome = if rows_affected == 1 {
            let query = format!("SELECT {SELECT_DECISION_COLUMNS} FROM decisions WHERE id = ?1");
            let record = tx
                .query_row(&query, params![id], row_to_decision_record)
                .context("failed to fetch resolved decision")?;
            ResolveOutcome::Resolved(record.request)
        } else {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM decisions WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .optional()
                .context("failed to check decision existence")?;
            if exists.is_some() {
                ResolveOutcome::AlreadyResolved
            } else {
                ResolveOutcome::NotFound
            }
        };

        tx.commit().context("failed to commit resolve_decision")?;
        Ok(outcome)
    }

    pub fn list_pending(&self) -> Result<Vec<DecisionRequest>> {
        let conn = self.lock_conn()?;
        let query = format!(
            "SELECT {SELECT_DECISION_COLUMNS} FROM decisions WHERE status = 'PENDING' ORDER BY created_at ASC, short_id ASC"
        );
        let mut stmt = conn
            .prepare(&query)
            .context("failed to prepare list_pending query")?;
        let rows = stmt
            .query_map([], row_to_decision_record)
            .context("failed to execute list_pending query")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode pending decision")?.request);
        }
        Ok(out)
    }

    pub fn list_recent(&self, limit: usize) -> Result<Vec<DecisionRecord>> {
        let conn = self.lock_conn()?;
        let query = format!(
            "SELECT {SELECT_DECISION_COLUMNS} FROM decisions ORDER BY created_at DESC LIMIT ?1"
        );
        let mut stmt = conn
            .prepare(&query)
            .context("failed to prepare list_recent query")?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(params![limit_i64], row_to_decision_record)
            .context("failed to execute list_recent query")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode recent decision")?);
        }
        Ok(out)
    }

    pub fn get_by_short_id(&self, short_id: u32) -> Result<Option<DecisionRequest>> {
        let conn = self.lock_conn()?;
        let query = format!(
            "SELECT {SELECT_DECISION_COLUMNS} FROM decisions WHERE short_id = ?1 ORDER BY CASE WHEN status = 'PENDING' THEN 0 ELSE 1 END, created_at DESC LIMIT 1"
        );
        let record = conn
            .query_row(&query, params![i64::from(short_id)], row_to_decision_record)
            .optional()
            .context("failed to query decision by short_id")?;
        Ok(record.map(|r| r.request))
    }

    pub fn get_decision(&self, id: &str) -> Result<Option<DecisionRecord>> {
        let conn = self.lock_conn()?;
        let query = format!("SELECT {SELECT_DECISION_COLUMNS} FROM decisions WHERE id = ?1");
        conn.query_row(&query, params![id], row_to_decision_record)
            .optional()
            .context("failed to query decision by id")
    }

    pub fn expire_overdue(&self, now_ms: i64) -> Result<Vec<DecisionRequest>> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("failed to begin immediate transaction for expire_overdue")?;

        let query = format!(
            "SELECT {SELECT_DECISION_COLUMNS} FROM decisions WHERE status = 'PENDING' AND expires_at <= ?1 ORDER BY created_at ASC"
        );
        let mut expired = Vec::new();
        {
            let mut stmt = tx
                .prepare(&query)
                .context("failed to prepare expire_overdue SELECT")?;
            let rows = stmt
                .query_map(params![now_ms], row_to_decision_record)
                .context("failed to execute expire_overdue SELECT")?;
            for row in rows {
                let mut req = row.context("failed to decode overdue decision")?.request;
                req.status = RequestStatus::Expired;
                expired.push(req);
            }
        }

        if !expired.is_empty() {
            tx.execute(
                r#"
                UPDATE decisions
                SET status = 'EXPIRED',
                    response_source = 'timeout',
                    resolved_at = ?1
                WHERE status = 'PENDING' AND expires_at <= ?1
                "#,
                params![now_ms],
            )
            .context("failed to mark overdue decisions EXPIRED")?;
        }

        tx.commit().context("failed to commit expire_overdue")?;
        Ok(expired)
    }

    pub fn add_session_grant(&self, grant: SessionGrant) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO session_grants (id, agent, session_id, tool_name, scope_pattern, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(id) DO UPDATE SET
                agent = excluded.agent,
                session_id = excluded.session_id,
                tool_name = excluded.tool_name,
                scope_pattern = excluded.scope_pattern,
                created_at = excluded.created_at
            "#,
            params![
                grant.id,
                grant.agent.as_str(),
                grant.session_id,
                grant.tool_name,
                grant.scope_pattern,
                grant.created_at,
            ],
        )
        .context("failed to insert session grant")?;
        Ok(())
    }

    pub fn has_matching_grant(
        &self,
        agent: AgentKind,
        session_id: &str,
        tool_name: &str,
        scope_pattern: Option<&str>,
        risk: RiskLevel,
    ) -> Result<bool> {
        // Hard safety rule: HIGH risk requests MUST ALWAYS bypass session grants.
        if risk == RiskLevel::High {
            return Ok(false);
        }

        let conn = self.lock_conn()?;
        let matched: Option<i64> = conn
            .query_row(
                r#"
                SELECT 1 FROM session_grants
                WHERE agent = ?1
                  AND session_id = ?2
                  AND tool_name = ?3
                  AND (scope_pattern IS NULL OR scope_pattern = ?4)
                LIMIT 1
                "#,
                params![agent.as_str(), session_id, tool_name, scope_pattern],
                |row| row.get(0),
            )
            .optional()
            .context("failed to query matching session grant")?;
        Ok(matched.is_some())
    }

    pub fn list_grants(&self) -> Result<Vec<SessionGrant>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, agent, session_id, tool_name, scope_pattern, created_at FROM session_grants ORDER BY created_at DESC",
            )
            .context("failed to prepare list_grants query")?;
        let rows = stmt
            .query_map([], |row| {
                let agent_raw: String = row.get(1)?;
                let agent = AgentKind::from_str(&agent_raw).map_err(|err| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            err.to_string(),
                        )),
                    )
                })?;
                Ok(SessionGrant {
                    id: row.get(0)?,
                    agent,
                    session_id: row.get(2)?,
                    tool_name: row.get(3)?,
                    scope_pattern: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })
            .context("failed to execute list_grants query")?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode session grant")?);
        }
        Ok(out)
    }

    pub fn revoke_grant(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let rows = conn
            .execute("DELETE FROM session_grants WHERE id = ?1", params![id])
            .context("failed to revoke session grant")?;
        Ok(rows > 0)
    }

    pub fn create_pairing_token(&self, ttl_ms: i64) -> Result<String> {
        self.create_pairing_token_at(ttl_ms, now_ms())
    }

    pub fn create_pairing_token_at(&self, ttl_ms: i64, now_ms: i64) -> Result<String> {
        let token = generate_random_token();
        let expires_at = now_ms.saturating_add(ttl_ms);
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO pairing_tokens (token, created_at, expires_at) VALUES (?1, ?2, ?3)",
            params![hash_token(&token), now_ms, expires_at],
        )
        .context("failed to insert pairing token")?;
        Ok(token)
    }

    pub fn consume_pairing_token(
        &self,
        token: &str,
        session_ttl_ms: i64,
    ) -> Result<Option<String>> {
        self.consume_pairing_token_at(token, session_ttl_ms, now_ms())
    }

    pub fn consume_pairing_token_at(
        &self,
        token: &str,
        session_ttl_ms: i64,
        now_ms: i64,
    ) -> Result<Option<String>> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("failed to begin immediate transaction for consume_pairing_token")?;

        let deleted = tx
            .execute(
                "DELETE FROM pairing_tokens WHERE token = ?1 AND expires_at > ?2",
                params![hash_token(token), now_ms],
            )
            .context("failed to atomically consume pairing token")?;

        if deleted != 1 {
            tx.commit()
                .context("failed to commit empty consume_pairing_token")?;
            return Ok(None);
        }

        let cookie = generate_random_token();
        let session_expires_at = now_ms.saturating_add(session_ttl_ms);
        tx.execute(
            "INSERT INTO sessions (cookie, created_at, expires_at) VALUES (?1, ?2, ?3)",
            params![hash_token(&cookie), now_ms, session_expires_at],
        )
        .context("failed to insert session cookie")?;

        tx.commit()
            .context("failed to commit consume_pairing_token")?;
        Ok(Some(cookie))
    }

    pub fn validate_session_cookie(&self, cookie: &str) -> Result<bool> {
        self.validate_session_cookie_at(cookie, now_ms())
    }

    pub fn validate_session_cookie_at(&self, cookie: &str, now_ms: i64) -> Result<bool> {
        let conn = self.lock_conn()?;
        let valid: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sessions WHERE cookie = ?1 AND expires_at > ?2 LIMIT 1",
                params![hash_token(cookie), now_ms],
                |row| row.get(0),
            )
            .optional()
            .context("failed to validate session cookie")?;
        Ok(valid.is_some())
    }

    pub fn save_push_subscription(&self, sub: &PushSubscriptionRecord) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO push_subscriptions (endpoint, p256dh, auth, user_agent, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(endpoint) DO UPDATE SET
                p256dh = excluded.p256dh,
                auth = excluded.auth,
                user_agent = excluded.user_agent,
                created_at = excluded.created_at
            "#,
            params![
                sub.endpoint,
                sub.p256dh,
                sub.auth,
                sub.user_agent,
                sub.created_at,
            ],
        )
        .context("failed to save push subscription")?;
        Ok(())
    }

    pub fn list_push_subscriptions(&self) -> Result<Vec<PushSubscriptionRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT endpoint, p256dh, auth, user_agent, created_at FROM push_subscriptions ORDER BY created_at DESC",
            )
            .context("failed to prepare list_push_subscriptions query")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PushSubscriptionRecord {
                    endpoint: row.get(0)?,
                    p256dh: row.get(1)?,
                    auth: row.get(2)?,
                    user_agent: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .context("failed to execute list_push_subscriptions query")?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("failed to decode push subscription")?);
        }
        Ok(out)
    }

    pub fn delete_push_subscription(&self, endpoint: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let rows = conn
            .execute(
                "DELETE FROM push_subscriptions WHERE endpoint = ?1",
                params![endpoint],
            )
            .context("failed to delete push subscription")?;
        Ok(rows > 0)
    }
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn generate_random_token() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Hex-encoded SHA-256 digest of a pairing token or session cookie.
///
/// Only this digest is persisted, so a leaked database cannot be replayed as a login. A plain
/// (unsalted, fast) hash is sufficient because the inputs are 256-bit random values.
fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn get_meta_tx(tx: &rusqlite::Transaction<'_>, key: &str) -> Result<Option<String>> {
    tx.query_row(
        "SELECT value FROM meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )
    .optional()
    .with_context(|| format!("failed to read meta key '{key}'"))
}

fn set_meta_tx(tx: &rusqlite::Transaction<'_>, key: &str, value: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .with_context(|| format!("failed to write meta key '{key}'"))?;
    Ok(())
}

fn sql_conversion_err(col: usize, msg: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        col,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            msg.into(),
        )),
    )
}

fn row_to_decision_record(row: &Row<'_>) -> rusqlite::Result<DecisionRecord> {
    let id: String = row.get(0)?;
    let short_id_raw: i64 = row.get(1)?;
    let short_id = u32::try_from(short_id_raw)
        .map_err(|_| sql_conversion_err(1, format!("invalid short_id: {short_id_raw}")))?;

    let agent_raw: String = row.get(2)?;
    let agent =
        AgentKind::from_str(&agent_raw).map_err(|err| sql_conversion_err(2, err.to_string()))?;

    let kind_raw: String = row.get(3)?;
    let kind = decision_kind_from_str(&kind_raw)
        .ok_or_else(|| sql_conversion_err(3, format!("unknown decision kind: {kind_raw}")))?;

    let options_json: Option<String> = row.get(10)?;
    let options = match options_json {
        Some(raw) => Some(
            serde_json::from_str::<Vec<String>>(&raw)
                .map_err(|err| sql_conversion_err(10, err.to_string()))?,
        ),
        None => None,
    };

    let risk_raw: String = row.get(11)?;
    let risk = risk_level_from_str(&risk_raw)
        .ok_or_else(|| sql_conversion_err(11, format!("unknown risk level: {risk_raw}")))?;

    let blocking_raw: i64 = row.get(12)?;
    let status_raw: String = row.get(15)?;
    let status = request_status_from_str(&status_raw)
        .ok_or_else(|| sql_conversion_err(15, format!("unknown status: {status_raw}")))?;

    let request = DecisionRequest {
        id: id.clone(),
        short_id,
        agent,
        kind,
        session_id: row.get(4)?,
        project_name: row.get(5)?,
        tool_name: row.get(6)?,
        scope_pattern: row.get(7)?,
        summary: row.get(8)?,
        detail: row.get(9)?,
        options,
        risk,
        blocking: blocking_raw != 0,
        created_at: row.get(13)?,
        expires_at: row.get(14)?,
        status,
    };

    let response_action_raw: Option<String> = row.get(16)?;
    let response = match response_action_raw {
        Some(action_raw) => {
            let action = decision_action_from_str(&action_raw).ok_or_else(|| {
                sql_conversion_err(16, format!("unknown response action: {action_raw}"))
            })?;
            let selected_raw: Option<i64> = row.get(17)?;
            let selected_option = selected_raw
                .map(|v| {
                    u32::try_from(v).map_err(|_| {
                        sql_conversion_err(17, format!("invalid selected_option: {v}"))
                    })
                })
                .transpose()?;
            let text: Option<String> = row.get(18)?;
            let source_raw: String = row.get(19)?;
            let source = response_source_from_str(&source_raw).ok_or_else(|| {
                sql_conversion_err(19, format!("unknown response source: {source_raw}"))
            })?;
            let resolved_at: i64 = row.get(20)?;
            Some(DecisionResponse {
                request_id: id,
                action,
                selected_option,
                text,
                source,
                resolved_at,
            })
        }
        None => None,
    };

    Ok(DecisionRecord { request, response })
}

fn decision_kind_to_str(kind: DecisionKind) -> &'static str {
    match kind {
        DecisionKind::ToolApproval => "tool_approval",
        DecisionKind::UserQuestion => "user_question",
        DecisionKind::TurnStopQuestion => "turn_stop_question",
        DecisionKind::TurnStopInfo => "turn_stop_info",
    }
}

fn decision_kind_from_str(s: &str) -> Option<DecisionKind> {
    match s {
        "tool_approval" => Some(DecisionKind::ToolApproval),
        "user_question" => Some(DecisionKind::UserQuestion),
        "turn_stop_question" => Some(DecisionKind::TurnStopQuestion),
        "turn_stop_info" => Some(DecisionKind::TurnStopInfo),
        _ => None,
    }
}

fn risk_level_to_str(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Low => "low",
        RiskLevel::Medium => "medium",
        RiskLevel::High => "high",
    }
}

fn risk_level_from_str(s: &str) -> Option<RiskLevel> {
    match s.to_ascii_lowercase().as_str() {
        "low" => Some(RiskLevel::Low),
        "medium" => Some(RiskLevel::Medium),
        "high" => Some(RiskLevel::High),
        _ => None,
    }
}

fn request_status_from_str(s: &str) -> Option<RequestStatus> {
    match s.to_ascii_uppercase().as_str() {
        "PENDING" => Some(RequestStatus::Pending),
        "RESOLVED" => Some(RequestStatus::Resolved),
        "EXPIRED" => Some(RequestStatus::Expired),
        "CANCELLED" => Some(RequestStatus::Cancelled),
        _ => None,
    }
}

fn decision_action_to_str(action: DecisionAction) -> &'static str {
    match action {
        DecisionAction::Allow => "allow",
        DecisionAction::AllowSession => "allow_session",
        DecisionAction::Deny => "deny",
        DecisionAction::Answer => "answer",
        DecisionAction::Continue => "continue",
        DecisionAction::DeferLocal => "defer_local",
    }
}

fn decision_action_from_str(s: &str) -> Option<DecisionAction> {
    match s {
        "allow" => Some(DecisionAction::Allow),
        "allow_session" => Some(DecisionAction::AllowSession),
        "deny" => Some(DecisionAction::Deny),
        "answer" => Some(DecisionAction::Answer),
        "continue" => Some(DecisionAction::Continue),
        "defer_local" => Some(DecisionAction::DeferLocal),
        _ => None,
    }
}

fn response_source_to_str(source: ResponseSource) -> &'static str {
    match source {
        ResponseSource::PlayStation => "playstation",
        ResponseSource::Iphone => "iphone",
        ResponseSource::MacCli => "mac_cli",
        ResponseSource::SessionGrant => "session_grant",
        ResponseSource::Timeout => "timeout",
    }
}

fn response_source_from_str(s: &str) -> Option<ResponseSource> {
    match s {
        "playstation" | "ps5" => Some(ResponseSource::PlayStation),
        "iphone" => Some(ResponseSource::Iphone),
        "mac_cli" => Some(ResponseSource::MacCli),
        "session_grant" => Some(ResponseSource::SessionGrant),
        "timeout" => Some(ResponseSource::Timeout),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use tempfile::TempDir;

    fn sample_decision(id: Option<&str>, risk: RiskLevel) -> NewDecision {
        NewDecision {
            id: id.map(ToString::to_string),
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-1".to_string(),
            project_name: "demo-app".to_string(),
            tool_name: Some("Bash".to_string()),
            scope_pattern: Some("npm test".to_string()),
            summary: "Run: npm test".to_string(),
            detail: "npm test".to_string(),
            options: None,
            risk,
            blocking: true,
            ttl_ms: 540_000,
        }
    }

    #[test]
    fn atomic_race_guard_only_first_resolver_wins() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("hub.db");
        let store = Store::open(&db_path).expect("open store");

        let created = store
            .create_decision_at(
                sample_decision(Some("dec-race-1"), RiskLevel::Medium),
                1_000,
            )
            .expect("create decision");
        assert_eq!(created.status, RequestStatus::Pending);

        // Open two independent connections to exercise real SQLite WAL concurrency
        // and the atomic `WHERE id = ?1 AND status = 'PENDING'` guard.
        let db_a = db_path.clone();
        let db_b = db_path.clone();
        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);

        let t1 = thread::spawn(move || {
            let s = Store::open(&db_a).expect("open store a");
            let resp = DecisionResponse {
                request_id: "dec-race-1".to_string(),
                action: DecisionAction::Allow,
                selected_option: None,
                text: None,
                source: ResponseSource::PlayStation,
                resolved_at: 2_000,
            };
            b1.wait();
            s.resolve_decision("dec-race-1", &resp).expect("resolve a")
        });

        let t2 = thread::spawn(move || {
            let s = Store::open(&db_b).expect("open store b");
            let resp = DecisionResponse {
                request_id: "dec-race-1".to_string(),
                action: DecisionAction::Deny,
                selected_option: None,
                text: Some("denied".to_string()),
                source: ResponseSource::Iphone,
                resolved_at: 2_001,
            };
            b2.wait();
            s.resolve_decision("dec-race-1", &resp).expect("resolve b")
        });

        let r1 = t1.join().expect("join t1");
        let r2 = t2.join().expect("join t2");

        let resolved_count = [&r1, &r2]
            .iter()
            .filter(|r| matches!(r, ResolveOutcome::Resolved(_)))
            .count();
        let already_count = [&r1, &r2]
            .iter()
            .filter(|r| matches!(r, ResolveOutcome::AlreadyResolved))
            .count();

        assert_eq!(
            resolved_count, 1,
            "expected exactly 1 winner: {r1:?}, {r2:?}"
        );
        assert_eq!(
            already_count, 1,
            "expected exactly 1 AlreadyResolved: {r1:?}, {r2:?}"
        );

        let stored = store
            .get_decision("dec-race-1")
            .expect("get decision")
            .expect("decision exists");
        assert_eq!(stored.request.status, RequestStatus::Resolved);
        assert!(stored.response.is_some());

        let missing = store
            .resolve_decision(
                "does-not-exist",
                &DecisionResponse {
                    request_id: "does-not-exist".to_string(),
                    action: DecisionAction::Allow,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::MacCli,
                    resolved_at: 3_000,
                },
            )
            .expect("resolve missing");
        assert_eq!(missing, ResolveOutcome::NotFound);
    }

    #[test]
    fn session_grant_matches_medium_but_always_bypasses_high_risk() {
        let tmp = TempDir::new().expect("tempdir");
        let store = Store::open(&tmp.path().join("hub.db")).expect("open store");

        let grant = SessionGrant {
            id: "grant-1".to_string(),
            agent: AgentKind::Claude,
            session_id: "sess-1".to_string(),
            tool_name: "Bash".to_string(),
            scope_pattern: Some("npm test".to_string()),
            created_at: 10_000,
        };
        store.add_session_grant(grant.clone()).expect("add grant");

        let grants = store.list_grants().expect("list grants");
        assert_eq!(grants, vec![grant]);

        assert!(
            store
                .has_matching_grant(
                    AgentKind::Claude,
                    "sess-1",
                    "Bash",
                    Some("npm test"),
                    RiskLevel::Low,
                )
                .expect("check low"),
            "LOW risk should match grant"
        );
        assert!(
            store
                .has_matching_grant(
                    AgentKind::Claude,
                    "sess-1",
                    "Bash",
                    Some("npm test"),
                    RiskLevel::Medium,
                )
                .expect("check medium"),
            "MEDIUM risk should match grant"
        );
        assert!(
            !store
                .has_matching_grant(
                    AgentKind::Claude,
                    "sess-1",
                    "Bash",
                    Some("npm test"),
                    RiskLevel::High,
                )
                .expect("check high"),
            "HIGH risk MUST ALWAYS bypass session grants"
        );
        assert!(
            !store
                .has_matching_grant(
                    AgentKind::Claude,
                    "sess-1",
                    "Bash",
                    Some("npm run build"),
                    RiskLevel::Medium,
                )
                .expect("check different scope"),
            "different scope_pattern must not match"
        );

        assert!(store.revoke_grant("grant-1").expect("revoke grant"));
        assert!(!store.revoke_grant("grant-1").expect("revoke again"));
        assert!(
            !store
                .has_matching_grant(
                    AgentKind::Claude,
                    "sess-1",
                    "Bash",
                    Some("npm test"),
                    RiskLevel::Medium,
                )
                .expect("check after revoke"),
            "revoked grant must not match"
        );
    }

    #[test]
    fn short_id_increments_and_resets_after_idle() {
        let tmp = TempDir::new().expect("tempdir");
        let store = Store::open(&tmp.path().join("hub.db")).expect("open store");

        let t0 = 1_700_000_000_000_i64;
        let d1 = store
            .create_decision_at(sample_decision(Some("d1"), RiskLevel::Low), t0)
            .expect("create d1");
        assert_eq!(d1.short_id, 1);

        let d2 = store
            .create_decision_at(sample_decision(Some("d2"), RiskLevel::Low), t0 + 10_000)
            .expect("create d2");
        assert_eq!(d2.short_id, 2);

        // Resolve both so the pending queue becomes empty.
        for id in ["d1", "d2"] {
            let outcome = store
                .resolve_decision(
                    id,
                    &DecisionResponse {
                        request_id: id.to_string(),
                        action: DecisionAction::Allow,
                        selected_option: None,
                        text: None,
                        source: ResponseSource::PlayStation,
                        resolved_at: t0 + 20_000,
                    },
                )
                .expect("resolve");
            assert!(matches!(outcome, ResolveOutcome::Resolved(_)));
        }

        // Still within 3600s idle window -> continues to #3.
        let d3 = store
            .create_decision_at(
                sample_decision(Some("d3"), RiskLevel::Low),
                t0 + 10_000 + 3_600_000,
            )
            .expect("create d3");
        assert_eq!(d3.short_id, 3);

        // Even if > 3600s passes while d3 is STILL PENDING, do NOT reset.
        let d3b = store
            .create_decision_at(
                sample_decision(Some("d3b"), RiskLevel::Low),
                d3.created_at + 3_600_001,
            )
            .expect("create d3b");
        assert_eq!(d3b.short_id, 4);

        // Resolve d3 and d3b so pending queue is empty again.
        for id in ["d3", "d3b"] {
            store
                .resolve_decision(
                    id,
                    &DecisionResponse {
                        request_id: id.to_string(),
                        action: DecisionAction::Allow,
                        selected_option: None,
                        text: None,
                        source: ResponseSource::MacCli,
                        resolved_at: d3b.created_at + 5_000,
                    },
                )
                .expect("resolve pending");
        }

        // Strictly > 3600s after d3b's creation AND pending queue is empty -> resets to #1.
        let d4 = store
            .create_decision_at(
                sample_decision(Some("d4"), RiskLevel::Medium),
                d3b.created_at + 3_600_001,
            )
            .expect("create d4");
        assert_eq!(d4.short_id, 1);

        // Lookup by short_id=1 must return the active pending d4, not resolved d1.
        let fetched = store
            .get_by_short_id(1)
            .expect("get_by_short_id")
            .expect("should find #1");
        assert_eq!(fetched.id, "d4");
        assert_eq!(fetched.status, RequestStatus::Pending);
    }

    #[test]
    fn pairing_token_is_single_use() {
        let tmp = TempDir::new().expect("tempdir");
        let store = Store::open(&tmp.path().join("hub.db")).expect("open store");

        let now = 1_700_000_000_000_i64;
        let token = store
            .create_pairing_token_at(300_000, now)
            .expect("create pairing token");
        assert!(!token.is_empty());

        let cookie = store
            .consume_pairing_token_at(&token, 86_400_000, now + 5_000)
            .expect("consume first time")
            .expect("first consume should succeed");
        assert!(!cookie.is_empty());

        assert!(
            store
                .validate_session_cookie_at(&cookie, now + 10_000)
                .expect("validate cookie"),
            "issued session cookie should be valid"
        );
        assert!(
            !store
                .validate_session_cookie_at(&cookie, now + 5_000 + 86_400_001)
                .expect("validate expired cookie"),
            "expired session cookie should be rejected"
        );

        let second = store
            .consume_pairing_token_at(&token, 86_400_000, now + 6_000)
            .expect("consume second time");
        assert!(
            second.is_none(),
            "pairing token must be strictly single-use"
        );

        // Expired pairing token cannot be consumed.
        let expired_tok = store
            .create_pairing_token_at(1_000, now)
            .expect("create short token");
        assert!(
            store
                .consume_pairing_token_at(&expired_tok, 86_400_000, now + 1_000)
                .expect("consume expired token")
                .is_none(),
            "expired pairing token must be rejected"
        );
    }

    #[test]
    fn pairing_tokens_and_session_cookies_are_stored_only_as_sha256_hashes() {
        // Known SHA-256 test vector for "abc".
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let tmp = TempDir::new().expect("tempdir");
        let store = Store::open(&tmp.path().join("hub.db")).expect("open store");
        let stored = |sql: &str| -> String {
            let conn = store.lock_conn().expect("lock conn");
            conn.query_row(sql, [], |row| row.get(0))
                .expect("read stored value")
        };

        let now = 1_700_000_000_000_i64;
        let token = store
            .create_pairing_token_at(300_000, now)
            .expect("create pairing token");
        let stored_token = stored("SELECT token FROM pairing_tokens");
        assert_ne!(stored_token, token);
        assert_eq!(stored_token, hash_token(&token));

        // The stored digest itself must not work as a credential.
        assert!(store
            .consume_pairing_token_at(&stored_token, 86_400_000, now + 1)
            .expect("consume digest")
            .is_none());

        let cookie = store
            .consume_pairing_token_at(&token, 86_400_000, now + 2)
            .expect("consume raw token")
            .expect("raw token must still be accepted");
        let stored_cookie = stored("SELECT cookie FROM sessions");
        assert_ne!(stored_cookie, cookie);
        assert_eq!(stored_cookie, hash_token(&cookie));

        assert!(store
            .validate_session_cookie_at(&cookie, now + 3)
            .expect("validate raw cookie"));
        assert!(!store
            .validate_session_cookie_at(&stored_cookie, now + 3)
            .expect("validate digest"));
    }

    #[test]
    fn expire_overdue_list_recent_and_push_subscriptions() {
        let tmp = TempDir::new().expect("tempdir");
        let store = Store::open(&tmp.path().join("hub.db")).expect("open store");

        let t0 = 1_700_000_000_000_i64;
        let mut short_ttl = sample_decision(Some("exp-1"), RiskLevel::Low);
        short_ttl.ttl_ms = 1_000;
        let d1 = store
            .create_decision_at(short_ttl, t0)
            .expect("create exp-1");

        let d2 = store
            .create_decision_at(sample_decision(Some("keep-2"), RiskLevel::Medium), t0 + 10)
            .expect("create keep-2");

        assert_eq!(store.list_pending().expect("list pending").len(), 2);

        let expired = store.expire_overdue(t0 + 1_000).expect("expire overdue");
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, d1.id);
        assert_eq!(expired[0].status, RequestStatus::Expired);

        let pending = store.list_pending().expect("list pending after expire");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, d2.id);

        let recent = store.list_recent(10).expect("list recent");
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].request.id, d2.id);
        assert!(recent[0].response.is_none());

        let sub = PushSubscriptionRecord {
            endpoint: "https://web.push.apple.com/sub-1".to_string(),
            p256dh: "p256dh-key".to_string(),
            auth: "auth-secret".to_string(),
            user_agent: Some("iPhone Safari".to_string()),
            created_at: t0,
        };
        store
            .save_push_subscription(&sub)
            .expect("save push subscription");
        let subs = store.list_push_subscriptions().expect("list subs");
        assert_eq!(subs, vec![sub.clone()]);

        assert!(store
            .delete_push_subscription(&sub.endpoint)
            .expect("delete sub"));
        assert!(store
            .list_push_subscriptions()
            .expect("list subs empty")
            .is_empty());
    }
}

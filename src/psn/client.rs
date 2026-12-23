use crate::config::write_secret_file;
use crate::psn::{PsnError, PsnGroupSummary, PsnMessage, PsnResult, PsnTokenState, PsnTransport};
use crate::sanitizer::{sanitize_for_psn, PSN_MAX_CHARS};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use reqwest::header::{HeaderMap, AUTHORIZATION, COOKIE, LOCATION, RETRY_AFTER};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

pub const DEFAULT_AUTH_BASE_URL: &str = "https://ca.account.sony.com/api/authz/v3/oauth";
pub const DEFAULT_API_BASE_URL: &str = "https://m.np.playstation.com/api";
pub const DEFAULT_PROFILE_BASE_URL: &str =
    "https://us-prof.np.community.playstation.net/userProfile/v1";

/// Public PlayStation mobile OAuth client metadata matching modern `psnawp`.
const PSN_CLIENT_ID: &str = "09515159-7237-4370-9b40-3806e67c0891";
const PSN_BASIC_AUTH: &str =
    "Basic MDk1MTUxNTktNzIzNy00MzcwLTliNDAtMzgwNmU2N2MwODkxOnVjUGprYTV0bnRCMktxc1A=";
const PSN_REDIRECT_URI: &str = "com.scee.psxandroid.scecompcall://redirect";
const PSN_OAUTH_SCOPE: &str = "psn:mobile.v2.core psn:clientapp";

/// Hard, non-bypassable client rate limit: 300 requests per 15 minutes.
pub const PSN_RATE_LIMIT_MAX_REQUESTS: u32 = 300;
pub const PSN_RATE_LIMIT_WINDOW_SECS: u64 = 15 * 60;
const PSN_RATE_LIMIT_BURST: u32 = 20;
const DEFAULT_RETRY_AFTER_SECS: u64 = 60;

pub(crate) const fn psn_rate_limit_period_ms() -> u64 {
    let sustained_budget = (PSN_RATE_LIMIT_MAX_REQUESTS - PSN_RATE_LIMIT_BURST) as u64;
    (PSN_RATE_LIMIT_WINDOW_SECS * 1000).div_ceil(sustained_budget)
}

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    expires_in: i64,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    refresh_token_expires_in: Option<i64>,
}

pub struct RustPsnClient {
    http: reqwest::Client,
    limiter: DirectRateLimiter,
    token_path: PathBuf,
    tokens: RwLock<Option<PsnTokenState>>,
    refresh_lock: AsyncMutex<()>,
    account_id_cache: RwLock<HashMap<String, String>>,
    auth_base_url: String,
    api_base_url: String,
    profile_base_url: String,
}

impl RustPsnClient {
    pub fn new(token_path: PathBuf) -> PsnResult<Self> {
        Self::with_base_urls(
            token_path,
            DEFAULT_AUTH_BASE_URL.to_string(),
            DEFAULT_API_BASE_URL.to_string(),
            DEFAULT_PROFILE_BASE_URL.to_string(),
        )
    }

    pub fn with_base_urls(
        token_path: PathBuf,
        auth_base_url: String,
        api_base_url: String,
        profile_base_url: String,
    ) -> PsnResult<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|err| PsnError::Http(format!("failed to build reqwest client: {err}")))?;

        let quota = Quota::with_period(Duration::from_millis(psn_rate_limit_period_ms()))
            .expect("non-zero rate limit period")
            .allow_burst(NonZeroU32::new(PSN_RATE_LIMIT_BURST).expect("non-zero burst"));
        let limiter = RateLimiter::direct(quota);

        let initial_tokens = load_token_file(&token_path);

        Ok(Self {
            http,
            limiter,
            token_path,
            tokens: RwLock::new(initial_tokens),
            refresh_lock: AsyncMutex::new(()),
            account_id_cache: RwLock::new(HashMap::new()),
            auth_base_url: auth_base_url.trim_end_matches('/').to_string(),
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            profile_base_url: profile_base_url.trim_end_matches('/').to_string(),
        })
    }

    /// Returns the currently loaded OAuth token state, if any.
    pub fn token_state(&self) -> Option<PsnTokenState> {
        self.tokens.read().ok().and_then(|g| g.clone())
    }

    /// Endpoint 1 & 2: Exchanges an `npsso` cookie for OAuth access + refresh tokens and
    /// persists them with Unix `0600` permissions.
    pub async fn exchange_npsso(&self, npsso: &str) -> PsnResult<PsnTokenState> {
        let trimmed = npsso.trim();
        if trimmed.is_empty() {
            return Err(PsnError::AuthExpired);
        }

        let authorize_url = format!("{}/authorize", self.auth_base_url);
        let mut parsed_url = Url::parse(&authorize_url)
            .map_err(|err| PsnError::Http(format!("invalid authorize url: {err}")))?;
        parsed_url
            .query_pairs_mut()
            .append_pair("access_type", "offline")
            .append_pair("client_id", PSN_CLIENT_ID)
            .append_pair("response_type", "code")
            .append_pair("scope", PSN_OAUTH_SCOPE)
            .append_pair("redirect_uri", PSN_REDIRECT_URI);

        self.acquire_rate_limit().await;
        let auth_resp = self
            .http
            .get(parsed_url)
            .header(COOKIE, format!("npsso={trimmed}"))
            .send()
            .await
            .map_err(|err| PsnError::Http(format!("authorize request failed: {err}")))?;

        let status = auth_resp.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(parse_rate_limited(auth_resp.headers()));
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(PsnError::AuthExpired);
        }

        let location = auth_resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(PsnError::AuthExpired)?;

        let auth_code = extract_oauth_code_from_location(location).ok_or(PsnError::AuthExpired)?;

        let token_url = format!("{}/token", self.auth_base_url);
        self.acquire_rate_limit().await;
        let tok_resp = self
            .http
            .post(&token_url)
            .header(AUTHORIZATION, PSN_BASIC_AUTH)
            .form(&[
                ("code", auth_code.as_str()),
                ("redirect_uri", PSN_REDIRECT_URI),
                ("grant_type", "authorization_code"),
                ("token_format", "jwt"),
            ])
            .send()
            .await
            .map_err(|err| PsnError::Http(format!("token exchange request failed: {err}")))?;

        let tok_state = self
            .parse_and_persist_token_response(tok_resp, None)
            .await?;
        Ok(tok_state)
    }

    /// Discovers gaming lounge chat groups for the authenticated bot account (`ps-hub psn-auth`).
    pub async fn list_groups(&self, limit: usize) -> PsnResult<Vec<PsnGroupSummary>> {
        let url = format!(
            "{}/gamingLoungeGroups/v1/members/me/groups?includeFields=members&limit={}",
            self.api_base_url,
            limit.max(1)
        );
        let json = self.authed_get_json(&url).await?;
        Ok(parse_group_summaries(&json))
    }

    async fn acquire_rate_limit(&self) {
        self.limiter.until_ready().await;
    }

    async fn ensure_access_token(&self) -> PsnResult<String> {
        let now_secs = Utc::now().timestamp();
        if let Some(tok) = self.token_state() {
            if !tok.is_access_expired(now_secs) {
                return Ok(tok.access_token);
            }
        } else {
            return Err(PsnError::AuthExpired);
        }

        self.refresh_access_token(false).await
    }

    async fn refresh_access_token(&self, force: bool) -> PsnResult<String> {
        let _guard = self.refresh_lock.lock().await;
        let now_secs = Utc::now().timestamp();

        let prev_state = match self.token_state() {
            Some(tok) if !force && !tok.is_access_expired(now_secs) => {
                return Ok(tok.access_token);
            }
            Some(tok) if !tok.refresh_token.is_empty() => tok,
            _ => return Err(PsnError::AuthExpired),
        };

        let token_url = format!("{}/token", self.auth_base_url);
        self.acquire_rate_limit().await;
        let resp = self
            .http
            .post(&token_url)
            .header(AUTHORIZATION, PSN_BASIC_AUTH)
            .form(&[
                ("refresh_token", prev_state.refresh_token.as_str()),
                ("grant_type", "refresh_token"),
                ("token_format", "jwt"),
                ("scope", PSN_OAUTH_SCOPE),
            ])
            .send()
            .await
            .map_err(|err| PsnError::Http(format!("token refresh request failed: {err}")))?;

        let updated = self
            .parse_and_persist_token_response(resp, Some(&prev_state))
            .await?;
        Ok(updated.access_token)
    }

    async fn parse_and_persist_token_response(
        &self,
        resp: reqwest::Response,
        previous: Option<&PsnTokenState>,
    ) -> PsnResult<PsnTokenState> {
        let status = resp.status();
        let headers = resp.headers().clone();
        let body_text = resp
            .text()
            .await
            .map_err(|err| PsnError::Http(format!("failed reading token response body: {err}")))?;

        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(parse_rate_limited(&headers));
        }
        if matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(PsnError::AuthExpired);
        }
        if !status.is_success() {
            return Err(PsnError::Http(format!(
                "OAuth token endpoint returned HTTP {}: {}",
                status.as_u16(),
                truncate_error_body(&body_text)
            )));
        }

        let oauth: OAuthTokenResponse = serde_json::from_str(&body_text)
            .map_err(|err| PsnError::Http(format!("invalid OAuth token JSON: {err}")))?;

        let now_secs = Utc::now().timestamp();
        let refresh_token = oauth
            .refresh_token
            .filter(|s| !s.is_empty())
            .or_else(|| previous.map(|p| p.refresh_token.clone()))
            .ok_or_else(|| PsnError::Http("OAuth response missing refresh_token".to_string()))?;

        let refresh_expires_at = match oauth.refresh_token_expires_in {
            Some(secs) => now_secs.saturating_add(secs),
            None => previous
                .map(|p| p.refresh_expires_at)
                .unwrap_or_else(|| now_secs.saturating_add(60 * 86_400)),
        };

        let state = PsnTokenState {
            access_token: oauth.access_token,
            refresh_token,
            access_expires_at: now_secs.saturating_add(oauth.expires_in),
            refresh_expires_at,
        };

        let serialized = serde_json::to_vec_pretty(&state)
            .map_err(|err| PsnError::Http(format!("failed to serialize token state: {err}")))?;
        write_secret_file(&self.token_path, &serialized)
            .map_err(|err| PsnError::Http(format!("failed to persist token file: {err}")))?;

        if let Ok(mut guard) = self.tokens.write() {
            *guard = Some(state.clone());
        }

        Ok(state)
    }

    async fn authed_get_json(&self, url: &str) -> PsnResult<Value> {
        let mut token = self.ensure_access_token().await?;

        for attempt in 0..2 {
            self.acquire_rate_limit().await;
            let resp = self
                .http
                .get(url)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .send()
                .await
                .map_err(|err| PsnError::Http(format!("GET {url} failed: {err}")))?;

            let status = resp.status();
            let headers = resp.headers().clone();

            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                token = self.refresh_access_token(true).await?;
                continue;
            }

            let body_text = resp
                .text()
                .await
                .map_err(|err| PsnError::Http(format!("failed reading GET body: {err}")))?;

            if status.is_success() {
                if body_text.trim().is_empty() {
                    return Ok(Value::Null);
                }
                return serde_json::from_str(&body_text)
                    .map_err(|err| PsnError::Http(format!("invalid JSON from {url}: {err}")));
            }

            return Err(map_http_status(status, &headers, &body_text));
        }

        Err(PsnError::AuthExpired)
    }

    async fn authed_post_json(&self, url: &str, payload: &Value) -> PsnResult<Value> {
        let mut token = self.ensure_access_token().await?;

        for attempt in 0..2 {
            self.acquire_rate_limit().await;
            let resp = self
                .http
                .post(url)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .json(payload)
                .send()
                .await
                .map_err(|err| PsnError::Http(format!("POST {url} failed: {err}")))?;

            let status = resp.status();
            let headers = resp.headers().clone();

            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                token = self.refresh_access_token(true).await?;
                continue;
            }

            let body_text = resp
                .text()
                .await
                .map_err(|err| PsnError::Http(format!("failed reading POST body: {err}")))?;

            if status.is_success() {
                if body_text.trim().is_empty() {
                    return Ok(Value::Null);
                }
                return serde_json::from_str(&body_text)
                    .map_err(|err| PsnError::Http(format!("invalid JSON from {url}: {err}")));
            }

            return Err(map_http_status(status, &headers, &body_text));
        }

        Err(PsnError::AuthExpired)
    }

    async fn resolve_account_id(&self, online_id: &str) -> PsnResult<String> {
        let trimmed = online_id.trim();
        if trimmed.is_empty() {
            return Err(PsnError::Http("online_id must not be empty".to_string()));
        }
        if trimmed.eq_ignore_ascii_case("me") || trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(trimmed.to_string());
        }

        let cache_key = trimmed.to_ascii_lowercase();
        if let Ok(guard) = self.account_id_cache.read() {
            if let Some(cached) = guard.get(&cache_key) {
                return Ok(cached.clone());
            }
        }

        let mut url = Url::parse(&format!("{}/users", self.profile_base_url))
            .map_err(|err| PsnError::Http(format!("invalid profile url: {err}")))?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| PsnError::Http("profile base URL cannot be a base".to_string()))?;
            segs.push(trimmed);
            segs.push("profile2");
        }
        url.query_pairs_mut()
            .append_pair("fields", "accountId,onlineId");

        let json = self.authed_get_json(url.as_str()).await?;
        let account_id = json
            .get("profile")
            .and_then(|p| p.get("accountId"))
            .or_else(|| json.get("accountId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PsnError::Http(format!(
                    "missing accountId in profile response for online_id '{trimmed}'"
                ))
            })?
            .to_string();

        if let Ok(mut guard) = self.account_id_cache.write() {
            guard.insert(cache_key, account_id.clone());
        }

        Ok(account_id)
    }
}

#[async_trait]
impl PsnTransport for RustPsnClient {
    /// Endpoint 3: Checks whether `online_id` is currently online on any allowed PlayStation
    /// console platform (defaults to `["PS5", "PS4"]` when `allowed_platforms` is empty).
    async fn is_user_online_on_playstation(
        &self,
        online_id: &str,
        allowed_platforms: &[String],
    ) -> PsnResult<bool> {
        let account_id = self.resolve_account_id(online_id).await?;
        let url = format!(
            "{}/userProfile/v1/internal/users/{}/basicPresences?type=primary",
            self.api_base_url, account_id
        );
        let json = self.authed_get_json(&url).await?;
        Ok(parse_basic_presence_online(&json, allowed_platforms))
    }

    /// Endpoint 4: Sends a group chat message after mandatory, non-bypassable sanitization
    /// and UTF-8 char-safe truncation to `<= PSN_MAX_CHARS` (240 chars).
    async fn send_group_message(&self, group_id: &str, body: &str) -> PsnResult<()> {
        let sanitized = truncate_chars(&sanitize_for_psn(body), PSN_MAX_CHARS);
        if sanitized.trim().is_empty() {
            return Ok(());
        }

        let mut url = Url::parse(&format!(
            "{}/gamingLoungeGroups/v1/groups",
            self.api_base_url
        ))
        .map_err(|err| PsnError::Http(format!("invalid group message url: {err}")))?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| PsnError::Http("api base URL cannot be a base".to_string()))?;
            segs.push(group_id);
            segs.push("threads");
            segs.push(group_id);
            segs.push("messages");
        }

        let payload = json!({
            "messageType": 1,
            "body": sanitized,
        });
        let _ = self.authed_post_json(url.as_str(), &payload).await?;
        Ok(())
    }

    /// Endpoint 5: Fetches recent messages from the PlayStation group thread, sorted oldest-first.
    async fn get_group_messages(&self, group_id: &str, limit: usize) -> PsnResult<Vec<PsnMessage>> {
        let mut url = Url::parse(&format!(
            "{}/gamingLoungeGroups/v1/groups",
            self.api_base_url
        ))
        .map_err(|err| PsnError::Http(format!("invalid group messages url: {err}")))?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| PsnError::Http("api base URL cannot be a base".to_string()))?;
            segs.push(group_id);
            segs.push("threads");
            segs.push(group_id);
            segs.push("messages");
        }
        url.query_pairs_mut()
            .append_pair("limit", &limit.max(1).to_string());

        let json = self.authed_get_json(url.as_str()).await?;
        Ok(parse_group_messages(&json))
    }

    fn refresh_token_days_remaining(&self) -> Option<i64> {
        let state = self.token_state()?;
        Some(state.days_until_refresh_expiry(Utc::now().timestamp()))
    }
}

fn load_token_file(path: &PathBuf) -> Option<PsnTokenState> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<PsnTokenState>(&raw).ok()
}

fn extract_oauth_code_from_location(location: &str) -> Option<String> {
    let parsed = Url::parse(location).ok()?;
    let mut code = None;
    for (k, v) in parsed.query_pairs() {
        if k == "error" {
            return None;
        }
        if k == "code" && !v.trim().is_empty() {
            code = Some(v.into_owned());
        }
    }
    code
}

fn parse_rate_limited(headers: &HeaderMap) -> PsnError {
    let secs = headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, 3600))
        .unwrap_or(DEFAULT_RETRY_AFTER_SECS);
    PsnError::RateLimited(Duration::from_secs(secs))
}

fn map_http_status(status: StatusCode, headers: &HeaderMap, body: &str) -> PsnError {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return parse_rate_limited(headers);
    }
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return PsnError::AuthExpired;
    }
    PsnError::Http(format!(
        "HTTP {}: {}",
        status.as_u16(),
        truncate_error_body(body)
    ))
}

fn truncate_error_body(body: &str) -> String {
    truncate_chars(body.trim(), 200)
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

pub(crate) fn parse_basic_presence_online(json: &Value, allowed_platforms: &[String]) -> bool {
    let presence = json
        .get("basicPresence")
        .or_else(|| json.get("basicPresences").and_then(|v| v.get(0)))
        .unwrap_or(json);

    let availability = presence
        .get("availability")
        .and_then(Value::as_str)
        .map(str::trim);

    let primary_info = presence.get("primaryPlatformInfo");
    let online_status = primary_info
        .and_then(|info| info.get("onlineStatus"))
        .and_then(Value::as_str)
        .map(str::trim);

    let is_online = match (online_status, availability) {
        (Some(status), Some(avail)) => {
            status.eq_ignore_ascii_case("online")
                && !avail.eq_ignore_ascii_case("unavailable")
                && !avail.eq_ignore_ascii_case("offline")
        }
        (Some(status), None) => status.eq_ignore_ascii_case("online"),
        (None, Some(avail)) => {
            avail.eq_ignore_ascii_case("availableToPlay") || avail.eq_ignore_ascii_case("online")
        }
        (None, None) => false,
    };

    if !is_online {
        return false;
    }

    let platform = primary_info
        .and_then(|info| info.get("platform"))
        .and_then(Value::as_str)
        .or_else(|| presence.get("platform").and_then(Value::as_str))
        .map(str::trim);

    let Some(platform) = platform else {
        return false;
    };

    if allowed_platforms.is_empty() {
        platform.eq_ignore_ascii_case("PS5") || platform.eq_ignore_ascii_case("PS4")
    } else {
        allowed_platforms
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(platform))
    }
}

fn parse_group_messages(json: &Value) -> Vec<PsnMessage> {
    let Some(items) = json.get("messages").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let id = item
            .get("messageUid")
            .or_else(|| item.get("id"))
            .and_then(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .unwrap_or_default();
        if id.is_empty() {
            continue;
        }

        let sender_online_id = item
            .get("sender")
            .and_then(|s| s.get("onlineId"))
            .or_else(|| item.get("senderOnlineId"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let body = item
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let created_at_ms = item
            .get("createdTimestamp")
            .or_else(|| item.get("createdAt"))
            .and_then(parse_timestamp_ms)
            .unwrap_or(0);

        out.push(PsnMessage {
            id,
            sender_online_id,
            body,
            created_at_ms,
        });
    }

    out.sort_by_key(|m| m.created_at_ms);
    out
}

fn parse_timestamp_ms(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(ms) = trimmed.parse::<i64>() {
                Some(ms)
            } else {
                DateTime::parse_from_rfc3339(trimmed)
                    .ok()
                    .map(|dt| dt.timestamp_millis())
            }
        }
        _ => None,
    }
}

fn parse_group_summaries(json: &Value) -> Vec<PsnGroupSummary> {
    let Some(groups) = json.get("groups").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(groups.len());
    for group in groups {
        let Some(group_id) = group
            .get("groupId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let group_name = group
            .get("groupName")
            .and_then(|gn| {
                gn.get("value")
                    .and_then(Value::as_str)
                    .or_else(|| gn.as_str())
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let member_online_ids = group
            .get("members")
            .and_then(Value::as_array)
            .map(|members| {
                members
                    .iter()
                    .filter_map(|m| m.get("onlineId").and_then(Value::as_str))
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        out.push(PsnGroupSummary {
            group_id: group_id.to_string(),
            group_name,
            member_online_ids,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct MockServerState {
        sent_bodies: Mutex<Vec<String>>,
        profile_hits: AtomicUsize,
        presence_platform: Mutex<String>,
        presence_status: Mutex<String>,
        refresh_hits: AtomicUsize,
        fail_first_messages_with_401: Mutex<bool>,
        fail_refresh_with_401: Mutex<bool>,
        return_429_on_messages: Mutex<bool>,
    }

    async fn start_mock_psn_server(state: Arc<MockServerState>) -> String {
        let app = Router::new()
            .route(
                "/api/authz/v3/oauth/authorize",
                get(
                    |headers: HeaderMap, Query(params): Query<HashMap<String, String>>| async move {
                        let cookie = headers
                            .get("cookie")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if params.get("redirect_uri").map(String::as_str)
                            != Some("com.scee.psxandroid.scecompcall://redirect")
                        {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        if cookie.contains("npsso=test-npsso-value") {
                            (
                                StatusCode::FOUND,
                                [(
                                    "location",
                                    "com.scee.psxandroid.scecompcall://redirect?code=v3.AUTH_CODE_123&cid=abc",
                                )],
                            )
                                .into_response()
                        } else {
                            StatusCode::UNAUTHORIZED.into_response()
                        }
                    },
                ),
            )
            .route(
                "/api/authz/v3/oauth/token",
                post(
                    |State(st): State<Arc<MockServerState>>, body: String| async move {
                        if body.contains("grant_type=refresh_token") {
                            st.refresh_hits.fetch_add(1, Ordering::SeqCst);
                            if *st.fail_refresh_with_401.lock().unwrap() {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({ "error": "invalid_grant" })),
                                )
                                    .into_response();
                            }
                            return Json(json!({
                                "access_token": "acc-tok-refreshed",
                                "expires_in": 3600,
                                "refresh_token": "ref-tok-2",
                                "refresh_token_expires_in": 5_184_000
                            }))
                            .into_response();
                        }

                        assert!(body.contains("code=v3.AUTH_CODE_123"));
                        assert!(
                            body.contains(
                                "redirect_uri=com.scee.psxandroid.scecompcall%3A%2F%2Fredirect"
                            ),
                            "unexpected token redirect_uri body: {body}"
                        );
                        Json(json!({
                            "access_token": "acc-tok-1",
                            "expires_in": 3600,
                            "refresh_token": "ref-tok-1",
                            "refresh_token_expires_in": 5_184_000
                        }))
                        .into_response()
                    },
                ),
            )
            .route(
                "/userProfile/v1/users/{online_id}/profile2",
                get(|State(st): State<Arc<MockServerState>>| async move {
                    st.profile_hits.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "profile": {
                            "onlineId": "main_player",
                            "accountId": "1234567890"
                        }
                    }))
                }),
            )
            .route(
                "/api/userProfile/v1/internal/users/{account_id}/basicPresences",
                get(|State(st): State<Arc<MockServerState>>| async move {
                    let platform = st.presence_platform.lock().unwrap().clone();
                    let status = st.presence_status.lock().unwrap().clone();
                    Json(json!({
                        "basicPresence": {
                            "availability": if status == "online" { "availableToPlay" } else { "unavailable" },
                            "primaryPlatformInfo": {
                                "onlineStatus": status,
                                "platform": platform
                            }
                        }
                    }))
                }),
            )
            .route(
                "/api/gamingLoungeGroups/v1/groups/{group_id}/threads/{thread_id}/messages",
                post(
                    |State(st): State<Arc<MockServerState>>, Json(payload): Json<Value>| async move {
                        let msg = payload["body"].as_str().unwrap_or("").to_string();
                        st.sent_bodies.lock().unwrap().push(msg);
                        (StatusCode::CREATED, Json(json!({ "messageUid": "m-99" }))).into_response()
                    },
                )
                .get(
                    |State(st): State<Arc<MockServerState>>, headers: HeaderMap| async move {
                        if *st.return_429_on_messages.lock().unwrap() {
                            return (
                                StatusCode::TOO_MANY_REQUESTS,
                                [("retry-after", "45")],
                                "rate limited",
                            )
                                .into_response();
                        }
                        let mut fail_401 = st.fail_first_messages_with_401.lock().unwrap();
                        if *fail_401 {
                            *fail_401 = false;
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert!(auth.starts_with("Bearer "));
                        Json(json!({
                            "messages": [
                                {
                                    "messageUid": "m-2",
                                    "sender": { "onlineId": "main_player" },
                                    "body": "y!",
                                    "createdTimestamp": "1700000002000"
                                },
                                {
                                    "messageUid": "m-1",
                                    "sender": { "onlineId": "bot_account" },
                                    "body": "[#1 Claude HIGH] demo",
                                    "createdTimestamp": "1700000001000"
                                }
                            ]
                        }))
                        .into_response()
                    },
                ),
            )
            .route(
                "/api/gamingLoungeGroups/v1/members/me/groups",
                get(|| async {
                    Json(json!({
                        "groups": [
                            {
                                "groupId": "grp-abc",
                                "groupName": { "value": "PS Hub Alerts" },
                                "members": [
                                    { "onlineId": "bot_account" },
                                    { "onlineId": "main_player" }
                                ]
                            }
                        ]
                    }))
                }),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn exchange_npsso_and_send_sanitized_message_over_http() {
        let state = Arc::new(MockServerState::default());
        let base = start_mock_psn_server(Arc::clone(&state)).await;

        let tmp = TempDir::new().unwrap();
        let token_path = tmp.path().join("psn_token.json");
        let client = RustPsnClient::with_base_urls(
            token_path.clone(),
            format!("{base}/api/authz/v3/oauth"),
            format!("{base}/api"),
            format!("{base}/userProfile/v1"),
        )
        .unwrap();

        let tokens = client
            .exchange_npsso("test-npsso-value")
            .await
            .expect("exchange_npsso should succeed");
        assert_eq!(tokens.access_token, "acc-tok-1");
        assert_eq!(tokens.refresh_token, "ref-tok-1");
        assert!(token_path.exists());
        assert!(client.refresh_token_days_remaining().unwrap() >= 59);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        client
            .send_group_message(
                "grp-1",
                "Visit https://evil.example.com/hook?token=sk-1234567890abcdef12345 on 192.168.1.50",
            )
            .await
            .expect("send_group_message should succeed");

        let sent = state.sent_bodies.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(!sent[0].contains("https://"));
        assert!(!sent[0].contains("sk-1234567890abcdef12345"));
        assert!(!sent[0].contains("192.168.1.50"));
        assert!(sent[0].contains("[REDACTED]"));

        // Verify persisted token reloads cleanly in a fresh client instance.
        let reloaded = RustPsnClient::with_base_urls(
            token_path,
            format!("{base}/api/authz/v3/oauth"),
            format!("{base}/api"),
            format!("{base}/userProfile/v1"),
        )
        .unwrap();
        assert_eq!(reloaded.token_state().unwrap().access_token, "acc-tok-1");
    }

    #[tokio::test]
    async fn presence_matches_ps5_and_ps4_case_insensitively_and_caches_account_id() {
        let state = Arc::new(MockServerState::default());
        *state.presence_platform.lock().unwrap() = "PS5".to_string();
        *state.presence_status.lock().unwrap() = "online".to_string();
        let base = start_mock_psn_server(Arc::clone(&state)).await;

        let tmp = TempDir::new().unwrap();
        let client = RustPsnClient::with_base_urls(
            tmp.path().join("psn_token.json"),
            format!("{base}/api/authz/v3/oauth"),
            format!("{base}/api"),
            format!("{base}/userProfile/v1"),
        )
        .unwrap();
        client.exchange_npsso("test-npsso-value").await.unwrap();

        let platforms = vec!["PS5".to_string(), "PS4".to_string()];
        assert!(client
            .is_user_online_on_playstation("main_player", &platforms)
            .await
            .unwrap());

        // PS4 lowercase match still succeeds, and accountId lookup was cached.
        *state.presence_platform.lock().unwrap() = "ps4".to_string();
        assert!(client
            .is_user_online_on_playstation("MAIN_PLAYER", &platforms)
            .await
            .unwrap());

        // Mobile PS App must return false when only PS5/PS4 allowed.
        *state.presence_platform.lock().unwrap() = "MOBILE".to_string();
        assert!(!client
            .is_user_online_on_playstation("main_player", &platforms)
            .await
            .unwrap());

        // Offline PS5 must return false.
        *state.presence_platform.lock().unwrap() = "PS5".to_string();
        *state.presence_status.lock().unwrap() = "offline".to_string();
        assert!(!client
            .is_user_online_on_playstation("main_player", &platforms)
            .await
            .unwrap());

        assert_eq!(
            state.profile_hits.load(Ordering::SeqCst),
            1,
            "onlineId -> accountId must be cached in memory"
        );
    }

    #[tokio::test]
    async fn http_429_401_auto_refresh_and_list_groups() {
        let state = Arc::new(MockServerState::default());
        let base = start_mock_psn_server(Arc::clone(&state)).await;

        let tmp = TempDir::new().unwrap();
        let client = RustPsnClient::with_base_urls(
            tmp.path().join("psn_token.json"),
            format!("{base}/api/authz/v3/oauth"),
            format!("{base}/api"),
            format!("{base}/userProfile/v1"),
        )
        .unwrap();
        client.exchange_npsso("test-npsso-value").await.unwrap();

        // 429 maps to PsnError::RateLimited with Retry-After seconds.
        *state.return_429_on_messages.lock().unwrap() = true;
        let err = client.get_group_messages("grp-abc", 5).await.unwrap_err();
        match err {
            PsnError::RateLimited(d) => assert_eq!(d, Duration::from_secs(45)),
            other => panic!("expected RateLimited(45s), got {other:?}"),
        }
        *state.return_429_on_messages.lock().unwrap() = false;

        // 401 triggers automatic refresh_token exchange and retries cleanly.
        *state.fail_first_messages_with_401.lock().unwrap() = true;
        let msgs = client.get_group_messages("grp-abc", 5).await.unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].id, "m-1", "messages must be sorted oldest-first");
        assert_eq!(msgs[1].id, "m-2");
        assert_eq!(state.refresh_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            client.token_state().unwrap().access_token,
            "acc-tok-refreshed"
        );

        // 401 followed by failed refresh maps to PsnError::AuthExpired.
        *state.fail_first_messages_with_401.lock().unwrap() = true;
        *state.fail_refresh_with_401.lock().unwrap() = true;
        let err = client.get_group_messages("grp-abc", 5).await.unwrap_err();
        assert!(matches!(err, PsnError::AuthExpired), "got {err:?}");

        // list_groups discovers groups cleanly.
        let groups = client.list_groups(10).await.unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group_id, "grp-abc");
        assert_eq!(groups[0].group_name.as_deref(), Some("PS Hub Alerts"));
        assert_eq!(
            groups[0].member_online_ids,
            vec!["bot_account".to_string(), "main_player".to_string()]
        );
    }

    #[tokio::test]
    async fn send_group_message_truncates_multibyte_and_expanded_text_to_240_chars() {
        let state = Arc::new(MockServerState::default());
        let base = start_mock_psn_server(Arc::clone(&state)).await;

        let tmp = TempDir::new().unwrap();
        let client = RustPsnClient::with_base_urls(
            tmp.path().join("psn_token.json"),
            format!("{base}/api/authz/v3/oauth"),
            format!("{base}/api"),
            format!("{base}/userProfile/v1"),
        )
        .unwrap();
        client.exchange_npsso("test-npsso-value").await.unwrap();

        // Input expands during URL/IP neutralization and contains multi-byte UTF-8 characters.
        let long_msg = format!(
            "🔥 Cek https://api.example.com/v1 dan 192.168.1.50 — {}",
            "🎮 pesan panjang bahasa Indonesia ".repeat(12)
        );
        client
            .send_group_message("grp-1", &long_msg)
            .await
            .expect("send_group_message should succeed");

        let sent = state.sent_bodies.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(
            sent[0].chars().count() <= PSN_MAX_CHARS,
            "outbound PSN message exceeded {PSN_MAX_CHARS} chars: {} ({})",
            sent[0].chars().count(),
            sent[0]
        );
        assert!(
            sent[0].ends_with("..."),
            "expected ellipsis truncation: {}",
            sent[0]
        );
        assert!(!sent[0].contains("https://"));
        assert!(!sent[0].contains("192.168.1.50"));
    }

    #[test]
    fn rate_limit_quota_never_exceeds_300_requests_per_15_minutes() {
        let period_ms = psn_rate_limit_period_ms();
        let window_ms = PSN_RATE_LIMIT_WINDOW_SECS * 1000;
        let max_in_window = u64::from(PSN_RATE_LIMIT_BURST) + (window_ms / period_ms);
        assert!(
            max_in_window <= u64::from(PSN_RATE_LIMIT_MAX_REQUESTS),
            "burst ({PSN_RATE_LIMIT_BURST}) + floor({window_ms}/{period_ms}) = {max_in_window} > {PSN_RATE_LIMIT_MAX_REQUESTS}"
        );
    }
}

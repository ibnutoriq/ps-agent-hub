use crate::hub::{Hub, IncomingHookEvent, DEFAULT_SESSION_TTL_MS};
use crate::model::{DecisionAction, DecisionResponse, ResponseSource, RoutingMode};
use crate::store::{PushSubscriptionRecord, ResolveOutcome};
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::stream::{self, Stream, StreamExt};
use rust_embed::Embed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;
use tracing::warn;

pub const HOOK_TOKEN_HEADER: &str = "X-PS-Hub-Hook-Token";
pub const SESSION_COOKIE_NAME: &str = "ps_hub_session";

#[derive(Embed)]
#[folder = "web/"]
struct WebAssets;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthPrincipal {
    SessionCookie,
    HookBearer,
}

/// Extractor that enforces `X-PS-Hub-Hook-Token` BEFORE any request body extraction.
struct HookAuth;

impl FromRequestParts<Arc<Hub>> for HookAuth {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<Hub>,
    ) -> Result<Self, Self::Rejection> {
        if extract_hook_auth(state, &parts.headers) {
            Ok(Self)
        } else {
            Err(unauthorized())
        }
    }
}

/// Extractor that enforces user auth (`Cookie: ps_hub_session=...` or `Authorization: Bearer ...`)
/// BEFORE any request body extraction.
struct UserAuth(AuthPrincipal);

impl FromRequestParts<Arc<Hub>> for UserAuth {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<Hub>,
    ) -> Result<Self, Self::Rejection> {
        match authenticate_user(state, &parts.headers) {
            Some(principal) => Ok(Self(principal)),
            None => Err(unauthorized()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct PairConsumeRequest {
    #[serde(alias = "code")]
    token: String,
}

#[derive(Debug, Deserialize)]
struct ResolveRequest {
    action: DecisionAction,
    #[serde(default)]
    selected_option: Option<u32>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    source: Option<ResponseSource>,
}

#[derive(Debug, Deserialize)]
struct SetModeRequest {
    mode: RoutingMode,
}

#[derive(Debug, Deserialize)]
struct PushSubscribeKeys {
    p256dh: String,
    auth: String,
}

#[derive(Debug, Deserialize)]
struct PushSubscribeRequest {
    endpoint: String,
    #[serde(default)]
    keys: Option<PushSubscribeKeys>,
    #[serde(default)]
    p256dh: Option<String>,
    #[serde(default)]
    auth: Option<String>,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

fn error_response(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

fn unauthorized() -> Response {
    error_response(StatusCode::UNAUTHORIZED, "unauthorized")
}

fn extract_hook_auth(hub: &Hub, headers: &HeaderMap) -> bool {
    headers
        .get(HOOK_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|tok| !tok.is_empty() && hub.verify_hook_token(tok))
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    let value = v.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

fn authenticate_user(hub: &Hub, headers: &HeaderMap) -> Option<AuthPrincipal> {
    if let Some(cookie) = extract_cookie_value(headers, SESSION_COOKIE_NAME) {
        match hub.validate_session_cookie(&cookie) {
            Ok(true) => return Some(AuthPrincipal::SessionCookie),
            Ok(false) => {}
            Err(err) => warn!("session cookie validation error: {err}"),
        }
    }

    if let Some(bearer) = extract_bearer_token(headers) {
        if hub.verify_hook_token(bearer) {
            return Some(AuthPrincipal::HookBearer);
        }
        match hub.validate_session_cookie(bearer) {
            Ok(true) => return Some(AuthPrincipal::SessionCookie),
            Ok(false) => {}
            Err(err) => warn!("bearer session validation error: {err}"),
        }
    }

    None
}

pub fn build_router(hub: Arc<Hub>) -> Router {
    Router::new()
        .route("/", get(index_asset_handler))
        .route("/manifest.json", get(manifest_asset_handler))
        .route("/sw.js", get(sw_asset_handler))
        .route("/app.css", get(css_asset_handler))
        .route("/app.js", get(js_asset_handler))
        .route("/icon.svg", get(icon_asset_handler))
        .route("/health", get(health_handler))
        .route("/v1/pair/consume", post(pair_consume_handler))
        .route(
            "/v1/hook/should-intercept",
            post(hook_should_intercept_handler),
        )
        .route("/v1/hook/decisions", post(hook_decisions_handler))
        .route("/v1/state", get(state_handler))
        .route("/v1/events", get(events_handler))
        .route("/v1/decisions/{id}/resolve", post(resolve_decision_handler))
        .route("/v1/mode", post(set_mode_handler))
        .route("/v1/grants", get(list_grants_handler))
        .route("/v1/grants/{id}", delete(revoke_grant_handler))
        .route("/v1/push/vapid-key", get(vapid_key_handler))
        .route("/v1/push/subscribe", post(push_subscribe_handler))
        .with_state(hub)
}

fn serve_embedded_asset(
    path: &str,
    content_type: &'static str,
    extra_headers: &[(&'static str, &'static str)],
) -> Response {
    match WebAssets::get(path) {
        Some(file) => {
            let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
            resp.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            for &(name, value) in extra_headers {
                resp.headers_mut().insert(
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                );
            }
            resp
        }
        None => error_response(StatusCode::NOT_FOUND, "asset_not_found"),
    }
}

async fn index_asset_handler() -> Response {
    serve_embedded_asset(
        "index.html",
        "text/html; charset=utf-8",
        &[("cache-control", "no-cache")],
    )
}

async fn manifest_asset_handler() -> Response {
    serve_embedded_asset(
        "manifest.json",
        "application/json",
        &[("cache-control", "no-cache")],
    )
}

async fn sw_asset_handler() -> Response {
    serve_embedded_asset(
        "sw.js",
        "application/javascript; charset=utf-8",
        &[
            ("service-worker-allowed", "/"),
            ("cache-control", "no-cache"),
        ],
    )
}

async fn css_asset_handler() -> Response {
    serve_embedded_asset(
        "app.css",
        "text/css; charset=utf-8",
        &[("cache-control", "no-cache")],
    )
}

async fn js_asset_handler() -> Response {
    serve_embedded_asset(
        "app.js",
        "application/javascript; charset=utf-8",
        &[("cache-control", "no-cache")],
    )
}

async fn icon_asset_handler() -> Response {
    serve_embedded_asset("icon.svg", "image/svg+xml", &[])
}

async fn health_handler() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn pair_consume_handler(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Json(body): Json<PairConsumeRequest>,
) -> Response {
    let token = body.token.trim();
    if token.is_empty() {
        return error_response(StatusCode::UNAUTHORIZED, "invalid or expired pairing token");
    }

    match hub.consume_pairing_token(token) {
        Ok(Some(session_cookie)) => {
            let max_age_secs = DEFAULT_SESSION_TTL_MS / 1000;
            let is_https = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|p| p.eq_ignore_ascii_case("https"));
            let secure_attr = if is_https { "; Secure" } else { "" };
            let cookie_header = format!(
                "{SESSION_COOKIE_NAME}={session_cookie}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure_attr}"
            );

            let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
            if let Ok(val) = HeaderValue::from_str(&cookie_header) {
                resp.headers_mut().insert(header::SET_COOKIE, val);
            }
            resp
        }
        Ok(None) => error_response(StatusCode::UNAUTHORIZED, "invalid or expired pairing token"),
        Err(err) => {
            warn!("pair_consume failed: {err}");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "pairing failed")
        }
    }
}

async fn hook_should_intercept_handler(_auth: HookAuth, State(hub): State<Arc<Hub>>) -> Response {
    let resp = hub.should_intercept_response().await;
    (StatusCode::OK, Json(resp)).into_response()
}

async fn hook_decisions_handler(
    _auth: HookAuth,
    State(hub): State<Arc<Hub>>,
    Json(event): Json<IncomingHookEvent>,
) -> Response {
    match hub.submit_and_wait(event).await {
        Ok(decision_resp) => (StatusCode::OK, Json(decision_resp)).into_response(),
        Err(err) => {
            warn!("hook submit_and_wait failed: {err}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to submit decision",
            )
        }
    }
}

async fn state_handler(_auth: UserAuth, State(hub): State<Arc<Hub>>) -> Response {
    match hub.state_snapshot() {
        Ok(snapshot) => (StatusCode::OK, Json(snapshot)).into_response(),
        Err(err) => {
            warn!("state_snapshot failed: {err}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to load hub state",
            )
        }
    }
}

async fn events_handler(_auth: UserAuth, State(hub): State<Arc<Hub>>) -> Response {
    let rx = hub.subscribe_events();
    let initial_snapshot = hub
        .state_snapshot()
        .ok()
        .and_then(|snap| serde_json::to_string(&snap).ok())
        .map(|data| Ok::<Event, Infallible>(Event::default().event("snapshot").data(data)));

    let live_stream = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(evt) => {
                    let name = evt.event_name();
                    if let Ok(data) = serde_json::to_string(&evt) {
                        return Some((
                            Ok::<Event, Infallible>(Event::default().event(name).data(data)),
                            rx,
                        ));
                    }
                }
                Err(RecvError::Lagged(skipped)) => {
                    return Some((
                        Ok::<Event, Infallible>(
                            Event::default()
                                .event("resync")
                                .data(json!({ "skipped": skipped }).to_string()),
                        ),
                        rx,
                    ));
                }
                Err(RecvError::Closed) => return None,
            }
        }
    });

    let combined: std::pin::Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(stream::iter(initial_snapshot).chain(live_stream));

    Sse::new(combined)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response()
}

async fn resolve_decision_handler(
    UserAuth(principal): UserAuth,
    State(hub): State<Arc<Hub>>,
    Path(id): Path<String>,
    Json(body): Json<ResolveRequest>,
) -> Response {
    let source = body.source.unwrap_or(match principal {
        AuthPrincipal::SessionCookie => ResponseSource::Iphone,
        AuthPrincipal::HookBearer => ResponseSource::MacCli,
    });

    let mut resp = DecisionResponse {
        request_id: id.clone(),
        action: body.action,
        selected_option: body.selected_option,
        text: body.text,
        source,
        resolved_at: Utc::now().timestamp_millis(),
    };

    match hub.resolve(&id, &mut resp).await {
        Ok(ResolveOutcome::Resolved(request)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "request": request,
                "response": resp,
            })),
        )
            .into_response(),
        Ok(ResolveOutcome::AlreadyResolved) => {
            error_response(StatusCode::CONFLICT, "already_resolved")
        }
        Ok(ResolveOutcome::NotFound) => error_response(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => {
            warn!("resolve_decision failed for {id}: {err}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to resolve decision",
            )
        }
    }
}

async fn set_mode_handler(
    _auth: UserAuth,
    State(hub): State<Arc<Hub>>,
    Json(body): Json<SetModeRequest>,
) -> Response {
    match hub.set_mode(body.mode) {
        Ok(()) => (StatusCode::OK, Json(json!({ "mode": body.mode }))).into_response(),
        Err(err) => {
            warn!("set_mode failed: {err}");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "failed to update mode")
        }
    }
}

async fn list_grants_handler(_auth: UserAuth, State(hub): State<Arc<Hub>>) -> Response {
    match hub.list_grants() {
        Ok(grants) => (StatusCode::OK, Json(json!({ "grants": grants }))).into_response(),
        Err(err) => {
            warn!("list_grants failed: {err}");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "failed to list grants")
        }
    }
}

async fn revoke_grant_handler(
    _auth: UserAuth,
    State(hub): State<Arc<Hub>>,
    Path(id): Path<String>,
) -> Response {
    match hub.revoke_grant(&id) {
        Ok(true) => (StatusCode::OK, Json(json!({ "ok": true, "revoked": true }))).into_response(),
        Ok(false) => error_response(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => {
            warn!("revoke_grant failed for {id}: {err}");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "failed to revoke grant")
        }
    }
}

async fn vapid_key_handler(_auth: UserAuth, State(hub): State<Arc<Hub>>) -> Response {
    (
        StatusCode::OK,
        Json(json!({ "public_key": hub.vapid_public_key() })),
    )
        .into_response()
}

async fn push_subscribe_handler(
    _auth: UserAuth,
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    Json(body): Json<PushSubscribeRequest>,
) -> Response {
    let endpoint = body.endpoint.trim().to_string();
    let (p256dh, auth) = match body.keys {
        Some(keys) => (keys.p256dh.trim().to_string(), keys.auth.trim().to_string()),
        None => (
            body.p256dh.unwrap_or_default().trim().to_string(),
            body.auth.unwrap_or_default().trim().to_string(),
        ),
    };

    if endpoint.is_empty() || p256dh.is_empty() || auth.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "endpoint, p256dh, and auth are required",
        );
    }

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let record = PushSubscriptionRecord {
        endpoint,
        p256dh,
        auth,
        user_agent,
        created_at: Utc::now().timestamp_millis(),
    };

    match hub.save_push_subscription(&record) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(err) => {
            warn!("save_push_subscription failed: {err}");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to save push subscription",
            )
        }
    }
}

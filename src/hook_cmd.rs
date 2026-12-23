use crate::agents::{self, AgentAdapter, HookOutput, ParsedHookEvent};
use crate::hub::ShouldInterceptResponse;
use crate::model::{
    AgentKind, DecisionAction, DecisionResponse, HookSafetyMode, ResponseSource, RiskLevel,
};
use crate::platform::PlatformHost;
use crate::server::HOOK_TOKEN_HEADER;
use chrono::Utc;
use std::time::Duration;
use tracing::warn;
use url::Url;

pub const FAST_PATH_CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
pub const FAST_PATH_TIMEOUT: Duration = Duration::from_secs(6);
pub const LONG_POLL_TIMEOUT: Duration = Duration::from_secs(560);
pub const FAIL_CLOSED_REASON: &str =
    "PS Hub unreachable / approval timed out — blocked for safety";

#[derive(Debug)]
enum FastPathResult {
    Intercept,
    LocalPassThrough,
    Unreachable,
}

/// Runs a single agent hook invocation against the local PS Agent Hub daemon,
/// enforcing dual safety modes (`NativePreserving` vs `DelegatedGatekeeper`).
pub async fn run_hook(
    agent: AgentKind,
    event: &str,
    stdin_raw: &str,
    hub_url: &str,
    hook_token: &str,
    safety_override: Option<HookSafetyMode>,
    platform: &dyn PlatformHost,
) -> HookOutput {
    let adapter = agents::adapter_for(agent);
    let safety_mode = safety_override.unwrap_or_else(|| adapter.default_safety_mode(event));

    let parsed = match adapter.parse_stdin(event, stdin_raw) {
        Ok(p) => p,
        Err(err) => {
            warn!("failed to parse {agent} {event} hook stdin: {err}");
            let fallback = ParsedHookEvent::fallback_for_parse_error(agent);
            return match safety_mode {
                HookSafetyMode::NativePreserving => {
                    adapter.format_response(event, &fallback, &synthetic_defer_local())
                }
                HookSafetyMode::DelegatedGatekeeper => adapter.format_response(
                    event,
                    &fallback,
                    &synthetic_deny(
                        "PS Hub failed to parse hook payload — blocked for safety",
                        ResponseSource::Timeout,
                    ),
                ),
            };
        }
    };

    let base_url = hub_url.trim_end_matches('/');
    let client = match build_http_client(base_url) {
        Ok(c) => c,
        Err(err) => {
            warn!("failed to construct HTTP client for hub hook: {err}");
            return handle_unavailable_or_timeout(adapter.as_ref(), event, &parsed, safety_mode);
        }
    };

    // Fast-path routing check (300ms connect timeout, 6s request timeout for live PSN presence check)
    match check_should_intercept(&client, base_url, hook_token).await {
        FastPathResult::LocalPassThrough => {
            return handle_local_pass_through(
                adapter.as_ref(),
                event,
                &parsed,
                safety_mode,
                platform,
            );
        }
        FastPathResult::Unreachable => {
            return handle_unavailable_or_timeout(adapter.as_ref(), event, &parsed, safety_mode);
        }
        FastPathResult::Intercept => {}
    }

    // Long-poll decision submission (560s timeout, safely inside 600s agent hook timeout)
    let incoming = parsed.to_incoming_event();
    let decisions_url = format!("{base_url}/v1/hook/decisions");
    let response = match client
        .post(&decisions_url)
        .header(HOOK_TOKEN_HEADER, hook_token)
        .timeout(LONG_POLL_TIMEOUT)
        .json(&incoming)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.json::<DecisionResponse>().await {
            Ok(decision_resp) => decision_resp,
            Err(err) => {
                warn!("failed to decode Hub decision response: {err}");
                return handle_unavailable_or_timeout(
                    adapter.as_ref(),
                    event,
                    &parsed,
                    safety_mode,
                );
            }
        },
        Ok(resp) => {
            warn!("Hub /v1/hook/decisions returned HTTP {}", resp.status());
            return handle_unavailable_or_timeout(adapter.as_ref(), event, &parsed, safety_mode);
        }
        Err(err) => {
            warn!("Hub /v1/hook/decisions request failed: {err}");
            return handle_unavailable_or_timeout(adapter.as_ref(), event, &parsed, safety_mode);
        }
    };

    if !parsed.blocking {
        return HookOutput::allow_empty();
    }

    if response.action == DecisionAction::DeferLocal
        || response.source == ResponseSource::Timeout
    {
        return match safety_mode {
            HookSafetyMode::NativePreserving => adapter.format_response(event, &parsed, &response),
            HookSafetyMode::DelegatedGatekeeper => adapter.format_response(
                event,
                &parsed,
                &synthetic_deny(FAIL_CLOSED_REASON, ResponseSource::Timeout),
            ),
        };
    }

    adapter.format_response(event, &parsed, &response)
}

/// Synchronous wrapper around [`run_hook`] for CLI entrypoints that do not already
/// own a Tokio runtime.
pub fn run_hook_sync(
    agent: AgentKind,
    event: &str,
    stdin_raw: &str,
    hub_url: &str,
    hook_token: &str,
    safety_override: Option<HookSafetyMode>,
    platform: &dyn PlatformHost,
) -> HookOutput {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(run_hook(
            agent,
            event,
            stdin_raw,
            hub_url,
            hook_token,
            safety_override,
            platform,
        )),
        Err(err) => {
            warn!("failed to build tokio runtime for hook: {err}");
            let adapter = agents::adapter_for(agent);
            let safety_mode =
                safety_override.unwrap_or_else(|| adapter.default_safety_mode(event));
            let parsed = adapter
                .parse_stdin(event, stdin_raw)
                .unwrap_or_else(|_| ParsedHookEvent::fallback_for_parse_error(agent));
            handle_unavailable_or_timeout(adapter.as_ref(), event, &parsed, safety_mode)
        }
    }
}

async fn check_should_intercept(
    client: &reqwest::Client,
    base_url: &str,
    hook_token: &str,
) -> FastPathResult {
    let url = format!("{base_url}/v1/hook/should-intercept");
    match client
        .post(&url)
        .header(HOOK_TOKEN_HEADER, hook_token)
        .timeout(FAST_PATH_TIMEOUT)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            match resp.json::<ShouldInterceptResponse>().await {
                Ok(body) if body.intercept => FastPathResult::Intercept,
                Ok(_) => FastPathResult::LocalPassThrough,
                Err(err) => {
                    warn!("failed to decode /v1/hook/should-intercept response: {err}");
                    FastPathResult::Unreachable
                }
            }
        }
        Ok(resp) => {
            warn!(
                "Hub /v1/hook/should-intercept returned HTTP {}",
                resp.status()
            );
            FastPathResult::Unreachable
        }
        Err(_) => FastPathResult::Unreachable,
    }
}

fn handle_local_pass_through(
    adapter: &dyn AgentAdapter,
    event: &str,
    parsed: &ParsedHookEvent,
    safety_mode: HookSafetyMode,
    platform: &dyn PlatformHost,
) -> HookOutput {
    if !parsed.blocking {
        return HookOutput::allow_empty();
    }

    match safety_mode {
        HookSafetyMode::NativePreserving => {
            adapter.format_response(event, parsed, &synthetic_defer_local())
        }
        HookSafetyMode::DelegatedGatekeeper => {
            if parsed.risk == RiskLevel::Low {
                return adapter.format_response(event, parsed, &synthetic_allow());
            }

            let title = format!(
                "{} · {} · {}",
                parsed.agent.display_name(),
                parsed.risk.short_label(),
                parsed.project_name
            );
            let message = if parsed.summary.is_empty() {
                parsed.detail.as_str()
            } else {
                parsed.summary.as_str()
            };

            match platform.confirm_local(&title, message, parsed.risk) {
                Ok(true) => adapter.format_response(event, parsed, &synthetic_allow()),
                Ok(false) => adapter.format_response(
                    event,
                    parsed,
                    &synthetic_deny("Denied locally by user", ResponseSource::MacCli),
                ),
                Err(err) => {
                    warn!("local confirmation dialog failed (failing closed): {err}");
                    adapter.format_response(
                        event,
                        parsed,
                        &synthetic_deny(
                            "Local confirmation unavailable — blocked for safety",
                            ResponseSource::MacCli,
                        ),
                    )
                }
            }
        }
    }
}

fn handle_unavailable_or_timeout(
    adapter: &dyn AgentAdapter,
    event: &str,
    parsed: &ParsedHookEvent,
    safety_mode: HookSafetyMode,
) -> HookOutput {
    if !parsed.blocking {
        return HookOutput::allow_empty();
    }

    match safety_mode {
        HookSafetyMode::NativePreserving => {
            adapter.format_response(event, parsed, &synthetic_defer_local())
        }
        HookSafetyMode::DelegatedGatekeeper => adapter.format_response(
            event,
            parsed,
            &synthetic_deny(FAIL_CLOSED_REASON, ResponseSource::Timeout),
        ),
    }
}

fn build_http_client(base_url: &str) -> Result<reqwest::Client, reqwest::Error> {
    let is_loopback = Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]"));

    let mut builder = reqwest::Client::builder().connect_timeout(FAST_PATH_CONNECT_TIMEOUT);
    if is_loopback {
        builder = builder.no_proxy();
    }
    builder.build()
}

fn synthetic_allow() -> DecisionResponse {
    DecisionResponse {
        request_id: String::new(),
        action: DecisionAction::Allow,
        selected_option: None,
        text: None,
        source: ResponseSource::MacCli,
        resolved_at: Utc::now().timestamp_millis(),
    }
}

fn synthetic_deny(reason: &str, source: ResponseSource) -> DecisionResponse {
    DecisionResponse {
        request_id: String::new(),
        action: DecisionAction::Deny,
        selected_option: None,
        text: Some(reason.to_string()),
        source,
        resolved_at: Utc::now().timestamp_millis(),
    }
}

fn synthetic_defer_local() -> DecisionResponse {
    DecisionResponse {
        request_id: String::new(),
        action: DecisionAction::DeferLocal,
        selected_option: None,
        text: None,
        source: ResponseSource::Timeout,
        resolved_at: Utc::now().timestamp_millis(),
    }
}

use crate::agents::{
    build_tool_approval_event, build_turn_stop_info, deny_reason, extract_str, AgentAdapter,
    HookOutput, ParsedHookEvent,
};
use crate::model::{AgentKind, DecisionAction, DecisionResponse, HookSafetyMode};
use anyhow::{Context, Result};
use serde_json::{json, Value};

#[derive(Debug, Default, Clone, Copy)]
pub struct CodexAdapter;

impl AgentAdapter for CodexAdapter {
    fn parse_stdin(&self, event: &str, raw_json: &str) -> Result<ParsedHookEvent> {
        let root: Value =
            serde_json::from_str(raw_json).context("failed to parse Codex hook stdin JSON")?;

        match event.trim().to_ascii_lowercase().as_str() {
            "stop" => {
                let text = extract_str(
                    &root,
                    &[
                        "last_assistant_message",
                        "last-assistant-message",
                        "lastAssistantMessage",
                        "message",
                        "summary",
                    ],
                )
                .unwrap_or("")
                .to_string();
                Ok(build_turn_stop_info(AgentKind::Codex, &root, text))
            }
            _ => Ok(build_tool_approval_event(AgentKind::Codex, &root)),
        }
    }

    fn format_response(
        &self,
        event: &str,
        _parsed: &ParsedHookEvent,
        resp: &DecisionResponse,
    ) -> HookOutput {
        if event.trim().eq_ignore_ascii_case("stop") {
            return HookOutput::allow_empty();
        }

        match resp.action {
            DecisionAction::Allow
            | DecisionAction::AllowSession
            | DecisionAction::Continue
            | DecisionAction::Answer
            | DecisionAction::DeferLocal => HookOutput::allow_empty(),
            DecisionAction::Deny => HookOutput::stdout_json(&json!({
                "decision": "block",
                "reason": deny_reason(resp)
            })),
        }
    }

    fn default_safety_mode(&self, event: &str) -> HookSafetyMode {
        match event.trim().to_ascii_lowercase().as_str() {
            "pretooluse" | "pre_tool_use" => HookSafetyMode::DelegatedGatekeeper,
            _ => HookSafetyMode::NativePreserving,
        }
    }
}

use crate::agents::{
    build_tool_approval_event, build_turn_stop_info, deny_reason, extract_str, AgentAdapter,
    HookOutput, ParsedHookEvent,
};
use crate::model::{AgentKind, DecisionAction, DecisionResponse, HookSafetyMode};
use anyhow::{Context, Result};
use serde_json::Value;

#[derive(Debug, Default, Clone, Copy)]
pub struct GeminiAdapter;

impl AgentAdapter for GeminiAdapter {
    fn parse_stdin(&self, event: &str, raw_json: &str) -> Result<ParsedHookEvent> {
        let root: Value =
            serde_json::from_str(raw_json).context("failed to parse Gemini hook stdin JSON")?;

        match event.trim().to_ascii_lowercase().as_str() {
            "notification" | "afteragent" | "after_agent" => {
                let text = extract_str(
                    &root,
                    &[
                        "prompt_response",
                        "promptResponse",
                        "message",
                        "response",
                        "title",
                        "summary",
                    ],
                )
                .unwrap_or("")
                .to_string();
                Ok(build_turn_stop_info(AgentKind::GeminiCli, &root, text))
            }
            _ => Ok(build_tool_approval_event(AgentKind::GeminiCli, &root)),
        }
    }

    fn format_response(
        &self,
        event: &str,
        _parsed: &ParsedHookEvent,
        resp: &DecisionResponse,
    ) -> HookOutput {
        match event.trim().to_ascii_lowercase().as_str() {
            "notification" | "afteragent" | "after_agent" => HookOutput::allow_empty(),
            _ => match resp.action {
                DecisionAction::Allow
                | DecisionAction::AllowSession
                | DecisionAction::Continue
                | DecisionAction::Answer
                | DecisionAction::DeferLocal => HookOutput::allow_empty(),
                DecisionAction::Deny => HookOutput::stderr_exit(2, deny_reason(resp)),
            },
        }
    }

    fn default_safety_mode(&self, event: &str) -> HookSafetyMode {
        match event.trim().to_ascii_lowercase().as_str() {
            "beforetool" | "before_tool" => HookSafetyMode::DelegatedGatekeeper,
            _ => HookSafetyMode::NativePreserving,
        }
    }
}

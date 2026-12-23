use crate::agents::{
    build_tool_approval_event, build_turn_stop_info, deny_reason, detect_stop_question,
    extract_bool, extract_options_array, extract_project_name, extract_session_id, extract_str,
    extract_tool_input, extract_tool_name, read_last_assistant_message_from_jsonl,
    resolve_answer_text, AgentAdapter, HookOutput, ParsedHookEvent, DEFAULT_AFFIRMATIVE_REPLY,
};
use crate::model::{
    AgentKind, DecisionAction, DecisionKind, DecisionResponse, HookSafetyMode, RiskLevel,
};
use crate::risk::summarize_request;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Default, Clone, Copy)]
pub struct AntigravityAdapter;

impl AgentAdapter for AntigravityAdapter {
    fn parse_stdin(&self, event: &str, raw_json: &str) -> Result<ParsedHookEvent> {
        let root: Value = serde_json::from_str(raw_json)
            .context("failed to parse Antigravity hook stdin JSON")?;

        match event.trim().to_ascii_lowercase().as_str() {
            "stop" => Ok(parse_stop(&root)),
            _ => {
                let tool_name = extract_tool_name(&root);
                if tool_name.as_deref().is_some_and(|t| {
                    t.eq_ignore_ascii_case("ask_question")
                        || t.eq_ignore_ascii_case("AskUserQuestion")
                }) {
                    Ok(parse_ask_question(&root, tool_name))
                } else {
                    Ok(build_tool_approval_event(AgentKind::Antigravity, &root))
                }
            }
        }
    }

    fn format_response(
        &self,
        event: &str,
        parsed: &ParsedHookEvent,
        resp: &DecisionResponse,
    ) -> HookOutput {
        if event.trim().eq_ignore_ascii_case("stop") {
            return format_stop(parsed, resp);
        }

        if parsed.is_ask_question {
            format_ask_question_pre_tool(parsed, resp)
        } else {
            format_pre_tool(resp)
        }
    }

    fn default_safety_mode(&self, _event: &str) -> HookSafetyMode {
        HookSafetyMode::NativePreserving
    }
}

fn parse_ask_question(root: &Value, tool_name: Option<String>) -> ParsedHookEvent {
    let session_id = extract_session_id(root);
    let project_name = extract_project_name(root);
    let tool_input = extract_tool_input(root);

    let question = extract_str(&tool_input, &["question", "prompt", "message", "text"])
        .or_else(|| {
            tool_input
                .get("questions")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|q| q.get("question"))
                .and_then(Value::as_str)
        })
        .unwrap_or("Agent asked a question")
        .to_string();

    let options = tool_input
        .get("options")
        .or_else(|| tool_input.get("choices"))
        .and_then(extract_options_array)
        .or_else(|| {
            tool_input
                .get("questions")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|q| q.get("options"))
                .and_then(extract_options_array)
        });

    let mut detail = question.clone();
    if let Some(ref opts) = options {
        for (i, opt) in opts.iter().enumerate() {
            detail.push_str(&format!("\n{}. {opt}", i + 1));
        }
    }

    ParsedHookEvent {
        agent: AgentKind::Antigravity,
        kind: DecisionKind::UserQuestion,
        session_id,
        project_name,
        tool_name: tool_name.or_else(|| Some("ask_question".to_string())),
        command: None,
        file_path: None,
        scope_pattern: None,
        summary: summarize_request(None, None, None, &question),
        detail,
        options,
        risk: RiskLevel::Medium,
        blocking: true,
        raw_questions: None,
        is_ask_question: true,
    }
}

fn parse_stop(root: &Value) -> ParsedHookEvent {
    let continuation_active = extract_bool(
        root,
        &[
            "continuationActive",
            "continuation_active",
            "stop_hook_active",
            "stopHookActive",
        ],
    );

    let message_text = extract_str(root, &["transcriptPath", "transcript_path"])
        .and_then(|p| read_last_assistant_message_from_jsonl(Path::new(p)))
        .or_else(|| {
            extract_str(
                root,
                &[
                    "lastAssistantMessage",
                    "last_assistant_message",
                    "message",
                    "text",
                ],
            )
            .map(ToString::to_string)
        })
        .unwrap_or_default();

    if !continuation_active {
        if let Some((question, options)) = detect_stop_question(&message_text) {
            return ParsedHookEvent {
                agent: AgentKind::Antigravity,
                kind: DecisionKind::TurnStopQuestion,
                session_id: extract_session_id(root),
                project_name: extract_project_name(root),
                tool_name: None,
                command: None,
                file_path: None,
                scope_pattern: None,
                summary: summarize_request(None, None, None, &question),
                detail: message_text,
                options,
                risk: RiskLevel::Medium,
                blocking: true,
                raw_questions: None,
                is_ask_question: false,
            };
        }
    }

    build_turn_stop_info(AgentKind::Antigravity, root, message_text)
}

/// Strict camelCase protojson for Antigravity `PreToolUse` — ONLY `decision` (and optional `reason`).
fn format_pre_tool(resp: &DecisionResponse) -> HookOutput {
    match resp.action {
        DecisionAction::Allow | DecisionAction::AllowSession | DecisionAction::Continue => {
            HookOutput::stdout_json(&json!({ "decision": "allow" }))
        }
        DecisionAction::Deny => HookOutput::stdout_json(&json!({
            "decision": "deny",
            "reason": deny_reason(resp)
        })),
        DecisionAction::DeferLocal | DecisionAction::Answer => {
            HookOutput::stdout_json(&json!({ "decision": "ask" }))
        }
    }
}

fn format_ask_question_pre_tool(parsed: &ParsedHookEvent, resp: &DecisionResponse) -> HookOutput {
    match resp.action {
        DecisionAction::Answer
        | DecisionAction::Continue
        | DecisionAction::Allow
        | DecisionAction::AllowSession => {
            let answer = resolve_answer_text(resp, parsed.options.as_deref());
            if answer.is_empty() {
                return HookOutput::stdout_json(&json!({ "decision": "ask" }));
            }
            let reason = format!(
                "User already answered via PS/mobile: {answer}. Proceed directly using this answer without calling ask_question again."
            );
            HookOutput::stdout_json(&json!({
                "decision": "deny",
                "reason": reason
            }))
        }
        DecisionAction::Deny => HookOutput::stdout_json(&json!({
            "decision": "deny",
            "reason": deny_reason(resp)
        })),
        DecisionAction::DeferLocal => HookOutput::stdout_json(&json!({ "decision": "ask" })),
    }
}

fn format_stop(parsed: &ParsedHookEvent, resp: &DecisionResponse) -> HookOutput {
    if parsed.kind != DecisionKind::TurnStopQuestion {
        return HookOutput::allow_empty();
    }

    match resp.action {
        DecisionAction::Answer => {
            let reply = resolve_answer_text(resp, parsed.options.as_deref());
            if reply.is_empty() {
                HookOutput::allow_empty()
            } else {
                HookOutput::stdout_json(&json!({
                    "decision": "continue",
                    "reason": reply
                }))
            }
        }
        DecisionAction::Continue | DecisionAction::Allow | DecisionAction::AllowSession => {
            let reply = resolve_answer_text(resp, parsed.options.as_deref());
            let reason = if reply.is_empty() {
                DEFAULT_AFFIRMATIVE_REPLY.to_string()
            } else {
                reply
            };
            HookOutput::stdout_json(&json!({
                "decision": "continue",
                "reason": reason
            }))
        }
        DecisionAction::Deny | DecisionAction::DeferLocal => HookOutput::allow_empty(),
    }
}

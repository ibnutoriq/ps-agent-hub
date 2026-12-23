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
use serde_json::{json, Map, Value};
use std::path::Path;

#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeAdapter;

impl AgentAdapter for ClaudeAdapter {
    fn parse_stdin(&self, event: &str, raw_json: &str) -> Result<ParsedHookEvent> {
        let root: Value =
            serde_json::from_str(raw_json).context("failed to parse Claude hook stdin JSON")?;

        match event.trim().to_ascii_lowercase().as_str() {
            "permissionrequest" | "permission_request" => {
                Ok(build_tool_approval_event(AgentKind::Claude, &root))
            }
            "pretooluse" | "pre_tool_use" => {
                let tool_name = extract_tool_name(&root);
                if tool_name
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("AskUserQuestion"))
                {
                    Ok(parse_ask_user_question(&root))
                } else {
                    Ok(build_tool_approval_event(AgentKind::Claude, &root))
                }
            }
            "stop" => Ok(parse_stop(&root)),
            _ => Ok(build_tool_approval_event(AgentKind::Claude, &root)),
        }
    }

    fn format_response(
        &self,
        event: &str,
        parsed: &ParsedHookEvent,
        resp: &DecisionResponse,
    ) -> HookOutput {
        match event.trim().to_ascii_lowercase().as_str() {
            "permissionrequest" | "permission_request" => format_permission_request(resp),
            "pretooluse" | "pre_tool_use" => {
                if parsed.is_ask_question {
                    format_ask_user_question(parsed, resp)
                } else {
                    format_pre_tool_use(resp)
                }
            }
            "stop" => format_stop(parsed, resp),
            _ => format_permission_request(resp),
        }
    }

    fn default_safety_mode(&self, _event: &str) -> HookSafetyMode {
        HookSafetyMode::NativePreserving
    }
}

fn parse_ask_user_question(root: &Value) -> ParsedHookEvent {
    let session_id = extract_session_id(root);
    let project_name = extract_project_name(root);
    let tool_input = extract_tool_input(root);
    let raw_questions = tool_input.get("questions").cloned();

    let mut summary = String::new();
    let mut detail_lines = Vec::new();
    let mut options: Option<Vec<String>> = None;

    if let Some(arr) = raw_questions.as_ref().and_then(Value::as_array) {
        for (idx, q) in arr.iter().enumerate() {
            let q_text = q
                .get("question")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if idx == 0 && !q_text.is_empty() {
                summary = q_text.to_string();
            }
            if !q_text.is_empty() {
                detail_lines.push(q_text.to_string());
            }
            if let Some(opt_val) = q.get("options") {
                if idx == 0 {
                    options = extract_options_array(opt_val);
                }
                if let Some(opt_arr) = opt_val.as_array() {
                    for (opt_i, item) in opt_arr.iter().enumerate() {
                        let label = item
                            .get("label")
                            .and_then(Value::as_str)
                            .or_else(|| item.as_str())
                            .unwrap_or("");
                        let desc = item
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if !label.is_empty() {
                            if desc.is_empty() {
                                detail_lines.push(format!("{}. {label}", opt_i + 1));
                            } else {
                                detail_lines.push(format!("{}. {label} — {desc}", opt_i + 1));
                            }
                        }
                    }
                }
            }
        }
    } else if let Some(q_text) = extract_str(&tool_input, &["question", "prompt", "message"]) {
        summary = q_text.to_string();
        detail_lines.push(q_text.to_string());
        if let Some(opt_val) = tool_input.get("options") {
            options = extract_options_array(opt_val);
        }
    }

    if summary.is_empty() {
        summary = "Agent asked a question".to_string();
    } else {
        summary = summarize_request(None, None, None, &summary);
    }

    let detail = if detail_lines.is_empty() {
        summary.clone()
    } else {
        detail_lines.join("\n")
    };

    ParsedHookEvent {
        agent: AgentKind::Claude,
        kind: DecisionKind::UserQuestion,
        session_id,
        project_name,
        tool_name: Some("AskUserQuestion".to_string()),
        command: None,
        file_path: None,
        scope_pattern: None,
        summary,
        detail,
        options,
        risk: RiskLevel::Medium,
        blocking: true,
        raw_questions,
        is_ask_question: true,
    }
}

fn parse_stop(root: &Value) -> ParsedHookEvent {
    let stop_hook_active = extract_bool(root, &["stop_hook_active", "stopHookActive"]);
    let message_text = extract_str(
        root,
        &[
            "last_assistant_message",
            "lastAssistantMessage",
            "assistant_message",
            "message",
            "text",
        ],
    )
    .map(ToString::to_string)
    .or_else(|| {
        extract_str(root, &["transcript_path", "transcriptPath"])
            .and_then(|p| read_last_assistant_message_from_jsonl(Path::new(p)))
    })
    .unwrap_or_default();

    if !stop_hook_active {
        if let Some((question, options)) = detect_stop_question(&message_text) {
            return ParsedHookEvent {
                agent: AgentKind::Claude,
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

    build_turn_stop_info(AgentKind::Claude, root, message_text)
}

fn format_permission_request(resp: &DecisionResponse) -> HookOutput {
    match resp.action {
        DecisionAction::Allow | DecisionAction::AllowSession | DecisionAction::Continue => {
            HookOutput::stdout_json(&json!({
                "hookSpecificOutput": {
                    "hookEventName": "PermissionRequest",
                    "decision": {
                        "behavior": "allow"
                    }
                }
            }))
        }
        DecisionAction::Deny => HookOutput::stdout_json(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": {
                    "behavior": "deny",
                    "message": deny_reason(resp)
                }
            }
        })),
        DecisionAction::DeferLocal | DecisionAction::Answer => HookOutput::allow_empty(),
    }
}

fn format_ask_user_question(parsed: &ParsedHookEvent, resp: &DecisionResponse) -> HookOutput {
    match resp.action {
        DecisionAction::Answer
        | DecisionAction::Continue
        | DecisionAction::Allow
        | DecisionAction::AllowSession => {
            let answer = resolve_answer_text(resp, parsed.options.as_deref());
            if answer.is_empty() {
                return HookOutput::allow_empty();
            }
            let mut answers = Map::new();
            let questions_val = parsed
                .raw_questions
                .clone()
                .unwrap_or_else(|| Value::Array(Vec::new()));

            if let Some(arr) = questions_val.as_array() {
                for q in arr {
                    if let Some(q_text) = q.get("question").and_then(Value::as_str) {
                        answers.insert(q_text.to_string(), Value::String(answer.clone()));
                    }
                }
            }
            if answers.is_empty() {
                answers.insert(parsed.summary.clone(), Value::String(answer));
            }

            HookOutput::stdout_json(&json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "updatedInput": {
                        "questions": questions_val,
                        "answers": Value::Object(answers)
                    }
                }
            }))
        }
        DecisionAction::Deny => HookOutput::stdout_json(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": deny_reason(resp)
            }
        })),
        DecisionAction::DeferLocal => HookOutput::allow_empty(),
    }
}

fn format_pre_tool_use(resp: &DecisionResponse) -> HookOutput {
    match resp.action {
        DecisionAction::Allow | DecisionAction::AllowSession | DecisionAction::Continue => {
            HookOutput::stdout_json(&json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow"
                }
            }))
        }
        DecisionAction::Deny => HookOutput::stdout_json(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": deny_reason(resp)
            }
        })),
        DecisionAction::DeferLocal | DecisionAction::Answer => HookOutput::allow_empty(),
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
                    "decision": "block",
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
                "decision": "block",
                "reason": reason
            }))
        }
        DecisionAction::Deny | DecisionAction::DeferLocal => HookOutput::allow_empty(),
    }
}

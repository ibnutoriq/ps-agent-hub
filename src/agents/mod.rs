pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod gemini;

use crate::hub::IncomingHookEvent;
use crate::model::{AgentKind, DecisionKind, DecisionResponse, HookSafetyMode, RiskLevel};
use crate::risk::{classify_risk, extract_scope_pattern, summarize_request};
use anyhow::Result;
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutput {
    pub exit_code: i32,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

impl HookOutput {
    pub fn allow_empty() -> Self {
        Self {
            exit_code: 0,
            stdout: None,
            stderr: None,
        }
    }

    pub fn stdout_json(val: &Value) -> Self {
        Self {
            exit_code: 0,
            stdout: Some(val.to_string()),
            stderr: None,
        }
    }

    pub fn stderr_exit(exit_code: i32, msg: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: None,
            stderr: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedHookEvent {
    pub agent: AgentKind,
    pub kind: DecisionKind,
    pub session_id: String,
    pub project_name: String,
    pub tool_name: Option<String>,
    pub command: Option<String>,
    pub file_path: Option<String>,
    pub scope_pattern: Option<String>,
    pub summary: String,
    pub detail: String,
    pub options: Option<Vec<String>>,
    pub risk: RiskLevel,
    pub blocking: bool,
    pub raw_questions: Option<Value>,
    pub is_ask_question: bool,
}

impl ParsedHookEvent {
    pub fn to_incoming_event(&self) -> IncomingHookEvent {
        IncomingHookEvent {
            id: None,
            agent: self.agent,
            kind: self.kind,
            session_id: self.session_id.clone(),
            project_name: self.project_name.clone(),
            tool_name: self.tool_name.clone(),
            command: self.command.clone(),
            file_path: self.file_path.clone(),
            scope_pattern: self.scope_pattern.clone(),
            summary: Some(self.summary.clone()),
            detail: self.detail.clone(),
            options: self.options.clone(),
            risk: Some(self.risk),
            blocking: Some(self.blocking),
            ttl_ms: None,
        }
    }

    pub fn fallback_for_parse_error(agent: AgentKind) -> Self {
        Self {
            agent,
            kind: DecisionKind::ToolApproval,
            session_id: "unknown".to_string(),
            project_name: "unknown".to_string(),
            tool_name: None,
            command: None,
            file_path: None,
            scope_pattern: None,
            summary: "Unparseable hook payload".to_string(),
            detail: String::new(),
            options: None,
            risk: RiskLevel::High,
            blocking: true,
            raw_questions: None,
            is_ask_question: false,
        }
    }
}

pub trait AgentAdapter: Send + Sync {
    fn parse_stdin(&self, event: &str, raw_json: &str) -> Result<ParsedHookEvent>;

    fn format_response(
        &self,
        event: &str,
        parsed: &ParsedHookEvent,
        resp: &DecisionResponse,
    ) -> HookOutput;

    fn default_safety_mode(&self, event: &str) -> HookSafetyMode;
}

pub fn adapter_for(agent: AgentKind) -> Box<dyn AgentAdapter> {
    match agent {
        AgentKind::Claude => Box::new(claude::ClaudeAdapter),
        AgentKind::Codex => Box::new(codex::CodexAdapter),
        AgentKind::GeminiCli => Box::new(gemini::GeminiAdapter),
        AgentKind::Antigravity => Box::new(antigravity::AntigravityAdapter),
    }
}

/// Inspects an assistant's final message to determine whether the turn ended
/// with a user-facing question (optionally with numbered choices) versus a
/// plain completion summary.
///
/// Fenced code blocks (` ```...``` `) are stripped first so `?` operators inside
/// code snippets never produce false positives.
pub fn detect_stop_question(text: &str) -> Option<(String, Option<Vec<String>>)> {
    let cleaned = strip_fenced_code_blocks(text);
    let lines: Vec<&str> = cleaned
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if lines.is_empty() {
        return None;
    }

    let window_start = lines.len().saturating_sub(16);
    let tail = &lines[window_start..];

    // Pattern 1: Question followed by numbered options (1. / 1) / (1))
    if let Some((opt_start, options)) = extract_trailing_numbered_options(tail) {
        if opt_start > 0 {
            // Check lines immediately preceding the options for a question prompt.
            let search_from = opt_start.saturating_sub(3);
            for idx in (search_from..opt_start).rev() {
                let candidate = strip_markdown_emphasis(tail[idx]);
                if is_question_line(&candidate) || is_explicit_choice_prompt(&candidate) {
                    return Some((candidate, Some(options)));
                }
            }
        }
    }

    // Pattern 2: Numbered options followed by a question line at the end
    let last_idx = tail.len() - 1;
    let last_line = strip_markdown_emphasis(tail[last_idx]);
    if is_question_line(&last_line) {
        let options = if last_idx >= 2 {
            extract_trailing_numbered_options(&tail[..last_idx]).map(|(_, opts)| opts)
        } else {
            None
        };
        return Some((last_line, options));
    }

    // Pattern 3: Penultimate line is a question and final line is a brief reply hint
    if tail.len() >= 2 {
        let prev = strip_markdown_emphasis(tail[last_idx - 1]);
        if is_question_line(&prev) && is_reply_hint(&last_line) {
            let options = if last_idx >= 3 {
                extract_trailing_numbered_options(&tail[..last_idx - 1]).map(|(_, opts)| opts)
            } else {
                None
            };
            return Some((prev, options));
        }
    }

    None
}

fn strip_fenced_code_blocks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_fence = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn strip_markdown_emphasis(line: &str) -> String {
    line.trim()
        .trim_start_matches(['#', '>', ' '])
        .trim()
        .trim_matches(|c: char| matches!(c, '*' | '_'))
        .trim()
        .to_string()
}

fn is_question_line(line: &str) -> bool {
    let trimmed = line
        .trim()
        .trim_end_matches(['*', '_', '"', '\'', ')', '`', ' ']);
    trimmed.ends_with('?') && trimmed.len() >= 3
}

fn is_explicit_choice_prompt(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "which option",
        "which approach",
        "which one",
        "please choose",
        "please select",
        "choose an option",
        "select an option",
        "let me know which",
        "would you like",
        "do you want",
        "should i",
        "pilih ",
        "apakah ",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_reply_hint(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "reply with",
        "let me know",
        "please confirm",
        "please reply",
        "balas ",
        "pilih ",
        "enter a number",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Finds a contiguous 1-indexed numbered list at the end of `lines` (ignoring at most
/// one trailing reply-hint line). Returns `(start_index, options)` if >= 2 options exist.
fn extract_trailing_numbered_options(lines: &[&str]) -> Option<(usize, Vec<String>)> {
    if lines.len() < 2 {
        return None;
    }

    let mut end = lines.len();
    if end >= 3
        && parse_numbered_item(lines[end - 1]).is_none()
        && is_reply_hint(&strip_markdown_emphasis(lines[end - 1]))
    {
        end -= 1;
    }

    let mut parsed_rev: Vec<(usize, u32, String)> = Vec::new();
    for idx in (0..end).rev() {
        if let Some((num, text)) = parse_numbered_item(lines[idx]) {
            parsed_rev.push((idx, num, text));
        } else {
            break;
        }
    }

    if parsed_rev.len() < 2 || parsed_rev.len() > 9 {
        return None;
    }

    parsed_rev.reverse();
    for (i, (_, num, _)) in parsed_rev.iter().enumerate() {
        if *num != (i as u32 + 1) {
            return None;
        }
    }

    let start_idx = parsed_rev[0].0;
    let options = parsed_rev.into_iter().map(|(_, _, text)| text).collect();
    Some((start_idx, options))
}

fn parse_numbered_item(line: &str) -> Option<(u32, String)> {
    let trimmed = line.trim();
    // Support "(1) Foo"
    if let Some(rest) = trimmed.strip_prefix('(') {
        if let Some((digits, after)) = rest.split_once(')') {
            if let Ok(num) = digits.parse::<u32>() {
                let text = strip_markdown_emphasis(after);
                if !text.is_empty() {
                    return Some((num, text));
                }
            }
        }
        return None;
    }

    // Support "1. Foo" or "1) Foo"
    let digit_end = trimmed.find(|c: char| !c.is_ascii_digit())?;
    if digit_end == 0 {
        return None;
    }
    let num = trimmed[..digit_end].parse::<u32>().ok()?;
    let after = &trimmed[digit_end..];
    let rest = after
        .strip_prefix('.')
        .or_else(|| after.strip_prefix(')'))?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let text = strip_markdown_emphasis(rest);
    if text.is_empty() {
        return None;
    }
    Some((num, text))
}

/// Reads the last assistant/model text message from a JSONL transcript file.
pub fn read_last_assistant_message_from_jsonl(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let mut last_assistant: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(text) = extract_assistant_text_from_entry(&val) {
            if !text.trim().is_empty() {
                last_assistant = Some(text);
            }
        }
    }

    last_assistant
}

fn extract_assistant_text_from_entry(val: &Value) -> Option<String> {
    let obj = val.as_object()?;

    // Handle nested { "type": "assistant", "message": { "role": "assistant", "content": ... } }
    if let Some(msg) = obj.get("message") {
        let is_assistant_type = obj
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(is_assistant_role);
        if is_assistant_type {
            if let Some(text) = extract_content_text(msg) {
                return Some(text);
            }
        }
        if let Some(text) = extract_assistant_text_from_entry(msg) {
            return Some(text);
        }
    }

    let role = obj
        .get("role")
        .or_else(|| obj.get("author"))
        .or_else(|| obj.get("sender"))
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)?;

    if !is_assistant_role(role) {
        return None;
    }

    extract_content_text(val)
}

fn is_assistant_role(role: &str) -> bool {
    matches!(
        role.trim().to_ascii_lowercase().as_str(),
        "assistant" | "model" | "agent"
    )
}

fn extract_content_text(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    let obj = val.as_object()?;

    if let Some(content) = obj.get("content") {
        if let Some(s) = content.as_str() {
            return Some(s.to_string());
        }
        if let Some(arr) = content.as_array() {
            let parts: Vec<&str> = arr
                .iter()
                .filter_map(|item| {
                    if let Some(s) = item.as_str() {
                        Some(s)
                    } else if let Some(item_obj) = item.as_object() {
                        let is_text = item_obj
                            .get("type")
                            .and_then(Value::as_str)
                            .is_none_or(|t| t == "text" || t == "output_text");
                        if is_text {
                            item_obj.get("text").and_then(Value::as_str)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .collect();
            if !parts.is_empty() {
                return Some(parts.join("\n"));
            }
        }
    }

    if let Some(parts_arr) = obj.get("parts").and_then(Value::as_array) {
        let parts: Vec<&str> = parts_arr
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect();
        if !parts.is_empty() {
            return Some(parts.join("\n"));
        }
    }

    for key in ["text", "message", "output", "response"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            return Some(s.to_string());
        }
    }

    None
}

pub(crate) fn extract_str<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let obj = val.as_object()?;
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

pub(crate) fn extract_bool(val: &Value, keys: &[&str]) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    for key in keys {
        if let Some(b) = obj.get(*key).and_then(Value::as_bool) {
            return b;
        }
    }
    false
}

pub(crate) fn extract_session_id(val: &Value) -> String {
    extract_str(
        val,
        &[
            "session_id",
            "sessionId",
            "conversation_id",
            "conversationId",
            "trajectory_id",
            "trajectoryId",
            "thread_id",
            "threadId",
        ],
    )
    .unwrap_or("default")
    .to_string()
}

pub(crate) fn extract_project_name(val: &Value) -> String {
    if let Some(p) = extract_str(
        val,
        &[
            "cwd",
            "working_directory",
            "workingDirectory",
            "project_dir",
            "projectDir",
            "workspace_path",
            "workspacePath",
        ],
    ) {
        return path_basename(p);
    }

    if let Some(obj) = val.as_object() {
        for key in ["workspacePaths", "workspace_paths"] {
            if let Some(first) = obj
                .get(key)
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
            {
                let trimmed = first.trim();
                if !trimmed.is_empty() {
                    return path_basename(trimmed);
                }
            }
        }
    }

    "unknown".to_string()
}

fn path_basename(path_str: &str) -> String {
    Path::new(path_str)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(path_str)
        .to_string()
}

pub(crate) fn extract_tool_name(val: &Value) -> Option<String> {
    extract_str(val, &["tool_name", "toolName", "tool"]).map(ToString::to_string)
}

pub(crate) fn extract_tool_input(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return Value::Null;
    };
    for key in [
        "tool_input",
        "toolInput",
        "input",
        "arguments",
        "parameters",
        "args",
    ] {
        if let Some(v) = obj.get(key) {
            return v.clone();
        }
    }
    Value::Null
}

pub(crate) fn extract_command_and_file(
    root: &Value,
    tool_input: &Value,
) -> (Option<String>, Option<String>) {
    let command = extract_str(
        tool_input,
        &["command", "CommandLine", "cmd", "script", "shell_command"],
    )
    .or_else(|| extract_str(root, &["command", "CommandLine", "cmd"]))
    .map(ToString::to_string);

    let file_path = extract_str(
        tool_input,
        &[
            "file_path",
            "filePath",
            "path",
            "TargetFile",
            "AbsolutePath",
            "Path",
            "target_path",
            "filename",
        ],
    )
    .or_else(|| extract_str(root, &["file_path", "filePath", "path"]))
    .map(ToString::to_string);

    (command, file_path)
}

pub(crate) fn format_tool_detail(
    command: Option<&str>,
    file_path: Option<&str>,
    tool_input: &Value,
) -> String {
    if let Some(cmd) = command.map(str::trim).filter(|s| !s.is_empty()) {
        return cmd.to_string();
    }
    if let Some(fp) = file_path.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(obj) = tool_input.as_object() {
            if let (Some(old), Some(new)) = (
                obj.get("old_string").and_then(Value::as_str),
                obj.get("new_string").and_then(Value::as_str),
            ) {
                return format!("File: {fp}\n--- old\n{old}\n+++ new\n{new}");
            }
            if let Some(content) = obj
                .get("content")
                .or_else(|| obj.get("CodeContent"))
                .and_then(Value::as_str)
            {
                return format!("File: {fp}\n{content}");
            }
        }
        return fp.to_string();
    }
    if !tool_input.is_null() {
        if let Some(s) = tool_input.as_str() {
            return s.to_string();
        }
        return serde_json::to_string_pretty(tool_input).unwrap_or_default();
    }
    String::new()
}

pub(crate) fn compute_local_risk(
    kind: DecisionKind,
    tool_name: Option<&str>,
    command: Option<&str>,
    file_path: Option<&str>,
    detail: &str,
) -> RiskLevel {
    let cmd_opt = command.map(str::trim).filter(|s| !s.is_empty());
    let file_opt = file_path.map(str::trim).filter(|s| !s.is_empty());
    match (cmd_opt, file_opt) {
        (Some(cmd), Some(fp)) => {
            classify_risk(kind, tool_name, cmd).max(classify_risk(kind, tool_name, fp))
        }
        (Some(cmd), None) => classify_risk(kind, tool_name, cmd),
        (None, Some(fp)) => {
            classify_risk(kind, tool_name, fp).max(classify_risk(kind, tool_name, detail))
        }
        (None, None) => classify_risk(kind, tool_name, detail),
    }
}

pub(crate) fn build_tool_approval_event(agent: AgentKind, root: &Value) -> ParsedHookEvent {
    let session_id = extract_session_id(root);
    let project_name = extract_project_name(root);
    let tool_name = extract_tool_name(root);
    let tool_input = extract_tool_input(root);
    let (command, file_path) = extract_command_and_file(root, &tool_input);
    let detail = format_tool_detail(command.as_deref(), file_path.as_deref(), &tool_input);
    let kind = DecisionKind::ToolApproval;
    let risk = compute_local_risk(
        kind,
        tool_name.as_deref(),
        command.as_deref(),
        file_path.as_deref(),
        &detail,
    );
    let scope_pattern =
        extract_scope_pattern(tool_name.as_deref(), command.as_deref(), &project_name);
    let summary = summarize_request(
        tool_name.as_deref(),
        command.as_deref(),
        file_path.as_deref(),
        &detail,
    );

    ParsedHookEvent {
        agent,
        kind,
        session_id,
        project_name,
        tool_name,
        command,
        file_path,
        scope_pattern,
        summary,
        detail,
        options: None,
        risk,
        blocking: true,
        raw_questions: None,
        is_ask_question: false,
    }
}

pub(crate) fn build_turn_stop_info(
    agent: AgentKind,
    root: &Value,
    text: String,
) -> ParsedHookEvent {
    let session_id = extract_session_id(root);
    let project_name = extract_project_name(root);
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("Turn completed");
    let summary = summarize_request(None, None, None, first_line);

    ParsedHookEvent {
        agent,
        kind: DecisionKind::TurnStopInfo,
        session_id,
        project_name,
        tool_name: None,
        command: None,
        file_path: None,
        scope_pattern: None,
        summary: if summary.is_empty() {
            "Turn completed".to_string()
        } else {
            summary
        },
        detail: text,
        options: None,
        risk: RiskLevel::Low,
        blocking: false,
        raw_questions: None,
        is_ask_question: false,
    }
}

pub(crate) fn resolve_answer_text(resp: &DecisionResponse, options: Option<&[String]>) -> String {
    if let Some(opt_idx) = resp.selected_option {
        if opt_idx >= 1 {
            if let Some(opt_text) = options.and_then(|opts| opts.get((opt_idx - 1) as usize)) {
                if let Some(extra) = resp
                    .text
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if extra != opt_text && extra != opt_idx.to_string() {
                        return format!("{opt_text} ({extra})");
                    }
                }
                return opt_text.clone();
            }
        }
    }
    if let Some(text) = resp
        .text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return text.to_string();
    }
    if let Some(opt_idx) = resp.selected_option {
        return opt_idx.to_string();
    }
    String::new()
}

pub(crate) const DEFAULT_AFFIRMATIVE_REPLY: &str = "Yes, please proceed.";

pub(crate) fn deny_reason(resp: &DecisionResponse) -> String {
    resp.text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Denied by user via PS Agent Hub")
        .to_string()
}

pub(crate) fn extract_options_array(val: &Value) -> Option<Vec<String>> {
    let arr = val.as_array()?;
    let opts: Vec<String> = arr
        .iter()
        .filter_map(|item| {
            if let Some(s) = item.as_str() {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_string())
            } else if let Some(obj) = item.as_object() {
                obj.get("label")
                    .or_else(|| obj.get("text"))
                    .or_else(|| obj.get("title"))
                    .or_else(|| obj.get("value"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            } else {
                None
            }
        })
        .collect();
    if opts.is_empty() {
        None
    } else {
        Some(opts)
    }
}

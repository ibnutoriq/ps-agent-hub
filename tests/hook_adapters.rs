use async_trait::async_trait;
use ps_agent_hub::agents::antigravity::AntigravityAdapter;
use ps_agent_hub::agents::claude::ClaudeAdapter;
use ps_agent_hub::agents::codex::CodexAdapter;
use ps_agent_hub::agents::gemini::GeminiAdapter;
use ps_agent_hub::agents::{detect_stop_question, AgentAdapter, HookOutput};
use ps_agent_hub::config::{HubConfig, PsnConfig};
use ps_agent_hub::hub::Hub;
use ps_agent_hub::model::{
    AgentKind, DecisionAction, DecisionKind, DecisionResponse, HookSafetyMode, Lang,
    ResponseSource, RiskLevel, RoutingMode,
};
use ps_agent_hub::platform::PlatformHost;
use ps_agent_hub::push::{
    PushDispatcher, PushNotificationPayload, PushSendError, PushUrgency, WebPushService,
};
use ps_agent_hub::server::build_router;
use ps_agent_hub::store::{PushSubscriptionRecord, Store};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

enum ConfirmBehavior {
    Allow,
    Deny,
    Error,
}

struct MockPlatform {
    idle_secs: AtomicU64,
    confirm_behavior: Mutex<ConfirmBehavior>,
    confirm_calls: AtomicUsize,
}

impl MockPlatform {
    fn new(idle_secs: u64, confirm_behavior: ConfirmBehavior) -> Self {
        Self {
            idle_secs: AtomicU64::new(idle_secs),
            confirm_behavior: Mutex::new(confirm_behavior),
            confirm_calls: AtomicUsize::new(0),
        }
    }

    fn set_confirm(&self, behavior: ConfirmBehavior) {
        *self.confirm_behavior.lock().unwrap() = behavior;
    }

    fn confirm_calls(&self) -> usize {
        self.confirm_calls.load(Ordering::SeqCst)
    }

    fn reset_confirm_calls(&self) {
        self.confirm_calls.store(0, Ordering::SeqCst);
    }
}

impl PlatformHost for MockPlatform {
    fn hid_idle_seconds(&self) -> anyhow::Result<u64> {
        Ok(self.idle_secs.load(Ordering::SeqCst))
    }

    fn confirm_local(
        &self,
        _title: &str,
        _message: &str,
        _risk: RiskLevel,
    ) -> anyhow::Result<bool> {
        self.confirm_calls.fetch_add(1, Ordering::SeqCst);
        match *self.confirm_behavior.lock().unwrap() {
            ConfirmBehavior::Allow => Ok(true),
            ConfirmBehavior::Deny => Ok(false),
            ConfirmBehavior::Error => anyhow::bail!("osascript unavailable"),
        }
    }

    fn notify_desktop(&self, _title: &str, _body: &str) -> anyhow::Result<()> {
        Ok(())
    }

    fn render_service_manifest(&self, _bin_path: &Path, _home_dir: &Path) -> String {
        String::new()
    }
}

struct NoopPushDispatcher;

#[async_trait]
impl PushDispatcher for NoopPushDispatcher {
    async fn send(
        &self,
        _sub: &PushSubscriptionRecord,
        _payload: &PushNotificationPayload,
        _urgency: PushUrgency,
    ) -> Result<(), PushSendError> {
        Ok(())
    }
}

struct LiveHubServer {
    _tmp: TempDir,
    hub: Arc<Hub>,
    base_url: String,
    hook_token: String,
    handle: tokio::task::JoinHandle<()>,
}

impl LiveHubServer {
    async fn start(mode: RoutingMode, idle_secs: u64, hook_expiry_secs: u64) -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let home = tmp.path().to_path_buf();
        let store = Arc::new(Store::open(&home.join("hub.db")).expect("open store"));
        let platform = Arc::new(MockPlatform::new(idle_secs, ConfirmBehavior::Deny));
        let push = Arc::new(
            WebPushService::with_dispatcher(&home, store.clone(), Arc::new(NoopPushDispatcher))
                .expect("init push"),
        );

        let config = HubConfig {
            mode,
            idle_threshold_secs: 20,
            hook_expiry_secs,
            lang: Lang::En,
            psn: PsnConfig::default(),
            ..HubConfig::default()
        };

        let hub =
            Arc::new(Hub::new(home, config, store, platform, None, push).expect("create hub"));
        let hook_token = hub.hook_token().to_string();
        let app = build_router(hub.clone());

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            _tmp: tmp,
            hub,
            base_url: format!("http://{addr}"),
            hook_token,
            handle,
        }
    }
}

impl Drop for LiveHubServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn make_resp(
    action: DecisionAction,
    selected_option: Option<u32>,
    text: Option<&str>,
    source: ResponseSource,
) -> DecisionResponse {
    DecisionResponse {
        request_id: "req-test".to_string(),
        action,
        selected_option,
        text: text.map(ToString::to_string),
        source,
        resolved_at: 1_700_000_000_000,
    }
}

fn parse_stdout_json(out: &HookOutput) -> Value {
    let raw = out
        .stdout
        .as_deref()
        .expect("expected stdout JSON to be present");
    serde_json::from_str(raw).expect("expected valid JSON stdout")
}

fn assert_exact_object_keys(val: &Value, expected: &[&str]) {
    let obj = val.as_object().expect("expected JSON object");
    let actual: HashSet<&str> = obj.keys().map(String::as_str).collect();
    let expected_set: HashSet<&str> = expected.iter().copied().collect();
    assert_eq!(
        actual, expected_set,
        "unexpected top-level keys in protojson: {val}"
    );
}

#[test]
fn claude_permission_request_allow_deny_and_defer() {
    let adapter = ClaudeAdapter;
    assert_eq!(
        adapter.default_safety_mode("PermissionRequest"),
        HookSafetyMode::NativePreserving
    );

    let raw = json!({
        "session_id": "claude-sess-1",
        "cwd": "/Users/dev/demo-app",
        "hook_event_name": "PermissionRequest",
        "tool_name": "Bash",
        "tool_input": {
            "command": "npm test",
            "description": "Run unit tests"
        }
    })
    .to_string();

    let parsed = adapter
        .parse_stdin("PermissionRequest", &raw)
        .expect("parse PermissionRequest");
    assert_eq!(parsed.agent, AgentKind::Claude);
    assert_eq!(parsed.kind, DecisionKind::ToolApproval);
    assert_eq!(parsed.session_id, "claude-sess-1");
    assert_eq!(parsed.project_name, "demo-app");
    assert_eq!(parsed.tool_name.as_deref(), Some("Bash"));
    assert_eq!(parsed.command.as_deref(), Some("npm test"));
    assert_eq!(parsed.risk, RiskLevel::Medium);
    assert!(parsed.blocking);

    for action in [DecisionAction::Allow, DecisionAction::AllowSession] {
        let out = adapter.format_response(
            "PermissionRequest",
            &parsed,
            &make_resp(action, None, None, ResponseSource::PlayStation),
        );
        assert_eq!(out.exit_code, 0);
        assert!(out.stderr.is_none());
        assert_eq!(
            parse_stdout_json(&out),
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PermissionRequest",
                    "decision": {
                        "behavior": "allow"
                    }
                }
            })
        );
    }

    let deny_out = adapter.format_response(
        "PermissionRequest",
        &parsed,
        &make_resp(
            DecisionAction::Deny,
            None,
            Some("Hold off until migration finishes"),
            ResponseSource::Iphone,
        ),
    );
    assert_eq!(deny_out.exit_code, 0);
    assert!(deny_out.stderr.is_none());
    assert_eq!(
        parse_stdout_json(&deny_out),
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": {
                    "behavior": "deny",
                    "message": "Hold off until migration finishes"
                }
            }
        })
    );

    let defer_out = adapter.format_response(
        "PermissionRequest",
        &parsed,
        &make_resp(
            DecisionAction::DeferLocal,
            None,
            None,
            ResponseSource::Timeout,
        ),
    );
    assert_eq!(defer_out.exit_code, 0);
    assert!(defer_out.stdout.is_none());
    assert!(defer_out.stderr.is_none());
}

#[test]
fn claude_ask_user_question_formats_updated_input_answers() {
    let adapter = ClaudeAdapter;
    let questions = json!([
        {
            "question": "Which database should we use?",
            "header": "Database",
            "options": [
                { "label": "SQLite", "description": "Embedded file database" },
                { "label": "Postgres", "description": "Full client-server RDBMS" }
            ],
            "multiSelect": false
        }
    ]);
    let raw = json!({
        "session_id": "claude-sess-2",
        "cwd": "/Users/dev/billing-api",
        "hook_event_name": "PreToolUse",
        "tool_name": "AskUserQuestion",
        "tool_input": {
            "questions": questions
        }
    })
    .to_string();

    let parsed = adapter
        .parse_stdin("PreToolUse", &raw)
        .expect("parse AskUserQuestion");
    assert_eq!(parsed.kind, DecisionKind::UserQuestion);
    assert!(parsed.blocking);
    assert_eq!(
        parsed.options.as_deref(),
        Some(&["SQLite".to_string(), "Postgres".to_string()][..])
    );

    // Selecting option 2 maps to "Postgres"
    let out = adapter.format_response(
        "PreToolUse",
        &parsed,
        &make_resp(
            DecisionAction::Answer,
            Some(2),
            None,
            ResponseSource::PlayStation,
        ),
    );
    assert_eq!(out.exit_code, 0);
    assert!(out.stderr.is_none());
    assert_eq!(
        parse_stdout_json(&out),
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": {
                    "questions": questions,
                    "answers": {
                        "Which database should we use?": "Postgres"
                    }
                }
            }
        })
    );

    // Freeform answer maps directly
    let freeform_out = adapter.format_response(
        "PreToolUse",
        &parsed,
        &make_resp(
            DecisionAction::Answer,
            None,
            Some("Use DuckDB for analytics"),
            ResponseSource::Iphone,
        ),
    );
    assert_eq!(freeform_out.exit_code, 0);
    let val = parse_stdout_json(&freeform_out);
    assert_eq!(
        val["hookSpecificOutput"]["updatedInput"]["answers"]["Which database should we use?"],
        json!("Use DuckDB for analytics")
    );

    // DeferLocal returns empty stdout (native AskUserQuestion UI)
    let defer_out = adapter.format_response(
        "PreToolUse",
        &parsed,
        &make_resp(
            DecisionAction::DeferLocal,
            None,
            None,
            ResponseSource::Timeout,
        ),
    );
    assert_eq!(defer_out.exit_code, 0);
    assert!(defer_out.stdout.is_none());
}

#[test]
fn claude_stop_question_vs_info() {
    let adapter = ClaudeAdapter;

    // 1. Assistant stops with a question + numbered options -> blocking TurnStopQuestion
    let question_raw = json!({
        "session_id": "claude-sess-3",
        "cwd": "/Users/dev/web-app",
        "hook_event_name": "Stop",
        "stop_hook_active": false,
        "last_assistant_message": "I drafted the schema.\nWhich database should we migrate first?\n1. SQLite\n2. Postgres"
    })
    .to_string();

    let parsed_q = adapter
        .parse_stdin("Stop", &question_raw)
        .expect("parse Stop question");
    assert_eq!(parsed_q.kind, DecisionKind::TurnStopQuestion);
    assert!(parsed_q.blocking);
    assert_eq!(
        parsed_q.options.as_deref(),
        Some(&["SQLite".to_string(), "Postgres".to_string()][..])
    );

    let reply_out = adapter.format_response(
        "Stop",
        &parsed_q,
        &make_resp(
            DecisionAction::Answer,
            Some(2),
            None,
            ResponseSource::PlayStation,
        ),
    );
    assert_eq!(reply_out.exit_code, 0);
    assert_eq!(
        parse_stdout_json(&reply_out),
        json!({
            "decision": "block",
            "reason": "Postgres"
        })
    );

    // 2. stop_hook_active: true MUST guard against infinite loops -> TurnStopInfo
    let active_raw = json!({
        "session_id": "claude-sess-3",
        "cwd": "/Users/dev/web-app",
        "hook_event_name": "Stop",
        "stop_hook_active": true,
        "last_assistant_message": "Which database should we migrate first?\n1. SQLite\n2. Postgres"
    })
    .to_string();
    let parsed_active = adapter
        .parse_stdin("Stop", &active_raw)
        .expect("parse Stop with stop_hook_active");
    assert_eq!(parsed_active.kind, DecisionKind::TurnStopInfo);
    assert!(!parsed_active.blocking);
    let active_out = adapter.format_response(
        "Stop",
        &parsed_active,
        &make_resp(DecisionAction::Continue, None, None, ResponseSource::MacCli),
    );
    assert_eq!(active_out.exit_code, 0);
    assert!(active_out.stdout.is_none());

    // 3. Plain completion (even with `?` inside fenced Rust code) -> non-blocking TurnStopInfo
    let info_raw = json!({
        "session_id": "claude-sess-3",
        "cwd": "/Users/dev/web-app",
        "hook_event_name": "Stop",
        "stop_hook_active": false,
        "last_assistant_message": "Refactored error handling:\n```rust\nlet val = load()?;\n```\nAll 42 tests passed."
    })
    .to_string();
    let parsed_info = adapter
        .parse_stdin("Stop", &info_raw)
        .expect("parse Stop info");
    assert_eq!(parsed_info.kind, DecisionKind::TurnStopInfo);
    assert!(!parsed_info.blocking);
    let info_out = adapter.format_response(
        "Stop",
        &parsed_info,
        &make_resp(DecisionAction::Continue, None, None, ResponseSource::MacCli),
    );
    assert_eq!(info_out.exit_code, 0);
    assert!(info_out.stdout.is_none());
    assert!(info_out.stderr.is_none());

    // Direct detect_stop_question checks on edge cases
    assert!(detect_stop_question("Done:\n```rust\nlet x = foo()?;\n```\nReady.").is_none());
    assert!(detect_stop_question("Completed:\n1. Updated auth.rs\n2. Added tests").is_none());
    assert_eq!(
        detect_stop_question("Options:\n1) Keep v1\n2) Migrate v2\nWhich approach do you prefer?"),
        Some((
            "Which approach do you prefer?".to_string(),
            Some(vec!["Keep v1".to_string(), "Migrate v2".to_string()])
        ))
    );
}

#[test]
fn claude_stop_yes_no_question_allow_and_continue_without_text() {
    let adapter = ClaudeAdapter;
    let yes_no_raw = json!({
        "session_id": "claude-sess-yn",
        "cwd": "/Users/dev/web-app",
        "hook_event_name": "Stop",
        "stop_hook_active": false,
        "last_assistant_message": "Should I deploy the hotfix to staging now?"
    })
    .to_string();

    let parsed = adapter
        .parse_stdin("Stop", &yes_no_raw)
        .expect("parse yes/no Stop question");
    assert_eq!(parsed.kind, DecisionKind::TurnStopQuestion);
    assert!(parsed.blocking);
    assert!(parsed.options.is_none());

    for action in [
        DecisionAction::Allow,
        DecisionAction::AllowSession,
        DecisionAction::Continue,
    ] {
        let out = adapter.format_response(
            "Stop",
            &parsed,
            &make_resp(action, None, None, ResponseSource::PlayStation),
        );
        assert_eq!(out.exit_code, 0);
        let val = parse_stdout_json(&out);
        assert_eq!(val["decision"], json!("block"));
        assert_eq!(val["reason"], json!("Yes, please proceed."));
    }

    // Empty Answer / Deny / DeferLocal still return allow_empty()
    for action in [
        DecisionAction::Answer,
        DecisionAction::Deny,
        DecisionAction::DeferLocal,
    ] {
        let out = adapter.format_response(
            "Stop",
            &parsed,
            &make_resp(action, None, None, ResponseSource::PlayStation),
        );
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.is_none());
    }
}

#[test]
fn codex_pretool_and_permission_formats() {
    let adapter = CodexAdapter;
    assert_eq!(
        adapter.default_safety_mode("PermissionRequest"),
        HookSafetyMode::NativePreserving
    );
    assert_eq!(
        adapter.default_safety_mode("PreToolUse"),
        HookSafetyMode::DelegatedGatekeeper
    );

    for event in ["PermissionRequest", "PreToolUse"] {
        let raw = json!({
            "session_id": "codex-1",
            "cwd": "/Users/dev/service",
            "tool_name": "shell",
            "tool_input": { "command": "cargo test" }
        })
        .to_string();

        let parsed = adapter.parse_stdin(event, &raw).expect("parse Codex event");
        assert_eq!(parsed.agent, AgentKind::Codex);
        assert_eq!(parsed.kind, DecisionKind::ToolApproval);
        assert_eq!(parsed.risk, RiskLevel::Medium);
        assert!(parsed.blocking);

        let allow_out = adapter.format_response(
            event,
            &parsed,
            &make_resp(
                DecisionAction::Allow,
                None,
                None,
                ResponseSource::PlayStation,
            ),
        );
        assert_eq!(allow_out.exit_code, 0);
        assert!(allow_out.stdout.is_none());
        assert!(allow_out.stderr.is_none());

        let deny_out = adapter.format_response(
            event,
            &parsed,
            &make_resp(
                DecisionAction::Deny,
                None,
                Some("Do not run tests yet"),
                ResponseSource::Iphone,
            ),
        );
        assert_eq!(deny_out.exit_code, 0);
        assert!(deny_out.stderr.is_none());
        assert_eq!(
            parse_stdout_json(&deny_out),
            json!({
                "decision": "block",
                "reason": "Do not run tests yet"
            })
        );
    }

    let stop_raw = json!({
        "session_id": "codex-1",
        "cwd": "/Users/dev/service",
        "last_assistant_message": "Should I continue?"
    })
    .to_string();
    let stop_parsed = adapter.parse_stdin("Stop", &stop_raw).expect("parse Stop");
    assert_eq!(stop_parsed.kind, DecisionKind::TurnStopInfo);
    assert!(!stop_parsed.blocking);
    let stop_out = adapter.format_response(
        "Stop",
        &stop_parsed,
        &make_resp(DecisionAction::Continue, None, None, ResponseSource::MacCli),
    );
    assert_eq!(stop_out.exit_code, 0);
    assert!(stop_out.stdout.is_none());
}

#[test]
fn gemini_before_tool_exit_codes() {
    let adapter = GeminiAdapter;
    assert_eq!(
        adapter.default_safety_mode("BeforeTool"),
        HookSafetyMode::DelegatedGatekeeper
    );

    let raw = json!({
        "session_id": "gem-1",
        "cwd": "/Users/dev/cli-tool",
        "hook_event_name": "BeforeTool",
        "tool_name": "run_shell_command",
        "tool_input": { "command": "rm -rf dist" }
    })
    .to_string();

    let parsed = adapter
        .parse_stdin("BeforeTool", &raw)
        .expect("parse BeforeTool");
    assert_eq!(parsed.agent, AgentKind::GeminiCli);
    assert_eq!(parsed.kind, DecisionKind::ToolApproval);
    assert_eq!(parsed.risk, RiskLevel::High);
    assert!(parsed.blocking);

    let allow_out = adapter.format_response(
        "BeforeTool",
        &parsed,
        &make_resp(
            DecisionAction::Allow,
            None,
            None,
            ResponseSource::PlayStation,
        ),
    );
    assert_eq!(allow_out.exit_code, 0);
    assert!(allow_out.stdout.is_none());
    assert!(allow_out.stderr.is_none());

    let deny_out = adapter.format_response(
        "BeforeTool",
        &parsed,
        &make_resp(
            DecisionAction::Deny,
            None,
            Some("Destructive rm blocked"),
            ResponseSource::PlayStation,
        ),
    );
    assert_eq!(deny_out.exit_code, 2);
    assert!(deny_out.stdout.is_none());
    assert_eq!(deny_out.stderr.as_deref(), Some("Destructive rm blocked"));

    for info_event in ["AfterAgent", "Notification"] {
        let info_raw = json!({
            "session_id": "gem-1",
            "cwd": "/Users/dev/cli-tool",
            "prompt_response": "Finished generating files."
        })
        .to_string();
        let parsed_info = adapter
            .parse_stdin(info_event, &info_raw)
            .expect("parse Gemini info event");
        assert_eq!(parsed_info.kind, DecisionKind::TurnStopInfo);
        assert!(!parsed_info.blocking);
        let info_out = adapter.format_response(
            info_event,
            &parsed_info,
            &make_resp(DecisionAction::Continue, None, None, ResponseSource::MacCli),
        );
        assert_eq!(info_out.exit_code, 0);
        assert!(info_out.stdout.is_none());
        assert!(info_out.stderr.is_none());
    }
}

#[test]
fn antigravity_pretool_protojson_and_ask_question() {
    let adapter = AntigravityAdapter;
    assert_eq!(
        adapter.default_safety_mode("PreToolUse"),
        HookSafetyMode::NativePreserving
    );
    assert_eq!(
        adapter.default_safety_mode("Stop"),
        HookSafetyMode::NativePreserving
    );

    let cmd_raw = json!({
        "conversationId": "agy-conv-1",
        "workspacePaths": ["/Users/dev/ps-agent-hub"],
        "toolName": "run_command",
        "toolInput": {
            "CommandLine": "cargo build --release"
        }
    })
    .to_string();

    let parsed = adapter
        .parse_stdin("PreToolUse", &cmd_raw)
        .expect("parse Antigravity PreToolUse");
    assert_eq!(parsed.agent, AgentKind::Antigravity);
    assert_eq!(parsed.kind, DecisionKind::ToolApproval);
    assert_eq!(parsed.session_id, "agy-conv-1");
    assert_eq!(parsed.project_name, "ps-agent-hub");
    assert_eq!(parsed.command.as_deref(), Some("cargo build --release"));

    // Allow & AllowSession -> strict {"decision":"allow"}
    for action in [DecisionAction::Allow, DecisionAction::AllowSession] {
        let out = adapter.format_response(
            "PreToolUse",
            &parsed,
            &make_resp(action, None, None, ResponseSource::PlayStation),
        );
        assert_eq!(out.exit_code, 0);
        let val = parse_stdout_json(&out);
        assert_exact_object_keys(&val, &["decision"]);
        assert_eq!(val, json!({ "decision": "allow" }));
    }

    // Deny -> strict {"decision":"deny","reason":"..."}
    let deny_out = adapter.format_response(
        "PreToolUse",
        &parsed,
        &make_resp(
            DecisionAction::Deny,
            None,
            Some("Wait until review completes"),
            ResponseSource::Iphone,
        ),
    );
    assert_eq!(deny_out.exit_code, 0);
    let deny_val = parse_stdout_json(&deny_out);
    assert_exact_object_keys(&deny_val, &["decision", "reason"]);
    assert_eq!(
        deny_val,
        json!({ "decision": "deny", "reason": "Wait until review completes" })
    );

    // DeferLocal -> strict {"decision":"ask"}
    let ask_out = adapter.format_response(
        "PreToolUse",
        &parsed,
        &make_resp(
            DecisionAction::DeferLocal,
            None,
            None,
            ResponseSource::Timeout,
        ),
    );
    assert_eq!(ask_out.exit_code, 0);
    let ask_val = parse_stdout_json(&ask_out);
    assert_exact_object_keys(&ask_val, &["decision"]);
    assert_eq!(ask_val, json!({ "decision": "ask" }));

    // ask_question intercept -> deny with user answer instruction
    let ask_q_raw = json!({
        "conversationId": "agy-conv-1",
        "workspacePaths": ["/Users/dev/ps-agent-hub"],
        "toolName": "ask_question",
        "toolInput": {
            "question": "Pick target environment?",
            "options": ["Staging", "Production"]
        }
    })
    .to_string();

    let parsed_q = adapter
        .parse_stdin("PreToolUse", &ask_q_raw)
        .expect("parse Antigravity ask_question");
    assert_eq!(parsed_q.kind, DecisionKind::UserQuestion);
    assert_eq!(
        parsed_q.options.as_deref(),
        Some(&["Staging".to_string(), "Production".to_string()][..])
    );

    let answer_out = adapter.format_response(
        "PreToolUse",
        &parsed_q,
        &make_resp(
            DecisionAction::Answer,
            Some(1),
            None,
            ResponseSource::PlayStation,
        ),
    );
    assert_eq!(answer_out.exit_code, 0);
    let answer_val = parse_stdout_json(&answer_out);
    assert_exact_object_keys(&answer_val, &["decision", "reason"]);
    assert_eq!(
        answer_val,
        json!({
            "decision": "deny",
            "reason": "User already answered via PS/mobile: Staging. Proceed directly using this answer without calling ask_question again."
        })
    );

    // ask_question DeferLocal still returns {"decision":"ask"}
    let q_defer = adapter.format_response(
        "PreToolUse",
        &parsed_q,
        &make_resp(
            DecisionAction::DeferLocal,
            None,
            None,
            ResponseSource::Timeout,
        ),
    );
    assert_eq!(parse_stdout_json(&q_defer), json!({ "decision": "ask" }));
}

#[test]
fn antigravity_stop_reads_transcript_and_continues() {
    let adapter = AntigravityAdapter;
    let tmp = TempDir::new().expect("tempdir");
    let transcript = tmp.path().join("transcript.jsonl");

    let jsonl = [
        json!({ "role": "user", "content": "Set up database migration." }).to_string(),
        json!({ "role": "assistant", "content": "I prepared the migration SQL." }).to_string(),
        json!({ "role": "user", "content": "Check before running." }).to_string(),
        json!({
            "role": "assistant",
            "content": [
                {
                    "type": "text",
                    "text": "Should I run the migration now?\n1) Yes, apply now\n2) Dry-run only"
                }
            ]
        })
        .to_string(),
    ]
    .join("\n");
    std::fs::write(&transcript, jsonl).expect("write transcript");

    let stop_raw = json!({
        "conversationId": "agy-conv-2",
        "workspacePaths": ["/Users/dev/ps-agent-hub"],
        "transcriptPath": transcript.to_string_lossy(),
        "continuationActive": false
    })
    .to_string();

    let parsed = adapter
        .parse_stdin("Stop", &stop_raw)
        .expect("parse Antigravity Stop");
    assert_eq!(parsed.kind, DecisionKind::TurnStopQuestion);
    assert!(parsed.blocking);
    assert_eq!(
        parsed.options.as_deref(),
        Some(&["Yes, apply now".to_string(), "Dry-run only".to_string()][..])
    );

    let out = adapter.format_response(
        "Stop",
        &parsed,
        &make_resp(
            DecisionAction::Answer,
            Some(2),
            None,
            ResponseSource::PlayStation,
        ),
    );
    assert_eq!(out.exit_code, 0);
    let val = parse_stdout_json(&out);
    assert_exact_object_keys(&val, &["decision", "reason"]);
    assert_eq!(
        val,
        json!({
            "decision": "continue",
            "reason": "Dry-run only"
        })
    );

    // continuationActive: true MUST prevent infinite re-asking -> TurnStopInfo
    let loop_guard_raw = json!({
        "conversationId": "agy-conv-2",
        "workspacePaths": ["/Users/dev/ps-agent-hub"],
        "transcriptPath": transcript.to_string_lossy(),
        "continuationActive": true
    })
    .to_string();
    let parsed_guarded = adapter
        .parse_stdin("Stop", &loop_guard_raw)
        .expect("parse guarded Stop");
    assert_eq!(parsed_guarded.kind, DecisionKind::TurnStopInfo);
    assert!(!parsed_guarded.blocking);
    let guarded_out = adapter.format_response(
        "Stop",
        &parsed_guarded,
        &make_resp(DecisionAction::Continue, None, None, ResponseSource::MacCli),
    );
    assert_eq!(guarded_out.exit_code, 0);
    assert!(guarded_out.stdout.is_none());

    // Transcript ending with plain completion -> TurnStopInfo
    let plain_transcript = tmp.path().join("plain.jsonl");
    std::fs::write(
        &plain_transcript,
        json!({ "role": "assistant", "content": "Migration verified and all checks pass." })
            .to_string(),
    )
    .expect("write plain transcript");
    let plain_raw = json!({
        "conversationId": "agy-conv-3",
        "workspacePaths": ["/Users/dev/ps-agent-hub"],
        "transcriptPath": plain_transcript.to_string_lossy(),
        "continuationActive": false
    })
    .to_string();
    let parsed_plain = adapter
        .parse_stdin("Stop", &plain_raw)
        .expect("parse plain Stop");
    assert_eq!(parsed_plain.kind, DecisionKind::TurnStopInfo);
    assert!(!parsed_plain.blocking);
}

#[test]
fn antigravity_stop_yes_no_question_allow_and_continue_without_text() {
    let adapter = AntigravityAdapter;
    let tmp = TempDir::new().expect("tempdir");
    let transcript = tmp.path().join("yes_no.jsonl");
    std::fs::write(
        &transcript,
        json!({ "role": "assistant", "content": "Should I run the full integration suite now?" })
            .to_string(),
    )
    .expect("write yes/no transcript");

    let raw = json!({
        "conversationId": "agy-conv-yn",
        "workspacePaths": ["/Users/dev/ps-agent-hub"],
        "transcriptPath": transcript.to_string_lossy(),
        "continuationActive": false
    })
    .to_string();

    let parsed = adapter
        .parse_stdin("Stop", &raw)
        .expect("parse yes/no Antigravity Stop");
    assert_eq!(parsed.kind, DecisionKind::TurnStopQuestion);
    assert!(parsed.blocking);
    assert!(parsed.options.is_none());

    for action in [
        DecisionAction::Allow,
        DecisionAction::AllowSession,
        DecisionAction::Continue,
    ] {
        let out = adapter.format_response(
            "Stop",
            &parsed,
            &make_resp(action, None, None, ResponseSource::PlayStation),
        );
        assert_eq!(out.exit_code, 0);
        let val = parse_stdout_json(&out);
        assert_exact_object_keys(&val, &["decision", "reason"]);
        assert_eq!(
            val,
            json!({
                "decision": "continue",
                "reason": "Yes, please proceed."
            })
        );
    }

    // Empty Answer / Deny / DeferLocal still return allow_empty()
    for action in [
        DecisionAction::Answer,
        DecisionAction::Deny,
        DecisionAction::DeferLocal,
    ] {
        let out = adapter.format_response(
            "Stop",
            &parsed,
            &make_resp(action, None, None, ResponseSource::PlayStation),
        );
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.is_none());
    }
}

#[tokio::test]
async fn safety_mode_delegated_gatekeeper_never_auto_allows_on_hub_down_or_timeout() {
    // Allocate a closed port so connections immediately fail (Hub unreachable).
    let dead_url = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        format!("http://{addr}")
    };

    let platform = MockPlatform::new(0, ConfirmBehavior::Allow);

    // 1. Hub UNREACHABLE -> DelegatedGatekeeper MUST fail-closed deny on MEDIUM & HIGH!
    let gemini_high = json!({
        "session_id": "gem-safe-1",
        "cwd": "/Users/dev/app",
        "tool_name": "run_shell_command",
        "tool_input": { "command": "rm -rf /tmp/build" }
    })
    .to_string();
    let out = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        &gemini_high,
        &dead_url,
        "tok",
        None,
        &platform,
    )
    .await;
    assert_eq!(out.exit_code, 2, "Gemini HIGH on Hub down must fail closed");
    assert!(
        out.stderr
            .as_deref()
            .unwrap_or("")
            .contains("blocked for safety"),
        "expected safety block message, got {:?}",
        out.stderr
    );
    assert_eq!(platform.confirm_calls(), 0);

    let codex_medium = json!({
        "session_id": "codex-safe-1",
        "cwd": "/Users/dev/app",
        "tool_name": "shell",
        "tool_input": { "command": "npm install left-pad" }
    })
    .to_string();
    let out = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::Codex,
        "PreToolUse",
        &codex_medium,
        &dead_url,
        "tok",
        None,
        &platform,
    )
    .await;
    assert_eq!(out.exit_code, 0);
    let codex_val = parse_stdout_json(&out);
    assert_eq!(codex_val["decision"], json!("block"));
    assert!(codex_val["reason"]
        .as_str()
        .unwrap_or("")
        .contains("blocked for safety"));

    // Contrast: NativePreserving falls back to native prompt on Hub down
    let agy_cmd = json!({
        "conversationId": "agy-safe-1",
        "workspacePaths": ["/Users/dev/app"],
        "toolName": "run_command",
        "toolInput": { "CommandLine": "rm -rf /tmp/build" }
    })
    .to_string();
    let agy_out = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::Antigravity,
        "PreToolUse",
        &agy_cmd,
        &dead_url,
        "tok",
        None,
        &platform,
    )
    .await;
    assert_eq!(agy_out.exit_code, 0);
    assert_eq!(parse_stdout_json(&agy_out), json!({ "decision": "ask" }));

    // 2. Hub returns DeferLocal / Timeout -> DelegatedGatekeeper MUST fail-closed deny!
    let timeout_server = LiveHubServer::start(RoutingMode::Ps, 60, 1).await;
    let timeout_out = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        &gemini_high,
        &timeout_server.base_url,
        &timeout_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(
        timeout_out.exit_code, 2,
        "Gemini HIGH on timeout/defer_local must fail closed"
    );
    assert!(timeout_out
        .stderr
        .as_deref()
        .unwrap_or("")
        .contains("blocked for safety"));
    drop(timeout_server);

    // 3. Hub is in RoutingMode::Off (LocalPassThrough):
    //    - LOW read-only tool -> auto-allow WITHOUT calling confirm_local
    //    - MEDIUM/HIGH -> calls platform.confirm_local(); true -> allow, false/Err -> deny
    let off_server = LiveHubServer::start(RoutingMode::Off, 0, 30).await;

    let gemini_low = json!({
        "session_id": "gem-safe-2",
        "cwd": "/Users/dev/app",
        "tool_name": "read_file",
        "tool_input": { "path": "src/main.rs" }
    })
    .to_string();
    platform.reset_confirm_calls();
    let low_out = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        &gemini_low,
        &off_server.base_url,
        &off_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(low_out.exit_code, 0);
    assert!(low_out.stdout.is_none());
    assert!(low_out.stderr.is_none());
    assert_eq!(
        platform.confirm_calls(),
        0,
        "deterministic LOW read-only should auto-allow locally without prompt"
    );

    // MEDIUM with confirm_local -> Allow
    platform.set_confirm(ConfirmBehavior::Allow);
    platform.reset_confirm_calls();
    let med_allow = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::Codex,
        "PreToolUse",
        &codex_medium,
        &off_server.base_url,
        &off_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(med_allow.exit_code, 0);
    assert!(med_allow.stdout.is_none());
    assert_eq!(platform.confirm_calls(), 1);

    // HIGH with confirm_local -> Deny
    platform.set_confirm(ConfirmBehavior::Deny);
    platform.reset_confirm_calls();
    let high_deny = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        &gemini_high,
        &off_server.base_url,
        &off_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(high_deny.exit_code, 2);
    assert!(high_deny.stderr.is_some());
    assert_eq!(platform.confirm_calls(), 1);

    // HIGH with confirm_local -> Err -> fail-closed Deny
    platform.set_confirm(ConfirmBehavior::Error);
    platform.reset_confirm_calls();
    let high_err = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        &gemini_high,
        &off_server.base_url,
        &off_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(high_err.exit_code, 2);
    assert!(high_err.stderr.is_some());
    assert_eq!(platform.confirm_calls(), 1);
    drop(off_server);

    // 4. Hub in RoutingMode::Auto with Mac ACTIVE (idle = 5s < 20s) -> LocalPassThrough:
    //    LOW auto-allows, MEDIUM/HIGH prompts locally via confirm_local()
    let active_auto_server = LiveHubServer::start(RoutingMode::Auto, 5, 30).await;
    platform.set_confirm(ConfirmBehavior::Deny);
    platform.reset_confirm_calls();
    let auto_low = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        &gemini_low,
        &active_auto_server.base_url,
        &active_auto_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(auto_low.exit_code, 0);
    assert_eq!(platform.confirm_calls(), 0);

    let auto_high = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        &gemini_high,
        &active_auto_server.base_url,
        &active_auto_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(auto_high.exit_code, 2);
    assert_eq!(platform.confirm_calls(), 1);

    // 5. Malformed stdin JSON in DelegatedGatekeeper fails closed; in NativePreserving falls back
    let bad_gemini = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::GeminiCli,
        "BeforeTool",
        "{not valid json",
        &active_auto_server.base_url,
        &active_auto_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(bad_gemini.exit_code, 2);

    let bad_agy = ps_agent_hub::hook_cmd::run_hook(
        AgentKind::Antigravity,
        "PreToolUse",
        "{not valid json",
        &active_auto_server.base_url,
        &active_auto_server.hook_token,
        None,
        &platform,
    )
    .await;
    assert_eq!(bad_agy.exit_code, 0);
    assert_eq!(parse_stdout_json(&bad_agy), json!({ "decision": "ask" }));
}

#[tokio::test]
async fn live_http_roundtrip_against_in_process_hub_server() {
    let server = LiveHubServer::start(RoutingMode::Ps, 60, 30).await;
    let platform = MockPlatform::new(60, ConfirmBehavior::Deny);

    // 1. Claude PermissionRequest -> resolved as Allow via Hub
    {
        let hub = server.hub.clone();
        let mut events = hub.subscribe_events();
        let resolver = tokio::spawn(async move {
            loop {
                if let Ok(ps_agent_hub::hub::HubEvent::DecisionCreated { request }) =
                    events.recv().await
                {
                    let mut resp = make_resp(
                        DecisionAction::Allow,
                        None,
                        None,
                        ResponseSource::PlayStation,
                    );
                    hub.resolve(&request.id, &mut resp).await.unwrap();
                    break;
                }
            }
        });

        let stdin = json!({
            "session_id": "live-claude-1",
            "cwd": "/Users/dev/demo",
            "hook_event_name": "PermissionRequest",
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test" }
        })
        .to_string();

        let out = ps_agent_hub::hook_cmd::run_hook(
            AgentKind::Claude,
            "PermissionRequest",
            &stdin,
            &server.base_url,
            &server.hook_token,
            None,
            &platform,
        )
        .await;
        resolver.await.unwrap();

        assert_eq!(out.exit_code, 0);
        assert_eq!(
            parse_stdout_json(&out),
            json!({
                "hookSpecificOutput": {
                    "hookEventName": "PermissionRequest",
                    "decision": { "behavior": "allow" }
                }
            })
        );
    }

    // 2. Antigravity ask_question -> resolved as Answer via Hub -> strict deny with answer text
    {
        let hub = server.hub.clone();
        let mut events = hub.subscribe_events();
        let resolver = tokio::spawn(async move {
            loop {
                if let Ok(ps_agent_hub::hub::HubEvent::DecisionCreated { request }) =
                    events.recv().await
                {
                    assert_eq!(request.kind, DecisionKind::UserQuestion);
                    let mut resp = make_resp(
                        DecisionAction::Answer,
                        Some(2),
                        None,
                        ResponseSource::Iphone,
                    );
                    hub.resolve(&request.id, &mut resp).await.unwrap();
                    break;
                }
            }
        });

        let stdin = json!({
            "conversationId": "live-agy-1",
            "workspacePaths": ["/Users/dev/demo"],
            "toolName": "ask_question",
            "toolInput": {
                "question": "Choose cache backend?",
                "options": ["In-memory", "Redis"]
            }
        })
        .to_string();

        let out = ps_agent_hub::hook_cmd::run_hook(
            AgentKind::Antigravity,
            "PreToolUse",
            &stdin,
            &server.base_url,
            &server.hook_token,
            None,
            &platform,
        )
        .await;
        resolver.await.unwrap();

        assert_eq!(out.exit_code, 0);
        let val = parse_stdout_json(&out);
        assert_exact_object_keys(&val, &["decision", "reason"]);
        assert_eq!(
            val,
            json!({
                "decision": "deny",
                "reason": "User already answered via PS/mobile: Redis. Proceed directly using this answer without calling ask_question again."
            })
        );
    }

    // 3. Gemini BeforeTool -> resolved as Deny via Hub -> exit 2 + stderr
    {
        let hub = server.hub.clone();
        let mut events = hub.subscribe_events();
        let resolver = tokio::spawn(async move {
            loop {
                if let Ok(ps_agent_hub::hub::HubEvent::DecisionCreated { request }) =
                    events.recv().await
                {
                    let mut resp = make_resp(
                        DecisionAction::Deny,
                        None,
                        Some("Rejected from PS5"),
                        ResponseSource::PlayStation,
                    );
                    hub.resolve(&request.id, &mut resp).await.unwrap();
                    break;
                }
            }
        });

        let stdin = json!({
            "session_id": "live-gem-1",
            "cwd": "/Users/dev/demo",
            "tool_name": "run_shell_command",
            "tool_input": { "command": "git push --force" }
        })
        .to_string();

        let out = ps_agent_hub::hook_cmd::run_hook(
            AgentKind::GeminiCli,
            "BeforeTool",
            &stdin,
            &server.base_url,
            &server.hook_token,
            None,
            &platform,
        )
        .await;
        resolver.await.unwrap();

        assert_eq!(out.exit_code, 2);
        assert_eq!(out.stderr.as_deref(), Some("Rejected from PS5"));
    }

    // 4. Non-blocking TurnStopInfo returns immediately without needing any resolve
    {
        let stdin = json!({
            "session_id": "live-codex-stop",
            "cwd": "/Users/dev/demo",
            "last_assistant_message": "Build succeeded with 0 warnings."
        })
        .to_string();

        let out = tokio::time::timeout(
            Duration::from_secs(3),
            ps_agent_hub::hook_cmd::run_hook(
                AgentKind::Codex,
                "Stop",
                &stdin,
                &server.base_url,
                &server.hook_token,
                None,
                &platform,
            ),
        )
        .await
        .expect("TurnStopInfo must not block");

        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.is_none());
    }

    // 5. Invalid hook token -> HTTP 401 -> DelegatedGatekeeper fails closed!
    {
        let stdin = json!({
            "session_id": "live-bad-tok",
            "cwd": "/Users/dev/demo",
            "tool_name": "run_shell_command",
            "tool_input": { "command": "rm -rf /tmp/x" }
        })
        .to_string();

        let out = ps_agent_hub::hook_cmd::run_hook(
            AgentKind::GeminiCli,
            "BeforeTool",
            &stdin,
            &server.base_url,
            "wrong-token",
            None,
            &platform,
        )
        .await;
        assert_eq!(out.exit_code, 2);
        assert!(out
            .stderr
            .as_deref()
            .unwrap_or("")
            .contains("blocked for safety"));
    }
}

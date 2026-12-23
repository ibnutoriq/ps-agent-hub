use ps_agent_hub::config::{HubConfig, PsnConfig};
use ps_agent_hub::hub::{Hub, IncomingHookEvent};
use ps_agent_hub::installer::{
    all_agents, backup_path_for, install_hooks, parse_agent_list, uninstall_hooks, HookPaths,
};
use ps_agent_hub::model::{AgentKind, DecisionAction, DecisionKind, Lang, RiskLevel, RoutingMode};
use ps_agent_hub::platform::PlatformHost;
use ps_agent_hub::push::WebPushService;
use ps_agent_hub::server::build_router;
use ps_agent_hub::store::Store;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn count_strings_containing(val: &Value, needle: &str) -> usize {
    match val {
        Value::String(s) => usize::from(s.contains(needle)),
        Value::Array(arr) => arr
            .iter()
            .map(|item| count_strings_containing(item, needle))
            .sum(),
        Value::Object(map) => map
            .values()
            .map(|v| count_strings_containing(v, needle))
            .sum(),
        _ => 0,
    }
}

fn find_hook_objects<'a>(val: &'a Value, out: &mut Vec<&'a serde_json::Map<String, Value>>) {
    match val {
        Value::Object(map) => {
            if map.get("command").and_then(Value::as_str).is_some() {
                out.push(map);
            }
            for v in map.values() {
                find_hook_objects(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                find_hook_objects(item, out);
            }
        }
        _ => {}
    }
}

fn seed_existing_user_hooks(paths: &HookPaths) -> (String, String, String, String) {
    let claude_orig = serde_json::to_string_pretty(&json!({
        "theme": "dark",
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "/usr/local/bin/user-claude-guard",
                            "timeout": 30
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "/usr/local/bin/user-claude-stop",
                            "timeout": 15
                        }
                    ]
                }
            ]
        }
    }))
    .unwrap();

    let codex_orig = serde_json::to_string_pretty(&json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "/usr/local/bin/user-codex-audit",
                            "timeout": 20
                        }
                    ]
                }
            ]
        }
    }))
    .unwrap();

    let gemini_orig = serde_json::to_string_pretty(&json!({
        "model": "gemini-2.5-pro",
        "hooks": {
            "BeforeTool": [
                {
                    "matcher": "shell",
                    "hooks": [
                        {
                            "name": "user-gemini-check",
                            "type": "command",
                            "command": "/usr/local/bin/user-gemini-check",
                            "timeout": 45
                        }
                    ]
                }
            ]
        }
    }))
    .unwrap();

    let agy_orig = serde_json::to_string_pretty(&json!({
        "user-custom-hook": {
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "/usr/local/bin/user-agy-check",
                            "timeout": 30
                        }
                    ]
                }
            ]
        }
    }))
    .unwrap();

    for (path, content) in [
        (&paths.claude_settings, &claude_orig),
        (&paths.codex_hooks, &codex_orig),
        (&paths.gemini_settings, &gemini_orig),
        (&paths.antigravity_hooks, &agy_orig),
    ] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    (claude_orig, codex_orig, gemini_orig, agy_orig)
}

#[test]
fn install_hooks_preserves_existing_hooks_creates_bak_and_is_idempotent() {
    let tmp = TempDir::new().unwrap();
    let paths = HookPaths::from_home(tmp.path());
    let (claude_orig, codex_orig, gemini_orig, agy_orig) = seed_existing_user_hooks(&paths);
    let bin = Path::new("/opt/bin/ps-hub");

    let first = install_hooks(&paths, &all_agents(), bin).unwrap();
    assert_eq!(first.len(), 4);
    assert!(first.iter().all(|o| o.changed));
    assert!(first.iter().all(|o| o.backup_path.is_some()));

    // Running install a second time MUST be idempotent and MUST NOT overwrite .ps-hub.bak
    let second = install_hooks(&paths, &all_agents(), bin).unwrap();
    assert_eq!(second.len(), 4);
    assert!(second.iter().all(|o| !o.changed));
    assert!(second.iter().all(|o| o.backup_path.is_none()));

    // Verify .ps-hub.bak files preserve original contents verbatim
    assert_eq!(
        fs::read_to_string(backup_path_for(&paths.claude_settings)).unwrap(),
        claude_orig
    );
    assert_eq!(
        fs::read_to_string(backup_path_for(&paths.codex_hooks)).unwrap(),
        codex_orig
    );
    assert_eq!(
        fs::read_to_string(backup_path_for(&paths.gemini_settings)).unwrap(),
        gemini_orig
    );
    assert_eq!(
        fs::read_to_string(backup_path_for(&paths.antigravity_hooks)).unwrap(),
        agy_orig
    );

    // 1. Claude Code schema check
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(&paths.claude_settings).unwrap()).unwrap();
    assert_eq!(claude["theme"], "dark");
    assert_eq!(
        count_strings_containing(&claude, "/usr/local/bin/user-claude-guard"),
        1
    );
    assert_eq!(
        count_strings_containing(&claude, "/usr/local/bin/user-claude-stop"),
        1
    );
    assert_eq!(
        count_strings_containing(
            &claude["hooks"]["PermissionRequest"],
            "/opt/bin/ps-hub hook --agent claude --event PermissionRequest"
        ),
        1
    );
    assert_eq!(
        count_strings_containing(
            &claude["hooks"]["PreToolUse"],
            "/opt/bin/ps-hub hook --agent claude --event PreToolUse"
        ),
        1
    );
    assert!(claude["hooks"]["PreToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |g| g.get("matcher").and_then(Value::as_str) == Some("AskUserQuestion")
                && count_strings_containing(g, "--agent claude --event PreToolUse") == 1
        ));
    assert_eq!(
        count_strings_containing(
            &claude["hooks"]["Stop"],
            "/opt/bin/ps-hub hook --agent claude --event Stop"
        ),
        1
    );

    // 2. Codex CLI schema check
    let codex: Value =
        serde_json::from_str(&fs::read_to_string(&paths.codex_hooks).unwrap()).unwrap();
    assert_eq!(
        count_strings_containing(&codex, "/usr/local/bin/user-codex-audit"),
        1
    );
    for event in ["PermissionRequest", "PreToolUse", "Stop"] {
        let expected_cmd = format!("/opt/bin/ps-hub hook --agent codex --event {event}");
        assert_eq!(
            count_strings_containing(&codex["hooks"][event], &expected_cmd),
            1
        );
    }

    // 3. Gemini CLI schema check
    let gemini: Value =
        serde_json::from_str(&fs::read_to_string(&paths.gemini_settings).unwrap()).unwrap();
    assert_eq!(gemini["model"], "gemini-2.5-pro");
    assert_eq!(
        count_strings_containing(&gemini, "/usr/local/bin/user-gemini-check"),
        1
    );
    for event in ["BeforeTool", "Notification", "AfterAgent"] {
        let expected_cmd = format!("/opt/bin/ps-hub hook --agent gemini-cli --event {event}");
        assert_eq!(
            count_strings_containing(&gemini["hooks"][event], &expected_cmd),
            1
        );
        let mut objs = Vec::new();
        find_hook_objects(&gemini["hooks"][event], &mut objs);
        let managed = objs
            .into_iter()
            .find(|m| m.get("command").and_then(Value::as_str) == Some(expected_cmd.as_str()))
            .expect("managed gemini hook object");
        assert_eq!(
            managed.get("name").and_then(Value::as_str),
            Some("ps-agent-hub")
        );
        assert_eq!(managed.get("type").and_then(Value::as_str), Some("command"));
        assert_eq!(managed.get("timeout").and_then(Value::as_u64), Some(600));
    }

    // 4. Google Antigravity schema check
    let agy: Value =
        serde_json::from_str(&fs::read_to_string(&paths.antigravity_hooks).unwrap()).unwrap();
    assert_eq!(
        count_strings_containing(&agy["user-custom-hook"], "/usr/local/bin/user-agy-check"),
        1
    );
    assert_eq!(
        agy["ps-agent-hub"]["PreToolUse"][0]["matcher"],
        "run_command|write_file|edit_file|ask_question|mcp_.*"
    );
    assert_eq!(
        agy["ps-agent-hub"]["PreToolUse"][0]["hooks"][0]["type"],
        "command"
    );
    assert_eq!(
        agy["ps-agent-hub"]["PreToolUse"][0]["hooks"][0]["command"],
        "/opt/bin/ps-hub hook --agent antigravity --event PreToolUse"
    );
    assert_eq!(
        agy["ps-agent-hub"]["PreToolUse"][0]["hooks"][0]["timeout"],
        600
    );
    assert_eq!(agy["ps-agent-hub"]["Stop"][0]["type"], "command");
    assert_eq!(
        agy["ps-agent-hub"]["Stop"][0]["command"],
        "/opt/bin/ps-hub hook --agent antigravity --event Stop"
    );
    assert_eq!(agy["ps-agent-hub"]["Stop"][0]["timeout"], 600);

    // Assert every ps-hub managed hook across all 4 files has timeout: 600
    for doc in [&claude, &codex, &gemini, &agy] {
        let mut objs = Vec::new();
        find_hook_objects(doc, &mut objs);
        for obj in objs {
            let cmd = obj.get("command").and_then(Value::as_str).unwrap_or("");
            if cmd.contains("ps-hub hook") {
                assert_eq!(
                    obj.get("timeout").and_then(Value::as_u64),
                    Some(600),
                    "expected timeout 600 for {cmd}"
                );
                assert_eq!(obj.get("type").and_then(Value::as_str), Some("command"));
            }
        }
    }
}

#[test]
fn uninstall_hooks_removes_only_ps_hub_entries() {
    let tmp = TempDir::new().unwrap();
    let paths = HookPaths::from_home(tmp.path());
    seed_existing_user_hooks(&paths);
    let bin = Path::new("/opt/bin/ps-hub");

    install_hooks(&paths, &all_agents(), bin).unwrap();
    let removed = uninstall_hooks(&paths, &all_agents()).unwrap();
    assert!(removed.iter().all(|o| o.changed));

    // Second uninstall is a no-op
    let removed_again = uninstall_hooks(&paths, &all_agents()).unwrap();
    assert!(removed_again.iter().all(|o| !o.changed));

    let claude: Value =
        serde_json::from_str(&fs::read_to_string(&paths.claude_settings).unwrap()).unwrap();
    assert_eq!(count_strings_containing(&claude, "ps-hub"), 0);
    assert_eq!(claude["theme"], "dark");
    assert_eq!(
        count_strings_containing(&claude, "/usr/local/bin/user-claude-guard"),
        1
    );
    assert_eq!(
        count_strings_containing(&claude, "/usr/local/bin/user-claude-stop"),
        1
    );

    let codex: Value =
        serde_json::from_str(&fs::read_to_string(&paths.codex_hooks).unwrap()).unwrap();
    assert_eq!(count_strings_containing(&codex, "ps-hub"), 0);
    assert_eq!(
        count_strings_containing(&codex, "/usr/local/bin/user-codex-audit"),
        1
    );

    let gemini: Value =
        serde_json::from_str(&fs::read_to_string(&paths.gemini_settings).unwrap()).unwrap();
    assert_eq!(count_strings_containing(&gemini, "ps-hub"), 0);
    assert_eq!(gemini["model"], "gemini-2.5-pro");
    assert_eq!(
        count_strings_containing(&gemini, "/usr/local/bin/user-gemini-check"),
        1
    );

    let agy: Value =
        serde_json::from_str(&fs::read_to_string(&paths.antigravity_hooks).unwrap()).unwrap();
    assert!(agy.get("ps-agent-hub").is_none());
    assert_eq!(count_strings_containing(&agy, "ps-hub"), 0);
    assert_eq!(
        count_strings_containing(&agy["user-custom-hook"], "/usr/local/bin/user-agy-check"),
        1
    );
}

#[test]
fn install_hooks_creates_missing_files_without_backup_and_updates_bin_path() {
    let tmp = TempDir::new().unwrap();
    let paths = HookPaths::from_home(tmp.path());

    // Uninstall on missing files succeeds with changed=false
    let empty_uninstall = uninstall_hooks(&paths, &all_agents()).unwrap();
    assert!(empty_uninstall.iter().all(|o| !o.changed));

    // Install creates files & parent dirs without .ps-hub.bak
    let created = install_hooks(&paths, &all_agents(), Path::new("/old/ps-hub")).unwrap();
    assert!(created.iter().all(|o| o.changed && o.backup_path.is_none()));
    assert!(!backup_path_for(&paths.claude_settings).exists());

    // Re-install with a new binary path replaces cleanly without duplicating
    let updated = install_hooks(&paths, &all_agents(), Path::new("/new/ps-hub")).unwrap();
    assert!(updated.iter().all(|o| o.changed));
    // Now that the file existed prior to the second install, a .ps-hub.bak is created once
    assert!(backup_path_for(&paths.claude_settings).exists());

    for path in [
        &paths.claude_settings,
        &paths.codex_hooks,
        &paths.gemini_settings,
        &paths.antigravity_hooks,
    ] {
        let content = fs::read_to_string(path).unwrap();
        assert!(
            !content.contains("/old/ps-hub"),
            "stale bin path in {path:?}"
        );
        assert!(
            content.contains("/new/ps-hub"),
            "missing new bin path in {path:?}"
        );
    }
}

#[test]
fn install_hooks_rejects_invalid_json_without_overwriting() {
    let tmp = TempDir::new().unwrap();
    let paths = HookPaths::from_home(tmp.path());
    fs::create_dir_all(paths.claude_settings.parent().unwrap()).unwrap();
    fs::write(&paths.claude_settings, "{ broken json").unwrap();

    let err = install_hooks(&paths, &[AgentKind::Claude], Path::new("/opt/ps-hub")).unwrap_err();
    assert!(err.to_string().contains("settings.json"));
    assert_eq!(
        fs::read_to_string(&paths.claude_settings).unwrap(),
        "{ broken json"
    );
}

#[test]
fn parse_agent_list_handles_all_subsets_and_errors() {
    assert_eq!(parse_agent_list("all").unwrap(), all_agents());
    assert_eq!(
        parse_agent_list("claude, antigravity, claude").unwrap(),
        vec![AgentKind::Claude, AgentKind::Antigravity]
    );
    assert_eq!(
        parse_agent_list("codex,gemini-cli").unwrap(),
        vec![AgentKind::Codex, AgentKind::GeminiCli]
    );
    assert!(parse_agent_list("unknown-agent").is_err());
    assert!(parse_agent_list("   ").is_err());
}

#[test]
fn cli_init_and_pair_create_secure_files_and_consumable_token() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("hub-home");
    let bin = env!("CARGO_BIN_EXE_ps-hub");

    let init_out = Command::new(bin)
        .args([
            "--home",
            home.to_str().unwrap(),
            "init",
            "--lang",
            "id",
            "--bind",
            "127.0.0.1:7799",
        ])
        .output()
        .expect("run ps-hub init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(init_stdout.contains("tailscale serve --bg http://127.0.0.1:7799"));

    let cfg = HubConfig::load_or_default(&home).unwrap();
    assert_eq!(cfg.lang, Lang::Id);
    assert_eq!(cfg.bind_addr, "127.0.0.1:7799");
    assert!(home.join("auth.json").exists());
    assert!(home.join("vapid.json").exists());
    assert!(home.join("hub.db").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&home).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for secret in ["config.json", "auth.json", "vapid.json"] {
            assert_eq!(
                fs::metadata(home.join(secret))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    let pair_out = Command::new(bin)
        .args([
            "--home",
            home.to_str().unwrap(),
            "pair",
            "--base-url",
            "https://mac.tail1234.ts.net",
        ])
        .output()
        .expect("run ps-hub pair");
    assert!(
        pair_out.status.success(),
        "pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_stdout = String::from_utf8_lossy(&pair_out.stdout);
    let prefix = "https://mac.tail1234.ts.net/?code=";
    let url_line = pair_stdout
        .lines()
        .find_map(|line| line.find(prefix).map(|i| line[i..].trim()))
        .expect("pair URL in stdout");
    let token = url_line
        .strip_prefix(prefix)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(!token.is_empty());

    let store = Store::open(&home.join("hub.db")).unwrap();
    let cookie = store.consume_pairing_token(token, 60_000).unwrap();
    assert!(cookie.is_some());
    assert!(store
        .consume_pairing_token(token, 60_000)
        .unwrap()
        .is_none());
}

struct MockHost;
impl PlatformHost for MockHost {
    fn hid_idle_seconds(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
    fn confirm_local(&self, _: &str, _: &str, _: RiskLevel) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn notify_desktop(&self, _: &str, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn render_service_manifest(&self, _: &Path, _: &Path) -> String {
        String::new()
    }
}

#[tokio::test]
async fn cli_management_commands_talk_to_running_daemon() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("daemon-home");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = HubConfig {
        bind_addr: addr.to_string(),
        mode: RoutingMode::Iphone,
        idle_threshold_secs: 20,
        hook_expiry_secs: 540,
        lang: Lang::En,
        psn: PsnConfig::default(),
        public_url: None,
    };
    cfg.save(&home).unwrap();

    let store = Arc::new(Store::open(&home.join("hub.db")).unwrap());
    let push = Arc::new(WebPushService::noop(&home, Arc::clone(&store)).unwrap());
    let hub = Arc::new(
        Hub::new(
            home.clone(),
            cfg,
            Arc::clone(&store),
            Arc::new(MockHost),
            None,
            push,
        )
        .unwrap(),
    );

    let router = build_router(Arc::clone(&hub));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let bin = env!("CARGO_BIN_EXE_ps-hub").to_string();
    let home_str = home.to_str().unwrap().to_string();

    // 1. ps-hub mode ps5 (alias for RoutingMode::Ps)
    let out = tokio::task::spawn_blocking({
        let bin = bin.clone();
        let home_str = home_str.clone();
        move || {
            Command::new(&bin)
                .args(["--home", &home_str, "mode", "ps5"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "mode ps5 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(hub.mode(), RoutingMode::Ps);

    // 2. Submit a pending decision and inspect via `ps-hub inbox` then `ps-hub approve 1 --session`
    let hub_sub = Arc::clone(&hub);
    let waiter = tokio::spawn(async move {
        hub_sub
            .submit_and_wait(IncomingHookEvent {
                id: None,
                agent: AgentKind::Claude,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-cli".to_string(),
                project_name: "demo".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("cargo test".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: None,
                detail: "cargo test".to_string(),
                options: None,
                risk: Some(RiskLevel::Medium),
                blocking: Some(true),
                ttl_ms: Some(30_000),
            })
            .await
            .unwrap()
    });

    // Wait briefly for pending row to exist
    for _ in 0..50 {
        if !store.list_pending().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let inbox_out = tokio::task::spawn_blocking({
        let bin = bin.clone();
        let home_str = home_str.clone();
        move || {
            Command::new(&bin)
                .args(["--home", &home_str, "inbox"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(inbox_out.status.success());
    let inbox_stdout = String::from_utf8_lossy(&inbox_out.stdout);
    assert!(inbox_stdout.contains("#1"), "inbox stdout: {inbox_stdout}");
    assert!(inbox_stdout.contains("cargo test"));

    let approve_out = tokio::task::spawn_blocking({
        let bin = bin.clone();
        let home_str = home_str.clone();
        move || {
            Command::new(&bin)
                .args(["--home", &home_str, "approve", "1", "--session"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        approve_out.status.success(),
        "approve failed: {}",
        String::from_utf8_lossy(&approve_out.stderr)
    );

    let resp = waiter.await.unwrap();
    assert_eq!(resp.action, DecisionAction::AllowSession);

    // 3. List grants and revoke grant via CLI
    let grants = store.list_grants().unwrap();
    assert_eq!(grants.len(), 1);
    let grant_id = grants[0].id.clone();

    let grants_out = tokio::task::spawn_blocking({
        let bin = bin.clone();
        let home_str = home_str.clone();
        move || {
            Command::new(&bin)
                .args(["--home", &home_str, "grants"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(grants_out.status.success());
    assert!(String::from_utf8_lossy(&grants_out.stdout).contains(&grant_id));

    let revoke_out = tokio::task::spawn_blocking({
        let bin = bin.clone();
        let home_str = home_str.clone();
        let grant_id = grant_id.clone();
        move || {
            Command::new(&bin)
                .args(["--home", &home_str, "grants", "revoke", &grant_id])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(revoke_out.status.success());
    assert!(store.list_grants().unwrap().is_empty());

    // 4. Submit another decision and deny it with reason
    let hub_sub2 = Arc::clone(&hub);
    let waiter2 = tokio::spawn(async move {
        hub_sub2
            .submit_and_wait(IncomingHookEvent {
                id: None,
                agent: AgentKind::Codex,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-cli-2".to_string(),
                project_name: "demo".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("rm -rf /tmp/foo".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: None,
                detail: "rm -rf /tmp/foo".to_string(),
                options: None,
                risk: Some(RiskLevel::High),
                blocking: Some(true),
                ttl_ms: Some(30_000),
            })
            .await
            .unwrap()
    });
    for _ in 0..50 {
        if !store.list_pending().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let deny_out = tokio::task::spawn_blocking({
        let bin = bin.clone();
        let home_str = home_str.clone();
        move || {
            Command::new(&bin)
                .args(["--home", &home_str, "deny", "2", "--reason", "too risky"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(deny_out.status.success());
    let resp2 = waiter2.await.unwrap();
    assert_eq!(resp2.action, DecisionAction::Deny);
    assert_eq!(resp2.text.as_deref(), Some("too risky"));

    // 5. Submit a third decision and defer it locally via `ps-hub local 3`
    let hub_sub3 = Arc::clone(&hub);
    let waiter3 = tokio::spawn(async move {
        hub_sub3
            .submit_and_wait(IncomingHookEvent {
                id: None,
                agent: AgentKind::GeminiCli,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-cli-3".to_string(),
                project_name: "demo".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("git status".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: None,
                detail: "git status".to_string(),
                options: None,
                risk: Some(RiskLevel::Low),
                blocking: Some(true),
                ttl_ms: Some(30_000),
            })
            .await
            .unwrap()
    });
    for _ in 0..50 {
        if !store.list_pending().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let local_out = tokio::task::spawn_blocking({
        let bin = bin.clone();
        let home_str = home_str.clone();
        move || {
            Command::new(&bin)
                .args(["--home", &home_str, "local", "3"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(local_out.status.success());
    let resp3 = waiter3.await.unwrap();
    assert_eq!(resp3.action, DecisionAction::DeferLocal);

    server_handle.abort();
}

#[test]
fn cli_hook_subcommand_honors_safety_modes_and_exit_codes() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("hook-home");
    // Point to an unlistening localhost port so the daemon is immediately unreachable
    let cfg = HubConfig {
        bind_addr: "127.0.0.1:1".to_string(),
        ..HubConfig::default()
    };
    cfg.save(&home).unwrap();

    let bin = env!("CARGO_BIN_EXE_ps-hub");

    // 1. Gemini BeforeTool defaults to DelegatedGatekeeper -> fail-closed exit code 2 on unreachable hub
    let mut child = Command::new(bin)
        .args([
            "--home",
            home.to_str().unwrap(),
            "hook",
            "--agent",
            "gemini-cli",
            "--event",
            "BeforeTool",
            "--safety-mode",
            "delegated-gatekeeper",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ps-hub hook gemini-cli");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"tool_name":"shell","tool_input":{"command":"rm -rf /tmp/x"},"cwd":"/tmp/demo"}"#,
        )
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("blocked for safety"),
        "stderr was: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Claude PermissionRequest defaults to NativePreserving -> exit 0 + empty stdout on unreachable hub
    let mut child2 = Command::new(bin)
        .args([
            "--home",
            home.to_str().unwrap(),
            "hook",
            "--agent",
            "claude",
            "--event",
            "PermissionRequest",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ps-hub hook claude");
    child2
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"tool_name":"Bash","tool_input":{"command":"cargo test"},"cwd":"/tmp/demo"}"#,
        )
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert_eq!(out2.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out2.stdout).trim().is_empty());
}

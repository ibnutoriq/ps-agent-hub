use crate::model::AgentKind;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const BACKUP_SUFFIX: &str = ".ps-hub.bak";
pub const HOOK_TIMEOUT_SECS: u64 = 600;
pub const MANAGED_HOOK_NAME: &str = "ps-agent-hub";
pub const ANTIGRAVITY_PRE_TOOL_MATCHER: &str =
    "run_command|write_file|edit_file|ask_question|mcp_.*";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPaths {
    pub claude_settings: PathBuf,
    pub codex_hooks: PathBuf,
    pub gemini_settings: PathBuf,
    pub antigravity_hooks: PathBuf,
}

impl HookPaths {
    pub fn from_home(home: &Path) -> Self {
        Self {
            claude_settings: home.join(".claude").join("settings.json"),
            codex_hooks: home.join(".codex").join("hooks.json"),
            gemini_settings: home.join(".gemini").join("settings.json"),
            antigravity_hooks: home.join(".gemini").join("config").join("hooks.json"),
        }
    }

    pub fn default_user_paths() -> Result<Self> {
        let home =
            dirs::home_dir().ok_or_else(|| anyhow!("unable to determine user home directory"))?;
        Ok(Self::from_home(&home))
    }

    pub fn path_for(&self, agent: AgentKind) -> &Path {
        match agent {
            AgentKind::Claude => &self.claude_settings,
            AgentKind::Codex => &self.codex_hooks,
            AgentKind::GeminiCli => &self.gemini_settings,
            AgentKind::Antigravity => &self.antigravity_hooks,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookInstallOutcome {
    pub agent: AgentKind,
    pub path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub changed: bool,
}

pub fn all_agents() -> Vec<AgentKind> {
    vec![
        AgentKind::Claude,
        AgentKind::Codex,
        AgentKind::GeminiCli,
        AgentKind::Antigravity,
    ]
}

pub fn parse_agent_list(spec: &str) -> Result<Vec<AgentKind>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("--agents value cannot be empty (expected 'all' or comma-separated agent names)");
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(all_agents());
    }

    let mut result = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        if item.eq_ignore_ascii_case("all") {
            return Ok(all_agents());
        }
        let agent = AgentKind::from_str(item)?;
        if !result.contains(&agent) {
            result.push(agent);
        }
    }

    if result.is_empty() {
        bail!("no valid agents specified in '{spec}'");
    }
    Ok(result)
}

pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(BACKUP_SUFFIX);
    PathBuf::from(os)
}

pub fn install_hooks(
    paths: &HookPaths,
    agents: &[AgentKind],
    bin_path: &Path,
) -> Result<Vec<HookInstallOutcome>> {
    let mut outcomes = Vec::with_capacity(agents.len());
    for &agent in agents {
        let path = paths.path_for(agent).to_path_buf();
        let outcome = match agent {
            AgentKind::Claude => install_claude(&path, bin_path)?,
            AgentKind::Codex => install_codex(&path, bin_path)?,
            AgentKind::GeminiCli => install_gemini(&path, bin_path)?,
            AgentKind::Antigravity => install_antigravity(&path, bin_path)?,
        };
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

pub fn uninstall_hooks(paths: &HookPaths, agents: &[AgentKind]) -> Result<Vec<HookInstallOutcome>> {
    let mut outcomes = Vec::with_capacity(agents.len());
    for &agent in agents {
        let path = paths.path_for(agent).to_path_buf();
        let outcome = match agent {
            AgentKind::Claude => uninstall_hooks_map_file(
                agent,
                &path,
                &["PermissionRequest", "PreToolUse", "Stop"],
            )?,
            AgentKind::Codex => uninstall_hooks_map_file(
                agent,
                &path,
                &["PermissionRequest", "PreToolUse", "Stop"],
            )?,
            AgentKind::GeminiCli => uninstall_hooks_map_file(
                agent,
                &path,
                &["BeforeTool", "Notification", "AfterAgent"],
            )?,
            AgentKind::Antigravity => uninstall_antigravity(&path)?,
        };
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

fn format_hook_command(bin_path: &Path, agent: AgentKind, event: &str) -> String {
    let bin_raw = bin_path.to_string_lossy();
    // Quote unless every character is known to be shell-safe (allowlist, not a metachar blocklist).
    let needs_quoting = bin_raw
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && !matches!(c, '/' | '.' | '_' | '-' | '+' | ':'));
    let bin_formatted = if needs_quoting {
        format!("'{}'", bin_raw.replace('\'', "'\\''"))
    } else {
        bin_raw.into_owned()
    };
    format!(
        "{bin_formatted} hook --agent {} --event {event}",
        agent.as_str()
    )
}

fn command_is_managed(cmd: &str) -> bool {
    let normalized = cmd.replace(['\'', '"'], "");
    normalized.contains("ps-hub hook ")
        || normalized.contains("ps5-hub hook ")
        || normalized.ends_with("ps-hub hook")
        || normalized.ends_with("ps5-hub hook")
        || ((normalized.contains("ps-hub") || normalized.contains("ps5-hub"))
            && normalized.contains(" hook --agent "))
}

fn is_managed_hook_object(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
        if command_is_managed(cmd) {
            return true;
        }
    }
    if obj.get("name").and_then(Value::as_str) == Some(MANAGED_HOOK_NAME) {
        if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
            if cmd.contains("hook --agent") {
                return true;
            }
        }
    }
    false
}

/// Removes all `ps-hub`-managed hook items from an event array (supporting both
/// matcher-group entries `{"matcher": ..., "hooks": [...]}` and flat hook objects).
/// Returns true if anything was removed.
fn strip_managed_from_event_array(arr: &mut Vec<Value>) -> bool {
    let mut removed_any = false;
    let mut kept = Vec::with_capacity(arr.len());

    for mut item in arr.drain(..) {
        if is_managed_hook_object(&item) {
            removed_any = true;
            continue;
        }

        if let Some(obj) = item.as_object_mut() {
            if let Some(inner) = obj.get_mut("hooks").and_then(Value::as_array_mut) {
                let before = inner.len();
                inner.retain(|h| !is_managed_hook_object(h));
                let removed_here = inner.len() < before;
                if removed_here {
                    removed_any = true;
                    if inner.is_empty() {
                        // Drop the now-empty matcher group that belonged solely to ps-hub.
                        continue;
                    }
                }
            }
        }

        kept.push(item);
    }

    *arr = kept;
    removed_any
}

fn read_json_object_or_empty(path: &Path) -> Result<(Value, bool)> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            if raw.trim().is_empty() {
                return Ok((Value::Object(Map::new()), true));
            }
            let val: Value = serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse JSON file {}", path.display()))?;
            if !val.is_object() {
                bail!(
                    "expected top-level JSON object in {}, found {}",
                    path.display(),
                    json_type_name(&val)
                );
            }
            Ok((val, true))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok((Value::Object(Map::new()), false)),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn json_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn write_json_with_backup(
    agent: AgentKind,
    path: &Path,
    existed: bool,
    original: &Value,
    updated: &Value,
) -> Result<HookInstallOutcome> {
    if existed && original == updated {
        return Ok(HookInstallOutcome {
            agent,
            path: path.to_path_buf(),
            backup_path: None,
            changed: false,
        });
    }

    let backup_path = if existed {
        let bak = backup_path_for(path);
        if !bak.exists() {
            fs::copy(path, &bak).with_context(|| {
                format!(
                    "failed to create backup {} for {}",
                    bak.display(),
                    path.display()
                )
            })?;
            Some(bak)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
    }

    let mut serialized =
        serde_json::to_string_pretty(updated).context("failed to serialize hook JSON")?;
    serialized.push('\n');
    fs::write(path, serialized)
        .with_context(|| format!("failed to write hook file {}", path.display()))?;

    Ok(HookInstallOutcome {
        agent,
        path: path.to_path_buf(),
        backup_path,
        changed: true,
    })
}

fn upsert_event_hook_entry(root: &mut Value, event_name: &str, entry: Value) -> Result<()> {
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow!("hook config root must be a JSON object"))?;

    let hooks_val = root_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| anyhow!("'hooks' field must be a JSON object"))?;

    let event_val = hooks_obj
        .entry(event_name.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = event_val
        .as_array_mut()
        .ok_or_else(|| anyhow!("'hooks.{event_name}' field must be a JSON array"))?;

    strip_managed_from_event_array(arr);
    arr.push(entry);
    Ok(())
}

fn install_claude(path: &Path, bin_path: &Path) -> Result<HookInstallOutcome> {
    let (mut doc, existed) = read_json_object_or_empty(path)?;
    let original = doc.clone();

    let perm_entry = json!({
        "hooks": [
            {
                "type": "command",
                "command": format_hook_command(bin_path, AgentKind::Claude, "PermissionRequest"),
                "timeout": HOOK_TIMEOUT_SECS
            }
        ]
    });
    let pre_tool_entry = json!({
        "matcher": "AskUserQuestion",
        "hooks": [
            {
                "type": "command",
                "command": format_hook_command(bin_path, AgentKind::Claude, "PreToolUse"),
                "timeout": HOOK_TIMEOUT_SECS
            }
        ]
    });
    let stop_entry = json!({
        "hooks": [
            {
                "type": "command",
                "command": format_hook_command(bin_path, AgentKind::Claude, "Stop"),
                "timeout": HOOK_TIMEOUT_SECS
            }
        ]
    });

    upsert_event_hook_entry(&mut doc, "PermissionRequest", perm_entry)?;
    upsert_event_hook_entry(&mut doc, "PreToolUse", pre_tool_entry)?;
    upsert_event_hook_entry(&mut doc, "Stop", stop_entry)?;

    write_json_with_backup(AgentKind::Claude, path, existed, &original, &doc)
}

fn install_codex(path: &Path, bin_path: &Path) -> Result<HookInstallOutcome> {
    let (mut doc, existed) = read_json_object_or_empty(path)?;
    let original = doc.clone();

    for event in ["PermissionRequest", "PreToolUse", "Stop"] {
        let entry = json!({
            "hooks": [
                {
                    "type": "command",
                    "command": format_hook_command(bin_path, AgentKind::Codex, event),
                    "timeout": HOOK_TIMEOUT_SECS
                }
            ]
        });
        upsert_event_hook_entry(&mut doc, event, entry)?;
    }

    write_json_with_backup(AgentKind::Codex, path, existed, &original, &doc)
}

fn install_gemini(path: &Path, bin_path: &Path) -> Result<HookInstallOutcome> {
    let (mut doc, existed) = read_json_object_or_empty(path)?;
    let original = doc.clone();

    let before_tool = json!({
        "matcher": "*",
        "hooks": [
            {
                "name": MANAGED_HOOK_NAME,
                "type": "command",
                "command": format_hook_command(bin_path, AgentKind::GeminiCli, "BeforeTool"),
                "timeout": HOOK_TIMEOUT_SECS
            }
        ]
    });
    let notification = json!({
        "hooks": [
            {
                "name": MANAGED_HOOK_NAME,
                "type": "command",
                "command": format_hook_command(bin_path, AgentKind::GeminiCli, "Notification"),
                "timeout": HOOK_TIMEOUT_SECS
            }
        ]
    });
    let after_agent = json!({
        "hooks": [
            {
                "name": MANAGED_HOOK_NAME,
                "type": "command",
                "command": format_hook_command(bin_path, AgentKind::GeminiCli, "AfterAgent"),
                "timeout": HOOK_TIMEOUT_SECS
            }
        ]
    });

    upsert_event_hook_entry(&mut doc, "BeforeTool", before_tool)?;
    upsert_event_hook_entry(&mut doc, "Notification", notification)?;
    upsert_event_hook_entry(&mut doc, "AfterAgent", after_agent)?;

    write_json_with_backup(AgentKind::GeminiCli, path, existed, &original, &doc)
}

fn install_antigravity(path: &Path, bin_path: &Path) -> Result<HookInstallOutcome> {
    let (mut doc, existed) = read_json_object_or_empty(path)?;
    let original = doc.clone();

    let managed_block = json!({
        "PreToolUse": [
            {
                "matcher": ANTIGRAVITY_PRE_TOOL_MATCHER,
                "hooks": [
                    {
                        "type": "command",
                        "command": format_hook_command(bin_path, AgentKind::Antigravity, "PreToolUse"),
                        "timeout": HOOK_TIMEOUT_SECS
                    }
                ]
            }
        ],
        "Stop": [
            {
                "type": "command",
                "command": format_hook_command(bin_path, AgentKind::Antigravity, "Stop"),
                "timeout": HOOK_TIMEOUT_SECS
            }
        ]
    });

    if let Some(root_obj) = doc.as_object_mut() {
        root_obj.insert(MANAGED_HOOK_NAME.to_string(), managed_block);
    }

    write_json_with_backup(AgentKind::Antigravity, path, existed, &original, &doc)
}

fn uninstall_hooks_map_file(
    agent: AgentKind,
    path: &Path,
    events: &[&str],
) -> Result<HookInstallOutcome> {
    if !path.exists() {
        return Ok(HookInstallOutcome {
            agent,
            path: path.to_path_buf(),
            backup_path: None,
            changed: false,
        });
    }

    let (mut doc, existed) = read_json_object_or_empty(path)?;
    let original = doc.clone();

    let mut removed_any = false;
    if let Some(root_obj) = doc.as_object_mut() {
        let mut drop_hooks_key = false;
        if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
            for event in events {
                let mut drop_event = false;
                if let Some(arr) = hooks_obj.get_mut(*event).and_then(Value::as_array_mut) {
                    if strip_managed_from_event_array(arr) {
                        removed_any = true;
                        if arr.is_empty() {
                            drop_event = true;
                        }
                    }
                }
                if drop_event {
                    hooks_obj.remove(*event);
                }
            }
            if removed_any && hooks_obj.is_empty() {
                drop_hooks_key = true;
            }
        }
        if drop_hooks_key {
            root_obj.remove("hooks");
        }
    }

    if !removed_any {
        return Ok(HookInstallOutcome {
            agent,
            path: path.to_path_buf(),
            backup_path: None,
            changed: false,
        });
    }

    write_json_with_backup(agent, path, existed, &original, &doc)
}

fn uninstall_antigravity(path: &Path) -> Result<HookInstallOutcome> {
    if !path.exists() {
        return Ok(HookInstallOutcome {
            agent: AgentKind::Antigravity,
            path: path.to_path_buf(),
            backup_path: None,
            changed: false,
        });
    }

    let (mut doc, existed) = read_json_object_or_empty(path)?;
    let original = doc.clone();

    let removed = doc
        .as_object_mut()
        .and_then(|obj| obj.remove(MANAGED_HOOK_NAME))
        .is_some();

    if !removed {
        return Ok(HookInstallOutcome {
            agent: AgentKind::Antigravity,
            path: path.to_path_buf(),
            backup_path: None,
            changed: false,
        });
    }

    write_json_with_backup(AgentKind::Antigravity, path, existed, &original, &doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command_for(path: &str) -> String {
        format_hook_command(Path::new(path), AgentKind::Claude, "Stop")
    }

    #[test]
    fn hook_command_quotes_every_path_outside_the_safe_allowlist() {
        const SUFFIX: &str = " hook --agent claude --event Stop";

        for plain in ["/usr/local/bin/ps-hub", "/opt/a_b/v1.2+c:d/ps-hub"] {
            assert_eq!(command_for(plain), format!("{plain}{SUFFIX}"));
        }

        for special in [
            "/Users/me/bin (test)/ps-hub",
            "/opt/a&b/ps-hub",
            "/opt/(test)/ps-hub",
            "/opt/a|b/ps-hub",
            "/opt/a*b?/ps-hub",
            "/opt/~x#y/ps-hub",
            "/opt/a<b>/ps-hub",
            "/opt/$HOME/ps-hub",
        ] {
            let cmd = command_for(special);
            assert_eq!(cmd, format!("'{special}'{SUFFIX}"));
            assert!(
                command_is_managed(&cmd),
                "quoted command must stay recognizable for uninstall: {cmd}"
            );
        }

        assert_eq!(
            command_for("/opt/it's/ps-hub"),
            format!("'/opt/it'\\''s/ps-hub'{SUFFIX}")
        );
    }
}

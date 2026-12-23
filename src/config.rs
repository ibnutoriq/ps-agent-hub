use crate::model::{Lang, RoutingMode};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:7788";
pub const DEFAULT_IDLE_THRESHOLD_SECS: u64 = 20;
pub const DEFAULT_HOOK_EXPIRY_SECS: u64 = 540;

fn default_psn_platforms() -> Vec<String> {
    vec!["PS5".to_string(), "PS4".to_string()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PsnConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_online_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_online_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default = "default_psn_platforms")]
    pub platforms: Vec<String>,
}

impl Default for PsnConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            main_online_id: None,
            bot_online_id: None,
            group_id: None,
            platforms: default_psn_platforms(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubConfig {
    pub bind_addr: String,
    pub mode: RoutingMode,
    pub idle_threshold_secs: u64,
    pub hook_expiry_secs: u64,
    pub lang: Lang,
    pub psn: PsnConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            mode: RoutingMode::Auto,
            idle_threshold_secs: DEFAULT_IDLE_THRESHOLD_SECS,
            hook_expiry_secs: DEFAULT_HOOK_EXPIRY_SECS,
            lang: Lang::En,
            psn: PsnConfig::default(),
            public_url: None,
        }
    }
}

impl HubConfig {
    pub fn config_path(home: &Path) -> PathBuf {
        home.join("config.json")
    }

    pub fn load_or_default(home: &Path) -> Result<Self> {
        let path = Self::config_path(home);
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse config file {}", path.display())),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => {
                Err(err).with_context(|| format!("failed to read config file {}", path.display()))
            }
        }
    }

    pub fn save(&self, home: &Path) -> Result<()> {
        ensure_secure_dir(home)?;
        let path = Self::config_path(home);
        let serialized = serde_json::to_vec_pretty(self).context("failed to serialize config")?;
        write_secret_file(&path, &serialized)
    }
}

/// Resolves the hub state/config directory from `$PS_HUB_HOME` or `~/.config/ps-agent-hub`.
pub fn resolve_home_dir() -> PathBuf {
    if let Ok(env_home) = std::env::var("PS_HUB_HOME") {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(home) = dirs::home_dir() {
        return home.join(".config").join("ps-agent-hub");
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ps-agent-hub")
}

/// Creates a directory (recursively) and enforces Unix `0700` permissions.
pub fn ensure_secure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("failed to create directory {}", path.display()))?;
    #[cfg(unix)]
    {
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms)
            .with_context(|| format!("failed to set 0700 permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Writes a sensitive file with Unix `0600` permissions, ensuring its parent directory exists.
pub fn write_secret_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_secure_dir(parent)?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to open secret file {}", path.display()))?;
    file.write_all(data)
        .with_context(|| format!("failed to write secret file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync secret file {}", path.display()))?;

    #[cfg(unix)]
    {
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)
            .with_context(|| format!("failed to set 0600 permissions on {}", path.display()))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Lang, RoutingMode};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn config_roundtrip_and_secure_permissions() {
        let tmp = TempDir::new().expect("create tempdir");
        let home = tmp.path().join("hub-home");

        ensure_secure_dir(&home).expect("ensure secure dir");
        #[cfg(unix)]
        {
            let dir_mode = std::fs::metadata(&home)
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        let secret_path = home.join("psn_token.json");
        write_secret_file(&secret_path, b"{\"token\":\"secret\"}").expect("write secret file");
        #[cfg(unix)]
        {
            let file_mode = std::fs::metadata(&secret_path)
                .expect("secret metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        let default_cfg = HubConfig::load_or_default(&home).expect("load default config");
        assert_eq!(default_cfg.bind_addr, "127.0.0.1:7788");
        assert_eq!(default_cfg.mode, RoutingMode::Auto);
        assert_eq!(default_cfg.idle_threshold_secs, 20);
        assert_eq!(default_cfg.hook_expiry_secs, 540);
        assert_eq!(default_cfg.lang, Lang::En);
        assert_eq!(
            default_cfg.psn.platforms,
            vec!["PS5".to_string(), "PS4".to_string()]
        );

        let mut custom = default_cfg;
        custom.mode = RoutingMode::Ps;
        custom.lang = Lang::Id;
        custom.psn = PsnConfig {
            enabled: true,
            main_online_id: Some("player_main".to_string()),
            bot_online_id: Some("player_bot".to_string()),
            group_id: Some("grp-123".to_string()),
            platforms: vec!["PS5".to_string(), "PS4".to_string()],
        };
        custom.save(&home).expect("save custom config");

        #[cfg(unix)]
        {
            let cfg_mode = std::fs::metadata(home.join("config.json"))
                .expect("config metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(cfg_mode, 0o600);
        }

        let loaded = HubConfig::load_or_default(&home).expect("reload custom config");
        assert_eq!(loaded, custom);
    }
}

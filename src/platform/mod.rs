pub mod macos;

use crate::model::RiskLevel;
use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

pub trait PlatformHost: Send + Sync {
    fn hid_idle_seconds(&self) -> Result<u64>;
    fn confirm_local(&self, title: &str, message: &str, risk: RiskLevel) -> Result<bool>;
    fn notify_desktop(&self, title: &str, body: &str) -> Result<()>;
    fn render_service_manifest(&self, bin_path: &Path, home_dir: &Path) -> String;
}

pub fn default_host() -> Arc<dyn PlatformHost> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacOsHost)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(StubHost)
    }
}

#[cfg(any(not(target_os = "macos"), test))]
#[derive(Debug, Default, Clone, Copy)]
pub struct StubHost;

#[cfg(any(not(target_os = "macos"), test))]
impl PlatformHost for StubHost {
    fn hid_idle_seconds(&self) -> Result<u64> {
        Ok(0)
    }

    fn confirm_local(&self, _title: &str, _message: &str, _risk: RiskLevel) -> Result<bool> {
        Ok(false)
    }

    fn notify_desktop(&self, _title: &str, _body: &str) -> Result<()> {
        Ok(())
    }

    fn render_service_manifest(&self, bin_path: &Path, home_dir: &Path) -> String {
        format!(
            "[Unit]\n\
             Description=PS Agent Hub Daemon\n\
             After=network-online.target\n\
             \n\
             [Service]\n\
             Environment=\"PS_HUB_HOME={}\"\n\
             ExecStart={} daemon\n\
             Restart=always\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n",
            home_dir.display(),
            bin_path.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn stub_host_fails_closed_and_renders_manifest() {
        let host = StubHost;
        assert_eq!(host.hid_idle_seconds().unwrap(), 0);
        assert!(!host
            .confirm_local("Approve", "rm -rf /tmp/x", RiskLevel::High)
            .unwrap());
        host.notify_desktop("Title", "Body").unwrap();

        let manifest = host.render_service_manifest(
            Path::new("/usr/local/bin/ps-hub"),
            Path::new("/var/lib/ps-agent-hub"),
        );
        assert!(manifest.contains("PS_HUB_HOME=/var/lib/ps-agent-hub"));
        assert!(manifest.contains("ExecStart=/usr/local/bin/ps-hub daemon"));
        assert!(!manifest.contains("/Users/"));
    }

    #[test]
    fn default_host_returns_send_sync_arc() {
        let host = default_host();
        fn assert_send_sync<T: Send + Sync>(_: &T) {}
        assert_send_sync(&host);
    }
}

use crate::model::RiskLevel;
use crate::platform::PlatformHost;
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::{Command, Output};

pub const LAUNCHD_LABEL: &str = "io.psagenthub.daemon";

#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsHost;

/// Parses `ioreg -c IOHIDSystem` output and extracts `"HIDIdleTime"` (nanoseconds)
/// converted to whole seconds.
pub fn parse_hid_idle_ns(ioreg_output: &str) -> Option<u64> {
    for line in ioreg_output.lines() {
        let Some(pos) = line.find("\"HIDIdleTime\"") else {
            continue;
        };
        let rest = &line[pos + "\"HIDIdleTime\"".len()..];
        let Some(eq_pos) = rest.find('=') else {
            continue;
        };
        let value_part = rest[eq_pos + 1..].trim_start();
        let digits: String = value_part
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.is_empty() {
            continue;
        }
        if let Ok(ns) = digits.parse::<u64>() {
            return Some(ns / 1_000_000_000);
        }
    }
    None
}

fn xml_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn build_confirm_osascript_args(title: &str, message: &str, risk: RiskLevel) -> Vec<String> {
    let icon = match risk {
        RiskLevel::Low => "note",
        RiskLevel::Medium => "caution",
        RiskLevel::High => "stop",
    };
    let script = format!(
        "on run argv\n\
         \tset dialogTitle to item 1 of argv\n\
         \tset dialogMessage to item 2 of argv\n\
         \tset dialogResult to display dialog dialogMessage with title dialogTitle buttons {{\"Deny\", \"Allow\"}} default button \"Deny\" with icon {icon}\n\
         \treturn button returned of dialogResult\n\
         end run"
    );
    let formatted_title = format!("[{}] {}", risk.short_label(), title);
    vec![
        "-e".to_string(),
        script,
        "--".to_string(),
        formatted_title,
        message.to_string(),
    ]
}

fn build_notify_osascript_args(title: &str, body: &str) -> Vec<String> {
    let script = "on run argv\n\
                  \tset notifTitle to item 1 of argv\n\
                  \tset notifBody to item 2 of argv\n\
                  \tdisplay notification notifBody with title notifTitle\n\
                  end run";
    vec![
        "-e".to_string(),
        script.to_string(),
        "--".to_string(),
        title.to_string(),
        body.to_string(),
    ]
}

fn parse_confirm_result(success: bool, stdout: &str, stderr: &str) -> Result<bool> {
    if success {
        return Ok(stdout.trim() == "Allow");
    }

    if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
        return Ok(false);
    }

    bail!("osascript confirmation dialog failed: {}", stderr.trim());
}

fn parse_confirm_osascript_output(output: &Output) -> Result<bool> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_confirm_result(output.status.success(), &stdout, &stderr)
}

impl PlatformHost for MacOsHost {
    fn hid_idle_seconds(&self) -> Result<u64> {
        let output = Command::new("ioreg")
            .args(["-c", "IOHIDSystem"])
            .output()
            .context("failed to execute ioreg -c IOHIDSystem")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("ioreg -c IOHIDSystem failed: {}", stderr.trim());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_hid_idle_ns(&stdout)
            .context("HIDIdleTime field not found in ioreg -c IOHIDSystem output")
    }

    fn confirm_local(&self, title: &str, message: &str, risk: RiskLevel) -> Result<bool> {
        let args = build_confirm_osascript_args(title, message, risk);
        let output = Command::new("osascript")
            .args(&args)
            .output()
            .context("failed to execute osascript for local confirmation dialog")?;

        parse_confirm_osascript_output(&output)
    }

    fn notify_desktop(&self, title: &str, body: &str) -> Result<()> {
        let args = build_notify_osascript_args(title, body);
        let output = Command::new("osascript")
            .args(&args)
            .output()
            .context("failed to execute osascript for desktop notification")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("osascript notification failed: {}", stderr.trim());
        }

        Ok(())
    }

    fn render_service_manifest(&self, bin_path: &Path, home_dir: &Path) -> String {
        let escaped_bin = xml_escape(&bin_path.to_string_lossy());
        let escaped_home = xml_escape(&home_dir.to_string_lossy());
        let stdout_log = xml_escape(
            &home_dir
                .join("logs")
                .join("daemon.out.log")
                .to_string_lossy(),
        );
        let stderr_log = xml_escape(
            &home_dir
                .join("logs")
                .join("daemon.err.log")
                .to_string_lossy(),
        );

        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
             \t<key>Label</key>\n\
             \t<string>{LAUNCHD_LABEL}</string>\n\
             \t<key>ProgramArguments</key>\n\
             \t<array>\n\
             \t\t<string>{escaped_bin}</string>\n\
             \t\t<string>daemon</string>\n\
             \t</array>\n\
             \t<key>EnvironmentVariables</key>\n\
             \t<dict>\n\
             \t\t<key>PS_HUB_HOME</key>\n\
             \t\t<string>{escaped_home}</string>\n\
             \t</dict>\n\
             \t<key>RunAtLoad</key>\n\
             \t<true/>\n\
             \t<key>KeepAlive</key>\n\
             \t<true/>\n\
             \t<key>StandardOutPath</key>\n\
             \t<string>{stdout_log}</string>\n\
             \t<key>StandardErrorPath</key>\n\
             \t<string>{stderr_log}</string>\n\
             </dict>\n\
             </plist>\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parse_hid_idle_ns_extracts_seconds() {
        let sample = r#"
+-o Root  <class IORegistryEntry, id 0x100000100, retain 25>
  +-o IOHIDSystem  <class IOHIDSystem, id 0x1000003f2, registered, matched, active, busy 0 (0 ms), retain 15>
    {
      "IOClass" = "IOHIDSystem"
      "HIDIdleTime" = 25123456789
      "HIDParameters" = {"HIDPointerAcceleration"=45056}
    }
"#;
        assert_eq!(parse_hid_idle_ns(sample), Some(25));
    }

    #[test]
    fn parse_hid_idle_ns_handles_missing_field() {
        let sample = r#"
+-o Root  <class IORegistryEntry, id 0x100000100, retain 25>
  +-o IOHIDSystem  <class IOHIDSystem>
    {
      "IOClass" = "IOHIDSystem"
    }
"#;
        assert_eq!(parse_hid_idle_ns(sample), None);
    }

    #[test]
    fn render_launchd_plist_has_no_hardcoded_user() {
        let host = MacOsHost;
        let bin_path = Path::new("/opt/homebrew/bin/ps-hub");
        let home_dir = Path::new("/var/lib/ps-agent-hub");
        let plist = host.render_service_manifest(bin_path, home_dir);

        assert!(plist.contains("<string>io.psagenthub.daemon</string>"));
        assert!(!plist.contains("io.ps5agenthub.daemon"));
        assert!(plist.contains("<string>/opt/homebrew/bin/ps-hub</string>"));
        assert!(plist.contains("<string>daemon</string>"));
        assert!(plist.contains("<key>PS_HUB_HOME</key>"));
        assert!(!plist.contains("PS5_HUB_HOME"));
        assert!(plist.contains("<string>/var/lib/ps-agent-hub</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert!(!plist.contains("/Users/"));
    }

    #[test]
    fn render_launchd_plist_escapes_xml_special_chars() {
        let host = MacOsHost;
        let bin_path = Path::new("/opt/a&b/<ps-hub>\"test\"'1'");
        let home_dir = Path::new("/var/lib/hub&<dir>");
        let plist = host.render_service_manifest(bin_path, home_dir);

        assert!(plist.contains("/opt/a&amp;b/&lt;ps-hub&gt;&quot;test&quot;&apos;1&apos;"));
        assert!(plist.contains("/var/lib/hub&amp;&lt;dir&gt;"));
    }

    #[test]
    fn confirm_dialog_args_passes_untrusted_text_via_argv_and_defaults_to_deny() {
        let malicious_title = "Cmd\" & do shell script \"id\"";
        let malicious_msg = "rm -rf / # \"quoted\"\n\\backslash";
        let args = build_confirm_osascript_args(malicious_title, malicious_msg, RiskLevel::High);

        assert_eq!(args[0], "-e");
        assert!(args[1].contains("on run argv"));
        assert!(args[1].contains("default button \"Deny\""));
        assert!(args[1].contains("with icon stop"));
        assert!(!args[1].contains("do shell script"));
        assert!(!args[1].contains("rm -rf"));
        assert_eq!(args[2], "--");
        assert_eq!(args[3], format!("[HIGH] {malicious_title}"));
        assert_eq!(args[4], malicious_msg);
    }

    #[test]
    fn notify_args_passes_untrusted_text_via_argv() {
        let malicious_title = "Alert \"do shell script \\\"id\\\"\"";
        let malicious_body = "Line 1\nLine 2 \"quoted\" \\";
        let args = build_notify_osascript_args(malicious_title, malicious_body);

        assert_eq!(args[0], "-e");
        assert!(args[1].contains("on run argv"));
        assert!(!args[1].contains("do shell script"));
        assert_eq!(args[2], "--");
        assert_eq!(args[3], malicious_title);
        assert_eq!(args[4], malicious_body);
    }

    #[test]
    fn parse_confirm_result_fails_closed_on_deny_or_cancel() {
        assert!(parse_confirm_result(true, "Allow\n", "").unwrap());
        assert!(!parse_confirm_result(true, "Deny\n", "").unwrap());
        assert!(!parse_confirm_result(true, "", "").unwrap());
        assert!(
            !parse_confirm_result(false, "", "execution error: User canceled. (-128)").unwrap()
        );
        assert!(parse_confirm_result(false, "", "osascript: no window server").is_err());
    }
}

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    Claude,
    Codex,
    #[serde(alias = "gemini_cli")]
    GeminiCli,
    Antigravity,
}

impl AgentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::GeminiCli => "gemini-cli",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Codex => "Codex",
            Self::GeminiCli => "Gemini",
            Self::Antigravity => "Antigravity",
        }
    }
}

impl fmt::Display for AgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" | "codex-cli" => Ok(Self::Codex),
            "gemini" | "gemini-cli" | "gemini_cli" => Ok(Self::GeminiCli),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            other => anyhow::bail!("unknown agent kind: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    ToolApproval,
    UserQuestion,
    TurnStopQuestion,
    TurnStopInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    #[serde(alias = "LOW")]
    Low,
    #[serde(alias = "MEDIUM")]
    Medium,
    #[serde(alias = "HIGH")]
    High,
}

impl RiskLevel {
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MED",
            Self::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    #[serde(alias = "PENDING")]
    Pending,
    #[serde(alias = "RESOLVED")]
    Resolved,
    #[serde(alias = "EXPIRED")]
    Expired,
    #[serde(alias = "CANCELLED")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    Auto,
    #[serde(alias = "ps5")]
    Ps,
    Iphone,
    Off,
}

impl RoutingMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ps => "ps",
            Self::Iphone => "iphone",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for RoutingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RoutingMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "ps" | "ps5" | "ps4" | "playstation" => Ok(Self::Ps),
            "iphone" => Ok(Self::Iphone),
            "off" => Ok(Self::Off),
            other => anyhow::bail!("unknown routing mode: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lang {
    #[default]
    En,
    Id,
}

impl Lang {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Id => "id",
        }
    }
}

impl fmt::Display for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Lang {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "en" => Ok(Self::En),
            "id" => Ok(Self::Id),
            other => anyhow::bail!("unsupported language: {other} (expected 'en' or 'id')"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAction {
    Allow,
    AllowSession,
    Deny,
    Answer,
    Continue,
    DeferLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseSource {
    #[serde(rename = "playstation", alias = "ps5")]
    PlayStation,
    Iphone,
    MacCli,
    SessionGrant,
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookSafetyMode {
    NativePreserving,
    DelegatedGatekeeper,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub id: String,
    pub short_id: u32,
    pub agent: AgentKind,
    pub kind: DecisionKind,
    pub session_id: String,
    pub project_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_pattern: Option<String>,
    pub summary: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    pub risk: RiskLevel,
    pub blocking: bool,
    pub created_at: i64,
    pub expires_at: i64,
    pub status: RequestStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionResponse {
    pub request_id: String,
    pub action: DecisionAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_option: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub source: ResponseSource,
    pub resolved_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrant {
    pub id: String,
    pub agent: AgentKind,
    pub session_id: String,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_pattern: Option<String>,
    pub created_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_serde_roundtrip() {
        let req = DecisionRequest {
            id: "req-1".to_string(),
            short_id: 1,
            agent: AgentKind::GeminiCli,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-42".to_string(),
            project_name: "demo-app".to_string(),
            tool_name: Some("Bash".to_string()),
            scope_pattern: Some("npm test".to_string()),
            summary: "Run: npm test".to_string(),
            detail: "npm test -- --watch".to_string(),
            options: Some(vec!["Yes".to_string(), "No".to_string()]),
            risk: RiskLevel::Medium,
            blocking: true,
            created_at: 1_700_000_000_000,
            expires_at: 1_700_000_540_000,
            status: RequestStatus::Pending,
        };

        let json = serde_json::to_string(&req).expect("serialize DecisionRequest");
        assert!(json.contains("\"agent\":\"gemini-cli\""));
        assert!(json.contains("\"kind\":\"tool_approval\""));
        assert!(json.contains("\"risk\":\"medium\""));
        assert!(json.contains("\"status\":\"pending\""));
        assert!(json.contains("\"short_id\":1"));

        let decoded: DecisionRequest =
            serde_json::from_str(&json).expect("deserialize DecisionRequest");
        assert_eq!(decoded, req);

        let resp = DecisionResponse {
            request_id: "req-1".to_string(),
            action: DecisionAction::AllowSession,
            selected_option: Some(1),
            text: Some("approved".to_string()),
            source: ResponseSource::MacCli,
            resolved_at: 1_700_000_010_000,
        };

        let resp_json = serde_json::to_string(&resp).expect("serialize DecisionResponse");
        assert!(resp_json.contains("\"action\":\"allow_session\""));
        assert!(resp_json.contains("\"source\":\"mac_cli\""));
        assert!(resp_json.contains("\"request_id\":\"req-1\""));

        let decoded_resp: DecisionResponse =
            serde_json::from_str(&resp_json).expect("deserialize DecisionResponse");
        assert_eq!(decoded_resp, resp);

        assert_eq!(
            serde_json::to_string(&RoutingMode::Auto).unwrap(),
            "\"auto\""
        );
        assert_eq!(serde_json::to_string(&RoutingMode::Ps).unwrap(), "\"ps\"");
        assert_eq!(
            serde_json::from_str::<RoutingMode>("\"ps5\"").unwrap(),
            RoutingMode::Ps
        );
        assert_eq!(
            serde_json::to_string(&ResponseSource::PlayStation).unwrap(),
            "\"playstation\""
        );
        assert_eq!(
            serde_json::from_str::<ResponseSource>("\"ps5\"").unwrap(),
            ResponseSource::PlayStation
        );
        assert_eq!(serde_json::to_string(&Lang::En).unwrap(), "\"en\"");
        assert_eq!(serde_json::to_string(&Lang::Id).unwrap(), "\"id\"");
        assert_eq!(
            serde_json::to_string(&HookSafetyMode::NativePreserving).unwrap(),
            "\"native_preserving\""
        );
        assert_eq!(
            serde_json::to_string(&HookSafetyMode::DelegatedGatekeeper).unwrap(),
            "\"delegated_gatekeeper\""
        );

        let grant = SessionGrant {
            id: "grant-1".to_string(),
            agent: AgentKind::Claude,
            session_id: "sess-42".to_string(),
            tool_name: "Bash".to_string(),
            scope_pattern: Some("npm test".to_string()),
            created_at: 1_700_000_000_000,
        };
        let grant_json = serde_json::to_string(&grant).expect("serialize SessionGrant");
        let decoded_grant: SessionGrant =
            serde_json::from_str(&grant_json).expect("deserialize SessionGrant");
        assert_eq!(decoded_grant, grant);
    }
}

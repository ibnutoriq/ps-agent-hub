# Contributing to PS Agent Hub

Thank you for your interest in contributing to `ps-agent-hub`! This guide explains how to set up your development environment, extend the core abstractions, and submit clean pull requests.

## Development Setup

### Requirements
- Rust toolchain (stable, 1.80+ recommended) with `rustfmt` and `clippy`
- Git

### Clone & Verify Locally

```bash
git clone https://github.com/ibnutoriq/ps-agent-hub.git
cd ps-agent-hub
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

### Project Layout

```text
src/
├── main.rs          # CLI subcommands (ps-hub)
├── lib.rs           # Library exports
├── config.rs        # HubConfig, $PS_HUB_HOME resolution, 0700/0600 file helpers
├── model.rs         # Core domain types (AgentKind, DecisionRequest, RiskLevel, etc.)
├── risk.rs          # Risk classifier & session grant scope extractor
├── sanitizer.rs     # PSN URL/domain sanitizer & chunked prompt formatter
├── store.rs         # SQLite WAL persistence & atomic resolution
├── hub.rs           # Central router, event fan-out, expiry sweeper
├── hook_cmd.rs      # Dual-safety hook runner (native-preserving / delegated-gatekeeper)
├── installer.rs     # Safe hook config merger & backup manager
├── server.rs        # Axum HTTP/SSE API, pairing, pre-body auth, embedded PWA routes
├── push.rs          # VAPID keypair management & Web Push dispatcher
├── agents/          # AgentAdapter implementations (claude, codex, gemini, antigravity)
├── psn/             # PsnTransport, RustPsnClient (governor 300 req/15m rate limiter), Zero-Idle PsnBridge, reply parser
└── platform/        # PlatformHost implementations (macos, portable Linux/StubHost)
web/                 # Embedded mobile/desktop companion PWA (HTML/CSS/JS/SW)
tests/               # End-to-end integration tests
```

## Extension Points

### 1. Adding a New `AgentAdapter`
To support a new AI coding agent:
1. Add a new variant to `AgentKind` in `src/model.rs` (including `FromStr`, `Display`, and serde serialization).
2. Create `src/agents/<agent_name>.rs` and implement the `AgentAdapter` trait (`src/agents/mod.rs`):
   - `parse_stdin(&self, event: &str, raw_json: &str) -> Result<ParsedHookEvent>`
   - `format_response(&self, event: &str, parsed: &ParsedHookEvent, resp: &DecisionResponse) -> HookOutput`
   - `default_safety_mode(&self, event: &str) -> HookSafetyMode`
3. Register the adapter in `adapter_for()` in `src/agents/mod.rs`.
4. Add safe merge/uninstall logic in `src/installer.rs` (must preserve existing user hooks and create `.ps-hub.bak` backups).
5. Add unit tests covering stdin parsing, risk classification, response formatting (allow, deny, defer, question/stop), and installer round-tripping.

### 2. Adding a New Decision Channel or Transport
- PlayStation transport is abstracted behind `PsnTransport` in `src/psn/mod.rs`, allowing mock transports in tests and alternate transport implementations without touching `PsnBridge` or `Hub`.
- New delivery channels (e.g., additional chat/notification bridges) should integrate through `Hub` event broadcasts and resolve decisions via `Store::resolve_decision` so atomic first-wins semantics and cross-channel sync remain guaranteed.
- Any channel with untrusted text delivery or external rate limits must reuse `src/sanitizer.rs` and implement zero-idle backoff.

### 3. Implementing a Native Linux `PlatformHost`
`src/platform/mod.rs` defines the `PlatformHost` trait:
- `hid_idle_seconds(&self) -> Result<u64>`
- `confirm_local(&self, title: &str, message: &str, risk: RiskLevel) -> Result<bool>`
- `notify_desktop(&self, title: &str, body: &str) -> Result<()>`
- `render_service_manifest(&self, bin_path: &Path, home_dir: &Path) -> String`

Currently, macOS uses `MacOsHost` (`src/platform/macos.rs`) and non-macOS Unix targets fall back to `StubHost` (which already renders a `systemd` user unit manifest and fails closed on `confirm_local`). A native Linux host (`src/platform/linux.rs`) can be added behind `#[cfg(target_os = "linux")]` using Wayland/X11 idle detection, `notify-send`, and `zenity`/`kdialog` while preserving fail-closed behavior in headless environments.

## Coding Standards

- **100% English** in code, comments, commit messages, and documentation (user-facing localization strings in `en`/`id` are fine where supported by `Lang`).
- **No hardcoded personal paths, usernames, PSN IDs, tokens, or private URLs** anywhere in code, tests, or docs.
- **Security first**:
  - Never weaken `HIGH`-risk guardrails or fail-closed defaults for `delegated-gatekeeper` hooks.
  - Persist all secrets and state files using `write_secret_file` (`0600`) inside `ensure_secure_dir` (`0700`).
  - Keep all HTTP endpoints bound to loopback (`127.0.0.1`) by default and require authentication on every API route.

## Pull Request Checklist

Before opening a pull request, please verify:

- [ ] `cargo fmt --all -- --check` passes with no diffs.
- [ ] `cargo clippy --all-targets -- -D warnings` passes with zero warnings.
- [ ] `cargo test --all-targets` passes completely.
- [ ] `cargo build --release` succeeds.
- [ ] New behavior includes unit and/or integration tests.
- [ ] Documentation (`README.md`, CLI help text) is updated if flags, commands, or config keys changed.
- [ ] No secrets, tokens, or personal environment paths are included in the diff.

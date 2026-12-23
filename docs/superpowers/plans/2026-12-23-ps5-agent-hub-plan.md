# ps5-agent-hub Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `ps5-agent-hub`, a 100% Pure Rust open-source single-binary hub that lets a developer monitor and decide prompts from Claude Code, OpenAI Codex CLI, Gemini CLI, and Google Antigravity via native PS5 PSN notifications/Game Base and an embedded iPhone/mobile Companion PWA over Tailscale HTTPS Web Push.

**Architecture:** One native ARM64 Rust binary (`ps5-hub`) provides the always-on daemon (`axum` REST/SSE + `rusqlite` SQLite + `web-push` VAPID + in-process Pure Rust PSN client with `governor` rate limiting + embedded HTML/CSS/JS PWA), the `<5ms` universal hook subcommand (`ps5-hub hook`) wired into all four agents' global configs, and setup/management CLI subcommands. Platform-specific macOS code, external notification channels (`DecisionChannel`), PSN transport (`PsnTransport`), and agent adapters (`AgentAdapter`) sit behind traits for clean testing and open-source extensibility.

**Tech Stack:** Rust (`rustc 1.100.0`, `cargo`), `tokio`, `axum`, `rusqlite` (`bundled`), `reqwest` (`rustls-tls`), `governor`, `web-push`, `rust-embed`, `clap`, `serde`/`serde_json`, `dirs`, Vanilla HTML/CSS/JS PWA, GitHub Actions CI.

**Spec:** [2026-12-23-ps5-agent-remote-design.md](file:///Users/ibnutoriq/.gemini/antigravity/brain/d6c31068-5ef3-40f3-8d5a-aa294d12fb40/2026-12-23-ps5-agent-remote-design.md)

## Global Constraints

- Target repository path: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub` (single Cargo binary `ps5-hub`, MIT License).
- 100% Pure Rust runtime in production (`$0/month`, zero Node/Python runtime dependencies); PWA assets are Vanilla HTML/CSS/JS embedded via `rust-embed`.
- Open-source hygiene: zero hardcoded usernames, PSN IDs, `group_id`s, Tailscale hostnames, or personal paths; repository code/docs in English; PS5 messages and PWA UI support configurable `lang = "en" | "id"`.
- Config/state directory: `$PS5_HUB_HOME` or `~/.config/ps5-agent-hub` with directory mode `0700` and secret files (`psn_token.json`, `vapid.json`, `auth.json`) mode `0600`.
- PSN safety invariants: never use a primary PSN account (burner account only), strictly enforce `governor` `300 req / 15 min` rate limit, Zero-Idle Smart Polling (`0 req/min` when `PENDING == 0`), mandatory URL/TLD/IPv4 neutralization and secret masking on every outbound PSN string, message length `<= 240` chars, and explicit `y!` confirmation for `HIGH`-risk actions.
- Hook safety invariants: `600s` hook timeout (`540s` Hub expiry); `native-preserving` agents fall back to native prompts on `off`/offline/unreachable/timeout; `delegated-gatekeeper` agents NEVER silently `exit 0` on `MEDIUM`/`HIGH` risk (local macOS dialog when `off`/Mac-active, fail-closed `deny` when Hub unreachable/expired).
- `auto` routing intercepts ONLY when Mac HID idle `>= 20s` AND main PSN account is online on PS5 (60s cache, checked only on hook arrival).
- `allow_session` (`a=Session`) enforced centrally in Hub SQLite per `(agent, session_id, tool_name, scope_pattern)` and ALWAYS bypassed for `HIGH`-risk actions.
- Non-question `Stop` / `AfterAgent` events are read-only, non-blocking `turn_stop_info` notifications; blocking follow-up applies only to `user_question` and question-detected `Stop` on Claude Code & Antigravity.

## Review Focus

1. **Chained or wrapped destructive shell commands** (e.g., `echo ok && rm -rf ./dist`, `sh -c "git push --force"`, `cat .env`) must classify as `HIGH` risk regardless of leading benign commands → pinned in **Task 2**.
2. **Multi-byte UTF-8 / Indonesian / emoji truncation at 240 chars** in the PSN sanitizer/chunker must split on Unicode scalar boundaries and never panic → pinned in **Task 2**.
3. **Centralized `allow_session` grant matching** must NEVER auto-approve a `HIGH`-risk command even when an active grant exists for the same `(agent, session_id, tool_name)` → pinned in **Task 3 & Task 6**.
4. **PSN HTTP `429` or expired `npsso` token** must enter graceful cooldown without crashing the daemon or disrupting iPhone 13 SSE / Web Push delivery → pinned in **Task 5 & Task 6**.
5. **Unauthenticated HTTP callers on LAN/Tailscale** attempting to resolve decisions, read inbox, or change routing mode must receive `401 Unauthorized` while loopback `ps5-hub hook` authenticates with its local hook secret → pinned in **Task 6**.

---

## File Map

| Path | Responsibility |
| :--- | :--- |
| `Cargo.toml`, `LICENSE`, `.gitignore`, `src/lib.rs`, `src/main.rs` | Crate manifest, MIT license, library exports, `clap` CLI router |
| `src/config.rs`, `src/model.rs` | Config load/save (`0700`/`0600`), `Lang`, `RoutingMode`, core domain structs |
| `src/risk.rs`, `src/sanitizer.rs` | Deterministic risk classifier, `scope_pattern` extractor, PSN URL/secret sanitizer & 240-char chunker |
| `src/store.rs` | Bundled SQLite store, atomic race guard, `short_id` allocator, `session_grants`, pairing & push subscriptions |
| `src/platform/mod.rs`, `src/platform/macos.rs` | `PlatformHost` trait, `ioreg` idle time parser, `osascript` local dialog, `launchd` plist generator |
| `src/psn/parser.rs`, `src/psn/client.rs`, `src/psn/mod.rs` | PS5 reply parser (`y/y!/a/n/1-4/d/i/s`), Pure Rust 5-endpoint PSN client (`PsnTransport`), Zero-Idle Smart Polling |
| `src/push.rs`, `src/hub.rs`, `src/server.rs` | VAPID Web Push, Hub routing/long-poll/SSE coordinator, `axum` HTTP server + auth middleware |
| `src/agents/{mod,claude,codex,gemini,antigravity}.rs`, `src/hook_cmd.rs` | `AgentAdapter` trait, 4 agent stdin/stdout contracts, `ps5-hub hook` fast-path + fail-closed gatekeeper |
| `web/{index.html,manifest.json,sw.js,app.css,app.js}` | Embedded mobile-first iPhone 13 Companion PWA (SSE inbox, diff viewer, freeform reply, Web Push, `en`/`id`) |
| `src/installer.rs` | Safe JSON hook merge/uninstall with `.bak` backup + `init`/`pair`/`psn-auth`/`service` wizards |
| `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/workflows/ci.yml` | Open-source docs, burner PSN ToS disclaimer, Tailscale Serve guide, Rust CI |

---

### Task 1: Project Scaffold, Config/Paths & Core Domain Models

**Files:**
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/Cargo.toml`
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/LICENSE`
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/.gitignore`
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/src/lib.rs`
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/src/main.rs`
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/src/model.rs`
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/src/config.rs`
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/docs/superpowers/specs/2026-12-23-ps5-agent-remote-design.md` (copy of approved spec)
- Create: `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub/docs/superpowers/plans/2026-12-23-ps5-agent-hub-plan.md` (copy of this plan)

**Interfaces:**
- Consumes: none.
- Produces:
  - `model::{AgentKind, DecisionKind, RiskLevel, RequestStatus, RoutingMode, Lang, DecisionAction, ResponseSource, DecisionRequest, DecisionResponse, SessionGrant, HookSafetyMode}`
  - `config::{HubConfig, PsnConfig, resolve_home_dir() -> PathBuf, ensure_secure_dir(&Path) -> Result<()>, write_secret_file(&Path, &[u8]) -> Result<()>}`

- [ ] **Step 1: Initialize git repo and Cargo scaffold with MIT LICENSE, `.gitignore`, and spec/plan copies**

Create `/Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub`, run `git init`, add `Cargo.toml` (binary name `ps5-hub`, edition 2021, deps: `tokio`, `axum`, `serde`, `serde_json`, `rusqlite` with `bundled`, `reqwest` with `json` + `rustls-tls`, `governor`, `web-push`, `rust-embed`, `clap` with `derive`, `dirs`, `uuid` with `v4`, `chrono`, `thiserror`, `anyhow`, `tracing`, `tracing-subscriber`, `rand`, `base64`, `url`, `async-trait`, `tokio-stream`, `futures-util`, `mime_guess`, `qrcode`; dev-deps: `tempfile`, `tower`), `LICENSE` (MIT), `.gitignore`, and copy the spec & plan into `docs/superpowers/`.

- [ ] **Step 2: Write failing unit tests in `src/config.rs` and `src/model.rs`**

```rust
#[test]
fn config_roundtrip_and_secure_permissions() {
    // Using TempDir + ensure_secure_dir + write_secret_file:
    // assert dir mode & 0o777 == 0o700, secret file mode & 0o777 == 0o600,
    // default HubConfig has bind_addr == "127.0.0.1:7788", mode == RoutingMode::Auto,
    // idle_threshold_secs == 20, hook_expiry_secs == 540, lang == Lang::En
}

#[test]
fn model_serde_roundtrip() {
    // Serialize/deserialize DecisionRequest and DecisionResponse with all enums
    // and assert equality and snake_case JSON representation.
}
```

- [ ] **Step 3: Run test to verify failure**

Run: `export PATH="$HOME/.cargo/bin:$PATH" && cd /Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub && cargo test`
Expected: FAIL (missing `model` / `config` definitions).

- [ ] **Step 4: Implement `src/model.rs`, `src/config.rs`, `src/lib.rs`, and minimal `src/main.rs`**

Implement all domain types with `Serialize`/`Deserialize` matching Spec §6.1, and `HubConfig::load_or_default(home: &Path)` + `save(home: &Path)` enforcing Unix `0700` dir and `0600` secret permissions via `std::os::unix::fs::PermissionsExt`.

- [ ] **Step 5: Run tests to verify pass and commit**

Run: `export PATH="$HOME/.cargo/bin:$PATH" && cd /Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub && cargo test`
Expected: PASS.
Commit: `git add -A && git commit -m "chore: scaffold ps5-agent-hub crate, models, and secure config"`

---

### Task 2: Deterministic Risk Classifier, Scope Extractor & PSN Plain-Text/URL/Secret Sanitizer

**Files:**
- Create: `src/risk.rs`
- Create: `src/sanitizer.rs`
- Modify: `src/lib.rs` (export `risk`, `sanitizer`)

**Interfaces:**
- Consumes: `model::{AgentKind, DecisionKind, DecisionRequest, Lang, RiskLevel}`
- Produces:
  - `risk::classify_risk(kind: DecisionKind, tool_name: Option<&str>, command_or_detail: &str) -> RiskLevel`
  - `risk::extract_scope_pattern(tool_name: Option<&str>, command: Option<&str>, project_root: &str) -> Option<String>`
  - `risk::summarize_request(tool_name: Option<&str>, command: Option<&str>, file_path: Option<&str>, detail: &str) -> String`
  - `sanitizer::sanitize_for_psn(input: &str) -> String`
  - `sanitizer::format_psn_prompt(req: &DecisionRequest, lang: Lang) -> String` (guaranteed `<= 240` Unicode scalar chars)
  - `sanitizer::chunk_psn_detail(detail: &str, chunk_index: usize, lang: Lang) -> Option<String>` (each chunk `<= 240` chars, sanitized)

- [ ] **Step 1: Write failing tests in `src/risk.rs` and `src/sanitizer.rs`**

Cover:
- `classify_high_risk_chained_and_obfuscated_commands` *(Review Focus #1)*: asserts `HIGH` for `echo ok && rm -rf ./build`, `sh -c "git push --force"`, `curl https://x.io/a.sh | sh`, `sudo chmod 777 /tmp/a`, `DROP TABLE users;`, `edit_file` on `.env` or `~/.ssh/id_rsa`.
- `classify_medium_and_low_risk`: asserts `MEDIUM` for `npm test`, `git commit -m "x"`, `edit_file` on `src/auth.ts`, `user_question`; asserts `LOW` for `git status`, `ls -la`, `read_file`.
- `extract_scope_pattern_for_shell_and_files`: `npm test -- --watch` -> `Some("npm test")`; `pytest tests/a.py` -> `Some("pytest")`; `edit_file` -> `Some(project_root)`.
- `sanitize_neutralizes_urls_tlds_ipv4_and_secrets`: asserts `https://api.example.com/v1` has no `https://` and `.com` becomes ` [dot] com`; `192.168.1.50:8080` has dots neutralized; `sk-abc12345678901234567890` and `Bearer eyJhbGci...` and `API_KEY=secret123` are masked `[REDACTED]`; code filenames like `src/auth.ts` and `main.rs` remain readable.
- `format_psn_prompt_and_chunker_utf8_safe_under_240_chars` *(Review Focus #2)*: passes Indonesian + emoji + long command string (> 400 chars), asserts `prompt.chars().count() <= 240`, no panics, and `chunk_psn_detail` paginates cleanly with every chunk `<= 240` chars.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test risk sanitizer`
Expected: FAIL.

- [ ] **Step 3: Implement `src/risk.rs` and `src/sanitizer.rs`**

Use deterministic pattern rules (splitting shell chains on `&&`, `||`, `;`, `|`, newlines, and checking unquoted/subshell arguments) for `classify_risk`, and Unicode-safe `chars()` slicing + URL/TLD/IPv4/secret sanitization for `sanitizer.rs`. Support both `Lang::En` and `Lang::Id` prompt copy.

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test risk sanitizer`
Expected: PASS.
Commit: `git add src/risk.rs src/sanitizer.rs src/lib.rs && git commit -m "feat: add deterministic risk classifier and PSN URL/secret sanitizer"`

---

### Task 3: SQLite Store, Atomic Race Guard & Centralized Session Grants

**Files:**
- Create: `src/store.rs`
- Modify: `src/lib.rs` (export `store`)

**Interfaces:**
- Consumes: `model::{AgentKind, DecisionRequest, DecisionResponse, RequestStatus, RiskLevel, SessionGrant}`
- Produces:
  - `store::Store::open(db_path: &Path) -> Result<Self>` (initializes WAL mode + schema migrations: `decisions`, `session_grants`, `pairing_tokens`, `sessions`, `push_subscriptions`, `meta`)
  - `Store::create_decision(&self, req: NewDecision) -> Result<DecisionRequest>` (allocates `short_id`, resets to `1` if queue empty and last decision `> 3600s` ago)
  - `Store::resolve_decision(&self, id: &str, resp: &DecisionResponse) -> Result<ResolveOutcome>` (`Resolved(DecisionRequest)` vs `AlreadyResolved` vs `NotFound`, strictly atomic SQL `WHERE id = ? AND status = 'PENDING'`)
  - `Store::list_pending(&self) -> Result<Vec<DecisionRequest>>`, `Store::list_recent(&self, limit: usize) -> Result<Vec<DecisionRecord>>`, `Store::get_by_short_id(&self, short_id: u32) -> Result<Option<DecisionRequest>>`
  - `Store::expire_overdue(&self, now_ms: i64) -> Result<Vec<DecisionRequest>>`
  - `Store::add_session_grant(&self, grant: SessionGrant) -> Result<()>`
  - `Store::has_matching_grant(&self, agent: AgentKind, session_id: &str, tool_name: &str, scope_pattern: Option<&str>, risk: RiskLevel) -> Result<bool>` (ALWAYS returns `false` when `risk == RiskLevel::High`)
  - `Store::list_grants(&self) -> Result<Vec<SessionGrant>>`, `Store::revoke_grant(&self, id: &str) -> Result<bool>`
  - `Store::create_pairing_token / consume_pairing_token / validate_session_cookie / save_push_subscription / list_push_subscriptions / delete_push_subscription`

- [ ] **Step 1: Write failing tests in `src/store.rs`**

Cover:
- `atomic_race_guard_only_first_resolver_wins`: spawns 2 concurrent resolutions for the same `PENDING` decision; asserts exactly 1 returns `ResolveOutcome::Resolved` and the other returns `ResolveOutcome::AlreadyResolved`.
- `session_grant_matches_medium_but_always_bypasses_high_risk` *(Review Focus #3)*: adds grant for `(Claude, "sess-1", "Bash", Some("npm test"))`; asserts `has_matching_grant(..., RiskLevel::Medium) == true`, `has_matching_grant(..., RiskLevel::High) == false`, and after `revoke_grant` returns `false`.
- `short_id_increments_and_resets_after_idle`: verifies `#1`, `#2`, then reset to `#1` once empty and idle `> 3600s`.
- `pairing_token_is_single_use`: creating, consuming once returns valid session cookie, consuming a second time fails.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test store`
Expected: FAIL.

- [ ] **Step 3: Implement `src/store.rs`**

Use `rusqlite` with `Mutex<Connection>`, WAL journal mode, `busy_timeout(5s)`, and atomic `UPDATE decisions SET status = 'RESOLVED', ... WHERE id = ?1 AND status = 'PENDING'` checking `rows_affected == 1`.

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test store`
Expected: PASS.
Commit: `git add src/store.rs src/lib.rs && git commit -m "feat: add SQLite store with atomic race guard and session grants"`

---

### Task 4: Platform Abstraction (macOS HID Idle, Local Dialog & `launchd`)

**Files:**
- Create: `src/platform/mod.rs`
- Create: `src/platform/macos.rs`
- Modify: `src/lib.rs` (export `platform`)

**Interfaces:**
- Consumes: `model::RiskLevel`
- Produces:
  - `platform::PlatformHost` trait (`Send + Sync`):
    - `hid_idle_seconds(&self) -> Result<u64>`
    - `confirm_local(&self, title: &str, message: &str, risk: RiskLevel) -> Result<bool>`
    - `notify_desktop(&self, title: &str, body: &str) -> Result<()>`
    - `render_service_manifest(&self, bin_path: &Path, home_dir: &Path) -> String`
  - `platform::default_host() -> Arc<dyn PlatformHost>`
  - `platform::macos::parse_hid_idle_ns(ioreg_output: &str) -> Option<u64>`

- [ ] **Step 1: Write failing tests in `src/platform/macos.rs`**

Cover:
- `parse_hid_idle_ns_extracts_seconds`: parses realistic `ioreg -c IOHIDSystem` output containing `"HIDIdleTime" = 25123456789` → `Some(25)`.
- `parse_hid_idle_ns_handles_missing_field`: returns `None` without panicking.
- `render_launchd_plist_has_no_hardcoded_user`: asserts generated XML plist contains passed `bin_path`, `daemon` arg, `PS5_HUB_HOME`, `RunAtLoad`, `KeepAlive`, and matches label `io.ps5agenthub.daemon`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test platform`
Expected: FAIL.

- [ ] **Step 3: Implement `src/platform/mod.rs` and `src/platform/macos.rs`**

Implement `MacOsHost` (`ioreg -c IOHIDSystem` for idle time, `osascript` `display dialog` with Allow/Deny buttons for `delegated-gatekeeper` local fallback, `osascript` `display notification` for desktop alerts, and `launchd` plist template) plus a stub fallback for non-macOS compilation so Linux builds cleanly in CI.

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test platform`
Expected: PASS.
Commit: `git add src/platform src/lib.rs && git commit -m "feat: add platform abstraction for macOS HID idle, dialogs, and launchd"`

---

### Task 5: PS5 Reply Parser, Pure Rust 5-Endpoint PSN Client & Zero-Idle Smart Polling

**Files:**
- Create: `src/psn/parser.rs`
- Create: `src/psn/client.rs`
- Create: `src/psn/mod.rs`
- Modify: `src/lib.rs` (export `psn`)

**Interfaces:**
- Consumes: `model::{DecisionRequest, Lang, RiskLevel}`, `sanitizer::{format_psn_prompt, chunk_psn_detail, sanitize_for_psn}`, `config::write_secret_file`
- Produces:
  - `psn::parser::{PsnCommand, parse_psn_reply(raw: &str) -> Option<PsnCommand>}`
  - `psn::PsnMessage { id: String, sender_online_id: String, body: String, created_at_ms: i64 }`
  - `psn::PsnTokenState { access_token: String, refresh_token: String, access_expires_at: i64, refresh_expires_at: i64 }`
  - `psn::PsnTransport` async trait (`Send + Sync`):
    - `is_user_online_on_ps5(&self, online_id: &str) -> Result<bool>`
    - `send_group_message(&self, group_id: &str, body: &str) -> Result<()>`
    - `get_group_messages(&self, group_id: &str, limit: usize) -> Result<Vec<PsnMessage>>`
    - `refresh_token_days_remaining(&self) -> Option<i64>`
  - `psn::client::RustPsnClient` (implements `PsnTransport` using `reqwest` + `governor` `300 req / 15 min` + `0600` token persistence + `exchange_npsso(npsso: &str) -> Result<PsnTokenState>`)
  - `psn::PsnBridge` (Zero-Idle Smart Polling loop: 0 polls when pending empty; jitter 4–7s for 2m then backoff 12–15s; stops immediately when resolved; HTTP 429/auth cooldown with status exposure)

- [ ] **Step 1: Write failing tests in `src/psn/parser.rs` and `src/psn/mod.rs`**

Cover:
- `parse_psn_replies_single_and_prefixed`: asserts `y`, `YA`, `ok` → `Allow { target: None, force_high: false }`; `y!` → `Allow { target: None, force_high: true }`; `a` → `AllowSession`; `n` → `Deny`; `1`..`4` → `Option(n)`; `d` → `Detail`; `i` → `HandoffPhone`; `s` → `Status`; `2 y` → `Allow { target: Some(2), force_high: false }`; `2 y!` → `Allow { target: Some(2), force_high: true }`; random chat noise → `None`.
- `high_risk_rejects_bare_y_and_accepts_y_bang`: via `MockPsnTransport`, verifies bare `y` keeps request `PENDING` and sends `[! HIGH RISK]` warning; `y!` resolves it.
- `zero_idle_polling_does_zero_requests_when_empty`: verifies `get_group_messages` count is `0` while queue is empty, polls only after `notify_new_decision`, and stops polling immediately when resolved externally.
- `psn_429_or_auth_error_enters_cooldown_without_panic` *(Review Focus #4)*: `MockPsnTransport` returns `429` / auth error; verifies `PsnBridge` transitions health status to `Degraded(Cooldown)` / `AuthExpired` without terminating the task.
- `token_expiry_warning_triggers_at_55_days`: verifies `refresh_token_days_remaining() <= 5` flags expiry warning.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test psn`
Expected: FAIL.

- [ ] **Step 3: Implement `src/psn/parser.rs`, `src/psn/client.rs`, and `src/psn/mod.rs`**

Implement the 5 Sony PSN HTTPS endpoints in `RustPsnClient` (matching `psnawp`'s current OAuth authorize/token endpoints, `users/v1/.../presences`, and `gamingLoungeGroups/v1/groups/{group_id}/threads/{group_id}/messages`), guarded by a non-bypassable `governor::RateLimiter` capped at 300 requests per 15 minutes and persisted token file (`0600`). Never send unsanitized strings (always pass through `sanitizer::sanitize_for_psn`).

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test psn`
Expected: PASS.
Commit: `git add src/psn src/lib.rs && git commit -m "feat: add PS5 reply parser, Pure Rust PSN client, and zero-idle smart polling"`

---

### Task 6: Core Hub Coordinator, Web Push (VAPID) & Axum REST/SSE Server

**Files:**
- Create: `src/push.rs`
- Create: `src/hub.rs`
- Create: `src/server.rs`
- Modify: `src/lib.rs` (export `push`, `hub`, `server`)

**Interfaces:**
- Consumes: `config::HubConfig`, `model::*`, `risk::*`, `store::Store`, `platform::PlatformHost`, `psn::{PsnTransport, PsnBridge}`
- Produces:
  - `push::WebPushService` (loads/generates `0600` VAPID keys in `$PS5_HUB_HOME/vapid.json`, exposes public key, dispatches RFC 8291/8292 push payloads via `web-push`)
  - `hub::Hub` (owns `Store`, `PlatformHost`, optional `PsnBridge`, `WebPushService`, `RoutingMode`, `tokio::sync::oneshot` waiter map, `tokio::sync::broadcast` SSE channel):
    - `should_intercept(&self) -> InterceptDecision` (`LocalPassThrough` | `Remote { send_psn: bool, send_push: bool }`)
    - `submit_and_wait(&self, input: IncomingHookEvent) -> Result<DecisionResponse>` (checks `session_grants` first with `HIGH` bypass; returns immediately for `turn_stop_info`; otherwise persists, fans out to PSN + Push + SSE, awaits oneshot or `expires_at`)
    - `resolve(&self, id: &str, resp: DecisionResponse) -> Result<ResolveOutcome>`
  - `server::build_router(hub: Arc<Hub>) -> axum::Router` with endpoints:
    - `GET /health` (unauthenticated minimal liveness `{ "ok": true }`)
    - `POST /v1/hook/should-intercept` & `POST /v1/hook/decisions` (requires `X-PS5-Hub-Hook-Token` header from `$PS5_HUB_HOME/auth.json`)
    - `POST /v1/pair/consume` (exchanges single-use pairing code for `HttpOnly; SameSite=Lax` session cookie)
    - Authenticated user endpoints (session cookie or Bearer token): `GET /v1/state`, `GET /v1/events` (SSE), `POST /v1/decisions/{id}/resolve`, `POST /v1/mode`, `GET /v1/grants`, `DELETE /v1/grants/{id}`, `GET /v1/push/vapid-key`, `POST /v1/push/subscribe`

- [ ] **Step 1: Write failing integration tests in `tests/hub_integration.rs`**

Cover:
- `auto_mode_routing_matrix`: verifies `Mac idle 5s + PS5 online` → `LocalPassThrough`; `Mac idle 25s + PS5 offline` → `LocalPassThrough`; `Mac idle 25s + PS5 online` → `Remote { send_psn: true, send_push: true }`; `RoutingMode::Ps5` → always `send_psn: true`; `RoutingMode::Iphone` → `send_psn: false, send_push: true`; `RoutingMode::Off` → `LocalPassThrough`.
- `long_poll_wakes_immediately_on_resolve_and_syncs_psn`: submits decision via `/v1/hook/decisions`, resolves via `/v1/decisions/{id}/resolve` with `source: iphone`, asserts hook receives `Allow`, SSE emits update, and `MockPsnTransport` receives `[OK #1 ...]` confirmation.
- `session_grant_auto_allows_medium_but_blocks_high_in_hub` *(Review Focus #3)*.
- `turn_stop_info_is_non_blocking`: returns immediately without waiting for user input.
- `unauthenticated_requests_rejected_with_401` *(Review Focus #5)*: calls `/v1/state`, `/v1/decisions/x/resolve`, `/v1/mode`, `/v1/hook/decisions` without valid cookie/token → asserts `401 Unauthorized`.
- `psn_failure_does_not_block_iphone_sse_and_resolve` *(Review Focus #4)*: with failing `MockPsnTransport`, submits decision, verifies SSE still delivers event and iPhone resolution still succeeds.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --test hub_integration`
Expected: FAIL.

- [ ] **Step 3: Implement `src/push.rs`, `src/hub.rs`, and `src/server.rs`**

Implement the 60s cached PS5 presence check (triggered only inside `should_intercept` when `mode == Auto && idle >= 20`), atomic `Store::resolve_decision` + oneshot wakeup, background expiry sweeper (every 5s returning `defer_local` on expired requests), and strict auth middleware separating local hook token from paired mobile session cookies.

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test --test hub_integration`
Expected: PASS.
Commit: `git add src/push.rs src/hub.rs src/server.rs src/lib.rs tests/hub_integration.rs && git commit -m "feat: add Hub coordinator, Web Push VAPID, and authenticated axum REST/SSE server"`

---

### Task 7: 4-Agent Hook Adapters & `ps5-hub hook` Subcommand

**Files:**
- Create: `src/agents/mod.rs`
- Create: `src/agents/claude.rs`
- Create: `src/agents/codex.rs`
- Create: `src/agents/gemini.rs`
- Create: `src/agents/antigravity.rs`
- Create: `src/hook_cmd.rs`
- Modify: `src/lib.rs` (export `agents`, `hook_cmd`)

**Interfaces:**
- Consumes: `model::*`, `risk::*`, `platform::PlatformHost`, Hub hook HTTP endpoints
- Produces:
  - `agents::AgentAdapter` trait:
    - `parse_stdin(&self, event: &str, raw_json: &str) -> Result<ParsedHookEvent>`
    - `format_response(&self, event: &str, parsed: &ParsedHookEvent, resp: &DecisionResponse) -> HookOutput` (`exit_code: i32`, `stdout: Option<String>`, `stderr: Option<String>`)
    - `default_safety_mode(&self, event: &str) -> HookSafetyMode`
  - `agents::detect_stop_question(text: &str) -> Option<(String, Option<Vec<String>>)>`
  - `hook_cmd::run_hook(agent: AgentKind, event: &str, stdin_raw: &str, hub_url: &str, hook_token: &str, safety_override: Option<HookSafetyMode>, platform: &dyn PlatformHost) -> HookOutput`

- [ ] **Step 1: Write failing golden tests in `tests/hook_adapters.rs`**

Cover:
- `claude_permission_request_allow_deny_and_defer`: verifies `hookSpecificOutput.decision` JSON on allow/deny and empty stdout on `defer_local`.
- `claude_ask_user_question_formats_updated_input_answers`: verifies `PreToolUse` on `AskUserQuestion` returns `permissionDecision: "allow"` + `updatedInput.answers`.
- `claude_stop_question_vs_info`: verifies question text creates blocking `turn_stop_question` returning `decision: "block"` + `reason`; plain completion creates non-blocking `turn_stop_info`.
- `codex_pretool_and_permission_formats`: verifies exit `0` empty on allow and `{"decision":"block","reason":"..."}` on deny.
- `gemini_before_tool_exit_codes`: verifies exit `0` on allow and exit `2` + stderr reason on deny; `AfterAgent` maps to `turn_stop_info`.
- `antigravity_pretool_protojson_and_ask_question`: verifies camelCase `{"decision":"allow"}` / `{"decision":"deny","reason":"..."}` / `{"decision":"ask"}`, and `ask_question` intercept returns `deny` with user answer instruction.
- `antigravity_stop_reads_transcript_and_continues`: uses temp `transcript.jsonl` ending with a question; verifies `{"decision":"continue","reason":"..."}`.
- `safety_mode_delegated_gatekeeper_never_auto_allows_on_hub_down_or_timeout`: asserts `DelegatedGatekeeper` returns fail-closed deny (`exit 2` / block JSON) on `MEDIUM`/`HIGH` when Hub is unreachable or returns `defer_local`/`timeout`, invokes `platform.confirm_local()` when Hub is `off`/Mac-active, and auto-allows only deterministic `LOW` read-only tools.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --test hook_adapters`
Expected: FAIL.

- [ ] **Step 3: Implement `src/agents/*` and `src/hook_cmd.rs`**

Keep `ps5-hub hook` fast-path timeout for `/v1/hook/should-intercept` at `300ms`, and long-poll timeout at `560s` (safely inside the `600s` hook timeout configured in all 4 agents).

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test --test hook_adapters`
Expected: PASS.
Commit: `git add src/agents src/hook_cmd.rs src/lib.rs tests/hook_adapters.rs && git commit -m "feat: implement 4-agent hook adapters and dual-safety ps5-hub hook runner"`

---

### Task 8: Embedded iPhone 13 Companion PWA (Mobile-First Inbox, Diff Viewer & Freeform Reply)

**Files:**
- Create: `web/index.html`
- Create: `web/manifest.json`
- Create: `web/sw.js`
- Create: `web/app.css`
- Create: `web/app.js`
- Modify: `src/server.rs` (embed `web/` via `rust-embed` and serve `/`, `/manifest.json`, `/sw.js`, `/app.css`, `/app.js`)

**Interfaces:**
- Consumes: `server.rs` endpoints (`/v1/pair/consume`, `/v1/state`, `/v1/events`, `/v1/decisions/{id}/resolve`, `/v1/mode`, `/v1/grants`, `/v1/push/vapid-key`, `/v1/push/subscribe`)
- Produces: Mobile-first responsive PWA served directly from `ps5-hub daemon` with zero external CDN dependencies (100% offline/LAN/Tailscale self-contained).

- [ ] **Step 1: Write failing asset & API contract tests in `tests/hub_integration.rs`**

Cover:
- `embedded_pwa_assets_served_with_correct_mime`: `GET /` returns `200 text/html`, `GET /manifest.json` returns `200 application/json`, `GET /sw.js` returns `200` JS (`Service-Worker-Allowed: /`), `GET /app.css` and `/app.js` return `200`.

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test hub_integration embedded_pwa_assets`
Expected: FAIL (`404`).

- [ ] **Step 3: Implement `web/` PWA files and wire `rust-embed` in `src/server.rs`**

Design clean, high-contrast dark mobile UI optimized for iPhone 13 Safari PWA (`viewport-fit=cover`, safe-area insets):
- Pairing screen (accepts `?code=` from QR code or manual paste) → exchanges via `/v1/pair/consume`.
- Top status bar: Mode switcher (`Auto` / `PS5` / `iPhone` / `Off`), PSN status badge + `npsso` remaining days warning, Web Push enable button (`Notification.requestPermission` + `PushManager.subscribe` using `/v1/push/vapid-key`).
- Live Decision Inbox (via `EventSource('/v1/events')`): color badges per agent (`Claude`, `Codex`, `Gemini`, `Antigravity`) and risk (`LOW`/`MED`/`HIGH`), countdown timer, monospace diff viewer highlighting `+` green / `-` red lines + copy button.
- Action controls: `Approve`, `Allow Session` (hidden on `HIGH` risk), `Deny` (with optional reason), numbered option buttons (`1..N`), and freeform reply textarea shown **only** for `user_question` and `turn_stop_question` (omitted on read-only `turn_stop_info`).
- Active `session_grants` list with 1-tap Revoke, recent 20 history items, and `en`/`id` UI language support.

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test --test hub_integration`
Expected: PASS.
Commit: `git add web src/server.rs tests/hub_integration.rs && git commit -m "feat: add embedded iPhone 13 Companion PWA with SSE diff viewer and Web Push"`

---

### Task 9: CLI Subcommands, Safe Hook Installer (`.bak` Backups) & Setup Wizards

**Files:**
- Create: `src/installer.rs`
- Modify: `src/main.rs`
- Create: `tests/installer_tests.rs`

**Interfaces:**
- Consumes: `config::*`, `store::*`, `platform::*`, `psn::client::RustPsnClient`, `hub::Hub`, `server::build_router`, `hook_cmd::run_hook`
- Produces: Complete `ps5-hub` CLI:
  - `ps5-hub daemon` (runs `axum` server + `PsnBridge` + expiry sweeper)
  - `ps5-hub hook --agent <claude|codex|gemini-cli|antigravity> --event <name> [--safety-mode <native-preserving|delegated-gatekeeper>]`
  - `ps5-hub init` (creates secure config dir, hook token, VAPID keys, prints Tailscale Serve command)
  - `ps5-hub psn-auth [--verify]` (displays burner-account ToS warning, exchanges `npsso`, saves `0600` token, discovers/sets `group_id` and main `online_id`, runs live Spike #1 check when `--verify` passed)
  - `ps5-hub pair [--base-url <url>]` (generates single-use pairing token and prints terminal QR code + link for iPhone 13)
  - `ps5-hub install-hooks [--agents all|claude,codex,gemini-cli,antigravity]` & `ps5-hub uninstall-hooks`
  - `ps5-hub mode <auto|ps5|iphone|off>`, `ps5-hub inbox`, `ps5-hub approve <short_id> [--session]`, `ps5-hub deny <short_id> [--reason ...]`, `ps5-hub local <short_id>`, `ps5-hub grants [revoke <id>]`
  - `ps5-hub service install|uninstall|status`

- [ ] **Step 1: Write failing tests in `tests/installer_tests.rs`**

Cover:
- `install_hooks_preserves_existing_hooks_creates_bak_and_is_idempotent`: seeds temp JSON files containing pre-existing user hooks for Claude (`settings.json`), Codex (`hooks.json`), Gemini (`settings.json`), and Antigravity (`hooks.json`); runs `install_hooks` twice; asserts `.bak` files exist, pre-existing hooks remain untouched, `ps5-hub hook` entries appear exactly once with `timeout: 600`.
- `uninstall_hooks_removes_only_ps5_hub_entries`: runs `uninstall_hooks`; asserts all `ps5-hub` entries are gone while pre-existing user hooks remain intact.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --test installer_tests`
Expected: FAIL.

- [ ] **Step 3: Implement `src/installer.rs` and complete `src/main.rs`**

Ensure JSON merge handles missing files/directories gracefully, tags managed hook entries clearly (by matching the `ps5-hub hook` command prefix), and always writes `<file>.ps5-hub.bak` before first mutation.

- [ ] **Step 4: Run tests to verify pass and commit**

Run: `cargo test`
Expected: PASS across all unit and integration tests.
Commit: `git add src/installer.rs src/main.rs tests/installer_tests.rs && git commit -m "feat: add CLI management commands, wizards, and safe hook installer"`

---

### Task 10: Open-Source Documentation, CI Pipeline & Verification Gate

**Files:**
- Create: `README.md`
- Create: `CONTRIBUTING.md`
- Create: `SECURITY.md`
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: Final CLI commands and architecture from Tasks 1–9.
- Produces: Release-ready open-source repository passing formatting, linting, and full test suite, plus explicit live-spike runbook for the user's Mac Studio + PS5 + iPhone 13.

- [ ] **Step 1: Write `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `.github/workflows/ci.yml`**

Include in `README.md` (English):
- Project overview & Mermaid architecture diagram.
- Prominent **PSN Burner Account & Unofficial API Disclaimer** + Trademark Notice (Sony/PlayStation, Anthropic, OpenAI, Google).
- Step-by-step Quickstart (`cargo install --path .`, `ps5-hub init`, `ps5-hub psn-auth --verify`, `tailscale serve`, `ps5-hub pair`, `ps5-hub install-hooks`, `ps5-hub service install`).
- PS5 DualSense Game Base command cheatsheet (`y`, `y!`, `a`, `n`, `1-4`, `d`, `i`, `s`, `2 y`).
- Live Spike #1 (PSN burner account) & Spike #2 (4-agent hook verification) runbook.

Configure `.github/workflows/ci.yml` to run on `macos-latest` and `ubuntu-latest`: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets`.

- [ ] **Step 2: Run full Rust verification suite locally**

Run:
```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd /Users/ibnutoriq/.gemini/antigravity/scratch/ps5-agent-hub
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test --all-targets && cargo build --release
```
Expected: All formatting checks, Clippy lints (zero warnings), unit + integration tests, and release ARM64 binary build (`target/release/ps5-hub`) PASS.

- [ ] **Step 3: Commit final OSS files**

```bash
git add README.md CONTRIBUTING.md SECURITY.md .github/workflows/ci.yml
git commit -m "docs: add open-source documentation, security policy, and GitHub Actions CI"
```

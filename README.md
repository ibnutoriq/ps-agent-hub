# PS Agent Hub (`ps-hub`)

> **Approve, deny, or answer your AI coding agents straight from your PS5/PS4 controller or mobile phone — without leaving your game.**

`ps-agent-hub` is a **pure Rust, single-binary** remote approval and Q&A hub for local AI coding agents (**Claude Code**, **OpenAI Codex CLI**, **Gemini CLI**, and **Google Antigravity**). When you step away from your desk to play on your PlayStation, `ps-hub` intercepts agent permission prompts and turn-ending questions via native lifecycle hooks and routes them to:

1. **Your PlayStation 5 (Game Base / DualSense) or PlayStation 4 (Messages / DualShock 4)** as native system notifications — on **100% stock, non-jailbroken consoles** with **zero HDMI capture lag** and **full native 4K/120Hz HDR**.
2. **A built-in Universal Mobile Companion PWA** (embedded inside the Rust binary) for **all iPhones/iPads (iOS 16.4+), all Android phones (Chrome/Firefox/Edge), and desktop browsers** over private Tailscale Serve HTTPS with Web Push notifications, live SSE updates, and a full diff/code viewer.

---

## Key Highlights

### Unified PlayStation 5 & PlayStation 4 Support
- Works out of the box on **both PS5 (Game Base / DualSense)** and **PS4 (Messages / DualShock 4)**.
- **100% stock console** — no jailbreak, no homebrew, no HDMI capture card, no video passthrough latency. Keep full native 4K/120Hz/VRR/HDR output on your TV or monitor.
- Presence-aware smart routing (`auto` mode): detects when your computer is idle and your primary PSN account is online on `PS5` or `PS4`, delivering short controller-friendly prompts to PlayStation while keeping your phone synced in real time.

### Subscription-Based AI Agents (Zero API Keys Required)
- `ps-agent-hub` operates purely on **local lifecycle hooks** inside the official CLIs and apps — it never wraps or proxies LLM API calls.
- Works natively with your existing consumer/team subscriptions at **$0/month extra cost**:
  - **Claude Code** — Claude Pro / Max / Team (and API-key setups)
  - **OpenAI Codex CLI** — ChatGPT Plus / Pro / Team (and API-key setups)
  - **Gemini CLI** — Google / Gemini OAuth login (and API-key setups)
  - **Google Antigravity** — native workspace hooks
- Also supports optional API-key configurations without any changes.

### Universal Mobile Companion PWA (iOS, Android & Desktop)
- Zero App Store, zero TestFlight, zero Xcode or Android Studio builds.
- Served directly from the `ps-hub` binary (embedded via `rust-embed`) over **Tailscale Serve HTTPS**:
  - **iOS / iPadOS 16.4+**: Add to Home Screen in Safari for native Web Push notifications.
  - **Android**: Chrome, Firefox, or Edge PWA install with native Web Push notifications.
  - **Desktop**: Any modern browser on your tailnet.
- Includes one-tap **Approve / Session Allow / Deny / Local**, **two-step confirmation for HIGH-risk approvals**, full **diff & command inspection**, free-text replies for agent questions, and active **session grant management**.

---

## Important Disclaimer & Trademark Notice

> [!CAUTION]
> **PSN Burner Account Required & Unofficial API Notice**
>
> PlayStation messaging and presence integration in `ps-agent-hub` uses **unofficial PlayStation mobile endpoints**. Automated messaging may violate Sony Interactive Entertainment's Terms of Service and carries a risk of account suspension or termination.
>
> - **NEVER authenticate `ps-hub` with your primary PSN account.**
> - Always create a separate, free **burner/bot PSN account**, add your primary PSN account as a friend, and start a 1-on-1 PlayStation group chat between them.
> - `ps-hub` enforces **Zero-Idle Smart Polling** (0 PSN requests when no decisions are pending, randomized jitter while active, automatic cooldown on HTTP `429`) and **automatic URL sanitization** to minimize traffic and keep messages compliant.
> - If you prefer not to use PSN at all, `ps-hub` works 100% standalone in mobile-only mode (`ps-hub mode iphone`).

**Trademark Notice:** `ps-agent-hub` is an independent open-source project and is **not affiliated with, endorsed by, or sponsored by** Sony Interactive Entertainment (PlayStation, PS5, PS4, DualSense, DualShock, PSN), Anthropic (Claude, Claude Code), OpenAI (ChatGPT, Codex), or Google (Gemini, Antigravity). All trademarks belong to their respective owners.

---

## Architecture

```mermaid
flowchart LR
    subgraph Agents["Local AI Agents (Subscriptions or API Keys)"]
        A1["Claude Code"]
        A2["Codex CLI"]
        A3["Gemini CLI"]
        A4["Google Antigravity"]
    end

    subgraph Hub["ps-hub (Pure Rust Single Binary)"]
        Hook["ps-hub hook<br/>Dual Safety Engine"]
        Daemon["ps-hub daemon<br/>Axum HTTP/SSE + Router"]
        Store[("SQLite WAL<br/>hub.db (0600)")]
        Risk["Risk Classifier &<br/>URL Sanitizer"]
        PSN["RustPsnClient &<br/>Zero-Idle Poller"]
        Push["VAPID Web Push &<br/>Embedded PWA"]
    end

    subgraph Targets["Approval Channels"]
        Console["PS5 Game Base /<br/>PS4 Messages"]
        Mobile["Mobile & Desktop PWA<br/>(iOS / Android / Browser)<br/>via Tailscale Serve HTTPS"]
        Local["Local Terminal /<br/>macOS Dialog"]
    end

    A1 & A2 & A3 & A4 -->|"stdin JSON"| Hook
    Hook -->|"POST /v1/hook/should-intercept &<br/>POST /v1/hook/decisions<br/>(127.0.0.1 + X-PS-Hub-Hook-Token)"| Daemon
    Daemon <--> Store
    Daemon --> Risk
    Daemon --> PSN
    Daemon --> Push
    PSN <-->|"Burner PSN OAuth"| Console
    Push <-->|"HTTPS + SSE + Push"| Mobile
    Hook -.->|"Active desk / fail-closed"| Local
```

### Design Highlights
- **Single binary (`ps-hub`)**: Zero Node.js or Python runtime dependencies. Embedded SQLite (`rusqlite` bundled), rustls TLS, and embedded PWA assets (`web/`).
- **Atomic first-wins resolution**: Decisions are resolved atomically in SQLite; approving on PlayStation immediately clears the card on your phone (and vice versa).
- **Dual-mode hook safety**:
  - `native-preserving` (Claude Code, Antigravity): when you are actively at your desk or the daemon is unreachable, exits cleanly so the agent's native prompt handles approval.
  - `delegated-gatekeeper` (Codex CLI `PreToolUse`, Gemini CLI `BeforeTool`): fails closed if the hub is unreachable or times out, and prompts locally via native dialog when at your desk.

---

## Prerequisites

- **Rust toolchain** (1.80+ recommended, `cargo` in `$PATH`)
- **macOS** (full HID idle detection, native dialogs, and `launchd` LaunchAgent) or **Linux** (portable daemon, CLI, hooks, and `systemd` user unit manifest)
- **Tailscale** (free personal plan) with `tailscale serve` enabled for private HTTPS access to the Mobile PWA and Web Push
- *(Optional)* A **free burner PSN account** friended with your primary PSN account in a 1-on-1 PlayStation group chat

---

## Step-by-Step Quickstart

### 1. Build & Install `ps-hub`

```bash
git clone https://github.com/ibnutoriq/ps-agent-hub.git
cd ps-agent-hub
cargo install --path .
```

Verify the binary is available:

```bash
ps-hub --help
```

### 2. Initialize Secure Config & Keys

```bash
ps-hub init
```

This creates `~/.config/ps-agent-hub` (`0700`) with:
- `config.json` (`0600`) — bind address (`127.0.0.1:7788`), routing mode (`auto`), language (`en` or `id`)
- `auth.json` (`0600`) — local hook Bearer token
- `vapid.json` (`0600`) — Web Push VAPID keypair
- `hub.db` (`0600`) — SQLite WAL database

*(Use `--lang id` for Indonesian prompts or `--bind 127.0.0.1:7788` to customize the bind address.)*

### 3. (Optional) Authenticate Burner PSN Account & Verify

```bash
ps-hub psn-auth --verify
```

The interactive wizard will:
1. Remind you to use a **burner PSN account** (never your primary account).
2. Prompt for the burner account's `npsso` cookie (obtained by signing into `playstation.com` in a private browser window and visiting `https://ca.account.sony.com/api/v1/ssocookie`).
3. Exchange `npsso` for PlayStation OAuth tokens and save them to `psn_token.json` (`0600`).
4. List your PlayStation group chats so you can select the 1-on-1 chat with your main PSN account.
5. With `--verify`, check live PlayStation presence and send a sanitized verification message to your console.

### 4. Expose Private HTTPS via Tailscale Serve

```bash
tailscale serve --bg http://127.0.0.1:7788
```

Note your Tailscale HTTPS URL (e.g., `https://<machine>.tail1234.ts.net`).

### 5. Install & Start the Background Service

```bash
ps-hub service install
```

- On **macOS**, installs and loads a `launchd` LaunchAgent (`~/Library/LaunchAgents/io.psagenthub.daemon.plist`).
- On **Linux**, writes a `systemd` user unit (`~/.config/systemd/user/ps-agent-hub.service`) and prints the `systemctl --user` command that enables and starts it; run that command yourself.
- You can also run the daemon in the foreground during testing with `ps-hub daemon`.

### 6. Pair Your Mobile / Desktop PWA

```bash
ps-hub pair --base-url https://<your-machine>.tail1234.ts.net
```

Scan the terminal QR code (or open the single-use pairing URL) on your **iPhone, iPad, Android phone, or desktop browser**:
- **iOS / iPadOS**: Open in Safari → Share → **Add to Home Screen** → open the installed app → enable **Push Notifications**.
- **Android**: Open in Chrome/Firefox/Edge → **Install App / Add to Home Screen** → enable **Push Notifications**.

### 7. Install Agent Hooks

```bash
ps-hub install-hooks
```

`ps-hub install-hooks` safely merges managed `ps-hub` entries into your agent config files while creating `.ps-hub.bak` backups and preserving all existing user hooks:
- Claude Code: `~/.claude/settings.json`
- Codex CLI: `~/.codex/hooks.json`
- Gemini CLI: `~/.gemini/settings.json`
- Google Antigravity: `~/.gemini/config/hooks.json`

To install for specific agents only:

```bash
ps-hub install-hooks --agents claude,codex
```

To cleanly remove only `ps-hub` entries later:

```bash
ps-hub uninstall-hooks
```

---

## PlayStation Reply Cheatsheet

When a notification pops up on your **PS5 (Game Base)** or **PS4 (Messages)**, press the PlayStation button and reply with any short command:

| Command | Aliases | Action |
| :--- | :--- | :--- |
| `y` | `ya`, `ok` | Approve oldest pending `LOW` or `MEDIUM` request |
| `y!` | `ya!` | Force-approve a `HIGH`-risk request (explicit confirmation) |
| `a` | — | Approve and grant **session-level** permission for this tool (`LOW`/`MEDIUM` only) |
| `n` | `no` | Deny oldest pending request |
| `1` – `4` | — | Select numbered option `1`–`4` for an agent question |
| `d` | — | Fetch the next sanitized detail/diff chunk on PlayStation |
| `i` | — | Handoff to phone — sends a priority Web Push alert to your mobile PWA |
| `s` | — | Show current pending queue summary |
| `2 y` | `#2 y`, `y2` | Approve specific pending request `#2` |
| `2 y!` | `#2 y!`, `y2!` | Force-approve specific `HIGH`-risk request `#2` |
| `1 n` | `#1 n`, `n1` | Deny specific pending request `#1` |
| `2 a` / `2 d` / `2 i` | `a2`, `d2`, `i2` | Session-allow, inspect detail, or handoff specific request `#2` |

### Built-In Safety Rules
- **`HIGH`-risk guard**: Destructive commands (`rm -rf`, `git push --force`, `sudo`, `DROP TABLE`, etc.) and sensitive file paths (`.env`, `~/.ssh/`, credentials) **cannot** be approved with plain `y` or `a` on PlayStation. You must explicitly reply `y!` or inspect the full diff on the mobile PWA.
- **Automatic URL & secret sanitization**: Outbound PSN messages automatically strip URL schemes (`http://`, `https://`, `wss://`, `ws://`, `ftp://`), replace dots in web TLDs and IPv4 addresses with ` [dot] ` (e.g., `example [dot] com`), mask common secrets (`[REDACTED]`), and clamp prompts to 240 characters so PlayStation never flags or blocks messages as spam.

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `ps-hub init [--lang en\|id] [--bind ADDR]` | Initialize config directory (`0700`), auth token, VAPID keys, and SQLite DB |
| `ps-hub psn-auth [--verify] [--npsso ...] [--group-id ...] [--main-online-id ...] [--bot-online-id ...]` | Configure burner PSN bot credentials, select group chat, and optionally verify live delivery |
| `ps-hub pair [--base-url URL] [--ttl-secs 600]` | Generate a single-use mobile PWA pairing link and terminal QR code |
| `ps-hub daemon` | Run the hub daemon in the foreground |
| `ps-hub service install \| uninstall \| status` | Install, remove, or inspect the OS background service (`launchd` / `systemd`) |
| `ps-hub install-hooks [--agents all\|...]` | Safely merge `ps-hub` hooks into agent configs (with `.ps-hub.bak` backups) |
| `ps-hub uninstall-hooks [--agents all\|...]` | Remove only `ps-hub` hook entries while preserving user hooks |
| `ps-hub mode auto \| ps \| ps5 \| iphone \| off` | Switch active routing mode (`ps5` is an alias for `ps`) |
| `ps-hub status` | Show config path, routing mode, PSN health, and pending count |
| `ps-hub inbox` | List pending decisions from the running daemon |
| `ps-hub approve <id> [--session]` | Approve a pending decision by short ID or UUID |
| `ps-hub deny <id> [--reason "..."]` | Deny a pending decision by short ID or UUID |
| `ps-hub local <id>` | Defer a pending decision back to the local terminal/IDE |
| `ps-hub grants [revoke <id>]` | List or revoke active session grants |
| `ps-hub hook --agent <agent> --event <event> [--safety-mode ...]` | Hook entrypoint invoked by AI agents (reads JSON from stdin) |

---

## Live Verification Runbook

Use these two end-to-end verification spikes to validate your real hardware setup (Mac/Linux host + PS5/PS4 + mobile device).

### Spike #1: Live PSN Burner Account & Presence Check

1. Ensure your **burner PSN account** and your **primary PSN account** are friends and have an existing 1-on-1 PlayStation group chat.
2. Sign in to your **PS5 or PS4** with your primary PSN account so it appears online.
3. Run:
   ```bash
   ps-hub psn-auth --verify
   ```
4. **Expected result:**
   - `psn_token.json` is saved with `0600` permissions and reports refresh token validity (~60 days).
   - Presence check reports your primary account is `ONLINE on PlayStation`.
   - Your PS5/PS4 displays the sanitized `[PS Agent Hub] Connection verified. Reply 's' when a prompt arrives.` notification.
5. Start the daemon (`ps-hub daemon` or `ps-hub service install`), verify `ps-hub status` shows PSN `healthy`, and confirm that with `0` pending decisions no background PSN polling occurs.

### Spike #2: 4-Agent Hook Safety Mode Verification

Verify how each agent behaves under its default safety mode (`native-preserving` vs `delegated-gatekeeper`):

| Agent | Hook Event | Default Safety Mode | When Desk Active / Daemon Down |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `PermissionRequest`, `PreToolUse`, `Stop` | `native-preserving` | Exits `0` silently → Claude's native terminal prompt handles approval |
| **Google Antigravity** | `PreToolUse`, `Stop` | `native-preserving` | `PreToolUse` outputs `{"decision":"ask"}` (exit `0`) → Antigravity's native UI handles approval; `Stop` exits `0` silently |
| **OpenAI Codex CLI** | `PreToolUse` | `delegated-gatekeeper` | Prompts locally when at desk; **fails closed (blocks)** if daemon is unreachable or times out |
| **Gemini CLI** | `BeforeTool` | `delegated-gatekeeper` | Prompts locally when at desk; **fails closed (exit 2)** if daemon is unreachable or times out |

Quick smoke test with the daemon stopped (verifies fail-safe behavior without touching real files):

```bash
# Native-preserving (Claude Code): should exit 0 with empty stdout
echo '{"session_id":"test","cwd":"/tmp/demo","tool_name":"Bash","tool_input":{"command":"echo hi"}}' \
  | ps-hub hook --agent claude --event PermissionRequest --safety-mode native-preserving
echo "exit=$?"

# Delegated-gatekeeper (Codex CLI): when daemon is stopped, should fail closed (decision: block)
echo '{"session_id":"test","cwd":"/tmp/demo","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/demo"}}' \
  | ps-hub hook --agent codex --event PreToolUse --safety-mode delegated-gatekeeper
echo "exit=$?"
```

Then start the daemon, switch to `ps-hub mode ps` (or `iphone`), trigger a real tool call in each agent, and verify:
- Low/medium commands approve with `y` (PlayStation) or one tap (PWA).
- High-risk commands reject plain `y` on PlayStation and require `y!`, or a second confirming tap in the PWA.
- Resolving on one device immediately clears the other.

---

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for architecture extension points (`AgentAdapter`, `PsnTransport`, `PlatformHost`), coding standards, and PR guidelines.
- See [SECURITY.md](SECURITY.md) for our threat model, file permission guarantees, and vulnerability reporting process.

## License

Licensed under the [MIT License](LICENSE).

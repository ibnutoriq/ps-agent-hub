# Security Policy

## Security Model Overview

`ps-agent-hub` is designed to run locally on the developer's workstation as a single-user daemon that mediates high-trust tool execution approvals for AI coding agents. Its security architecture relies on defense in depth:

### 1. Local-Only Binding & Private Transport
- By default, `ps-hub daemon` binds strictly to loopback (`127.0.0.1:7788`).
- Remote mobile/desktop PWA access is intended to be exposed exclusively over a private tailnet HTTPS reverse proxy (`tailscale serve --bg http://127.0.0.1:7788`), never directly to the public internet.

### 2. File System Permissions (`0700` / `0600`)
All sensitive state is stored inside `$PS_HUB_HOME` (default `~/.config/ps-agent-hub`), which is created and enforced with Unix permissions `0700`. All sensitive files are created and written with `0600` permissions:
- `auth.json` — local hook Bearer token
- `psn_token.json` — burner PSN OAuth access and refresh tokens
- `vapid.json` — Web Push VAPID private/public keypair
- `config.json` — hub configuration
- `hub.db` — SQLite database storing decisions, session grants, and hashed PWA tokens

### 3. Authentication & Isolation
- **Hook endpoints** (`/v1/hook/should-intercept`, `/v1/hook/decisions`) require a cryptographically random local hook token (`auth.json`) passed in the `X-PS-Hub-Hook-Token` header, verified before reading/parsing request bodies.
- **User & CLI endpoints** (`/v1/state`, `/v1/events`, `/v1/decisions/{id}/resolve`, `/v1/mode`, `/v1/grants`, `/v1/push/*`) require either a valid `ps_hub_session` cookie or an `Authorization: Bearer` token, also verified before request body extraction.
- **Mobile PWA pairing** uses single-use, time-limited pairing tokens (`ps-hub pair`, default TTL 600s) that exchange into `HttpOnly; SameSite=Lax` session cookies (plus `Secure` when served behind HTTPS / `X-Forwarded-Proto: https`), stored as SHA-256 hashes in SQLite.
- HTTP access is protected by loopback-only binding (`127.0.0.1:7788`), Tailscale private tailnet isolation, and single-use expiring pairing tokens. Outbound PSN API calls in `src/psn/client.rs` additionally enforce `governor` rate limiting (300 requests per 15 minutes) to prevent PSN throttling.

### 4. Risk Classification & `HIGH`-Risk Guardrails
- Incoming commands and file edits are classified into `LOW`, `MEDIUM`, or `HIGH` risk (`src/risk.rs`).
- `HIGH`-risk requests (destructive shell commands, privilege escalation, force pushes, credential/key file edits) **cannot** be approved with a casual `y` or session-grant `a` on PlayStation — they require explicit `y!` confirmation or review in the mobile PWA.
- Session grants (`a` / `--session`) are never applied to `HIGH`-risk actions.

### 5. Dual-Mode Hook Fail-Safety
- `native-preserving` hooks (Claude Code, Antigravity) exit cleanly when the user is at the desk or the daemon is offline so the agent's built-in approval UI remains authoritative.
- `delegated-gatekeeper` hooks (Codex CLI `PreToolUse`, Gemini CLI `BeforeTool`) **fail closed** (block/deny) if the daemon is unreachable or a decision expires.

### 6. Burner PSN Account Requirement
- **Never use your primary PlayStation Network account** with `ps-hub psn-auth`.
- Always use a dedicated, free burner PSN account with zero purchases or payment methods attached.
- Outbound PSN messages automatically strip URLs and domain names to prevent accidental link leakage or spam filtering.
- Inbound PSN replies are strictly filtered by `main_online_id` and `bot_online_id` so only your designated primary PSN account can issue commands, and bot messages cannot trigger self-reply loops.

## Supported Versions

Security fixes are applied to the latest release on the default branch.

| Version | Supported |
| :--- | :--- |
| `0.1.x` (latest) | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab) at:

`https://github.com/ibnutoriq/ps-agent-hub/security/advisories/new`

When reporting, please include:
- A clear description of the vulnerability and its potential impact.
- Step-by-step reproduction instructions or a minimal proof of concept.
- Affected version / commit hash and operating system.

We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with you.

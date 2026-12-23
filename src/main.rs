use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use ps_agent_hub::config::{ensure_secure_dir, resolve_home_dir, HubConfig, DEFAULT_BIND_ADDR};
use ps_agent_hub::hook_cmd;
use ps_agent_hub::hub::{load_or_create_hook_token, AuthFile, Hub, HubStateSnapshot};
use ps_agent_hub::installer::{install_hooks, parse_agent_list, uninstall_hooks, HookPaths};
use ps_agent_hub::model::{
    AgentKind, DecisionAction, DecisionRequest, HookSafetyMode, Lang, ResponseSource, RoutingMode,
    SessionGrant,
};
use ps_agent_hub::platform::default_host;
use ps_agent_hub::psn::client::RustPsnClient;
use ps_agent_hub::psn::{PsnBridge, PsnBridgeConfig, PsnPollConfig, PsnTransport};
use ps_agent_hub::push::{VapidKeys, WebPushService};
use ps_agent_hub::server::build_router;
use ps_agent_hub::store::Store;
use qrcode::render::unicode;
use qrcode::QrCode;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

const DEFAULT_PAIR_TTL_SECS: u64 = 600;
const PSN_TOKEN_FILE: &str = "psn_token.json";
const DB_FILE: &str = "hub.db";

#[derive(Debug, Parser)]
#[command(
    name = "ps-hub",
    version,
    about = "Remote approval hub for AI coding agents via PlayStation (PS5 & PS4) PSN notifications and mobile PWA"
)]
struct Cli {
    /// Override the hub state/config directory (defaults to $PS_HUB_HOME or ~/.config/ps-agent-hub)
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSafetyMode {
    #[value(name = "native-preserving", alias = "native_preserving")]
    NativePreserving,
    #[value(name = "delegated-gatekeeper", alias = "delegated_gatekeeper")]
    DelegatedGatekeeper,
}

impl From<CliSafetyMode> for HookSafetyMode {
    fn from(value: CliSafetyMode) -> Self {
        match value {
            CliSafetyMode::NativePreserving => HookSafetyMode::NativePreserving,
            CliSafetyMode::DelegatedGatekeeper => HookSafetyMode::DelegatedGatekeeper,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the background hub daemon (HTTP/SSE/PWA server + PSN bridge + expiry sweeper)
    Daemon,

    /// Execute an agent hook invocation (reads JSON payload from stdin)
    Hook {
        /// Agent name: claude, codex, gemini-cli, or antigravity
        #[arg(long, value_parser = AgentKind::from_str)]
        agent: AgentKind,

        /// Hook event name (e.g., PermissionRequest, PreToolUse, BeforeTool, Stop)
        #[arg(long)]
        event: String,

        /// Override default safety mode for this hook invocation
        #[arg(long)]
        safety_mode: Option<CliSafetyMode>,
    },

    /// Initialize secure config dir, auth token, VAPID keys, and database
    Init {
        /// Notification language: en or id
        #[arg(long, value_parser = Lang::from_str)]
        lang: Option<Lang>,

        /// Bind address for the local daemon (default: 127.0.0.1:7788)
        #[arg(long)]
        bind: Option<String>,
    },

    /// Authenticate burner PSN bot account, select group chat, and optionally verify live PSN delivery
    PsnAuth {
        /// Run live presence check and send a sanitized test message to the configured group
        #[arg(long)]
        verify: bool,

        /// Optional NPSSO cookie value (if omitted, prompts interactively)
        #[arg(long)]
        npsso: Option<String>,

        /// PlayStation group chat ID (skips interactive group prompt if provided)
        #[arg(long)]
        group_id: Option<String>,

        /// Your primary PlayStation Online ID (the account playing on PS5/PS4)
        #[arg(long)]
        main_online_id: Option<String>,

        /// Burner/bot PlayStation Online ID (filtered out to prevent self-reply loops)
        #[arg(long)]
        bot_online_id: Option<String>,
    },

    /// Generate a single-use mobile PWA pairing link and terminal QR code
    Pair {
        /// Public HTTPS base URL (e.g., https://<machine>.tail*.ts.net)
        #[arg(long)]
        base_url: Option<String>,

        /// Pairing token lifetime in seconds (default: 600)
        #[arg(long, default_value_t = DEFAULT_PAIR_TTL_SECS)]
        ttl_secs: u64,
    },

    /// Safely merge ps-hub hooks into agent configs (creates .ps-hub.bak backups)
    InstallHooks {
        /// Agents to configure: all or comma-separated (claude,codex,gemini-cli,antigravity)
        #[arg(long, default_value = "all")]
        agents: String,

        /// Override ps-hub binary path written into hook commands
        #[arg(long)]
        bin_path: Option<PathBuf>,
    },

    /// Remove only ps-hub hook entries while preserving all user hooks
    UninstallHooks {
        /// Agents to clean: all or comma-separated (claude,codex,gemini-cli,antigravity)
        #[arg(long, default_value = "all")]
        agents: String,
    },

    /// Switch active routing mode: auto, ps (or ps5), iphone, or off
    Mode {
        #[arg(value_parser = RoutingMode::from_str)]
        mode: RoutingMode,
    },

    /// List pending decisions from the running daemon
    Inbox,

    /// Approve a pending decision by short ID (e.g., 1) or UUID
    Approve {
        /// Short ID (e.g., 1) or full decision UUID
        short_id: String,

        /// Also grant session-level permission for this tool (ignored for HIGH risk)
        #[arg(long)]
        session: bool,
    },

    /// Deny a pending decision by short ID or UUID
    Deny {
        /// Short ID (e.g., 1) or full decision UUID
        short_id: String,

        /// Optional reason returned to the agent
        #[arg(long)]
        reason: Option<String>,
    },

    /// Defer a pending decision back to the local terminal/IDE
    Local {
        /// Short ID (e.g., 1) or full decision UUID
        short_id: String,
    },

    /// List or revoke active session grants
    Grants {
        #[command(subcommand)]
        action: Option<GrantsAction>,
    },

    /// Manage the background OS service (macOS launchd LaunchAgent / Linux systemd user unit)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// Print resolved config path, settings, and live daemon status (if running)
    Status,
}

#[derive(Debug, Subcommand)]
enum GrantsAction {
    /// Revoke a session grant by ID
    Revoke { id: String },
}

#[derive(Debug, Subcommand)]
enum ServiceAction {
    /// Install and load the background daemon service
    Install {
        /// Override ps-hub binary path recorded in the service manifest
        #[arg(long)]
        bin_path: Option<PathBuf>,
    },
    /// Unload and remove the background daemon service
    Uninstall,
    /// Show whether the background daemon service is installed and running
    Status,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let home = cli.home.unwrap_or_else(resolve_home_dir);

    let is_daemon = matches!(cli.command, Some(Commands::Daemon));
    init_tracing(is_daemon);

    match cli.command {
        Some(Commands::Daemon) => cmd_daemon(&home).await,
        Some(Commands::Hook {
            agent,
            event,
            safety_mode,
        }) => {
            let exit_code =
                cmd_hook(&home, agent, &event, safety_mode.map(HookSafetyMode::from)).await;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
            Ok(())
        }
        Some(Commands::Init { lang, bind }) => cmd_init(&home, lang, bind),
        Some(Commands::PsnAuth {
            verify,
            npsso,
            group_id,
            main_online_id,
            bot_online_id,
        }) => {
            cmd_psn_auth(
                &home,
                verify,
                npsso,
                group_id,
                main_online_id,
                bot_online_id,
            )
            .await
        }
        Some(Commands::Pair { base_url, ttl_secs }) => cmd_pair(&home, base_url, ttl_secs),
        Some(Commands::InstallHooks { agents, bin_path }) => cmd_install_hooks(&agents, bin_path),
        Some(Commands::UninstallHooks { agents }) => cmd_uninstall_hooks(&agents),
        Some(Commands::Mode { mode }) => cmd_mode(&home, mode).await,
        Some(Commands::Inbox) => cmd_inbox(&home).await,
        Some(Commands::Approve { short_id, session }) => {
            let action = if session {
                DecisionAction::AllowSession
            } else {
                DecisionAction::Allow
            };
            cmd_resolve(&home, &short_id, action, None).await
        }
        Some(Commands::Deny { short_id, reason }) => {
            cmd_resolve(&home, &short_id, DecisionAction::Deny, reason).await
        }
        Some(Commands::Local { short_id }) => {
            cmd_resolve(&home, &short_id, DecisionAction::DeferLocal, None).await
        }
        Some(Commands::Grants { action }) => cmd_grants(&home, action).await,
        Some(Commands::Service { action }) => cmd_service(&home, action),
        Some(Commands::Status) | None => cmd_status(&home).await,
    }
}

fn init_tracing(verbose: bool) {
    let default_filter = if verbose {
        "ps_agent_hub=info,ps_hub=info"
    } else {
        "warn"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .try_init();
}

async fn cmd_daemon(home: &Path) -> Result<()> {
    ensure_secure_dir(home)?;
    let config = HubConfig::load_or_default(home)?;
    let _ = load_or_create_hook_token(home)?;
    let store = Arc::new(Store::open(&home.join(DB_FILE))?);
    let push = Arc::new(WebPushService::new(home, Arc::clone(&store))?);
    let platform = default_host();

    let psn_bridge = build_psn_bridge(home, &config, Arc::clone(&store));
    let psn_active = psn_bridge.is_some();

    let hub = Arc::new(Hub::new(
        home.to_path_buf(),
        config.clone(),
        Arc::clone(&store),
        platform,
        psn_bridge,
        push,
    )?);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bg_handles = hub.spawn_background_tasks(shutdown_rx);

    let listener = TcpListener::bind(&config.bind_addr)
        .await
        .with_context(|| format!("failed to bind ps-hub daemon to {}", config.bind_addr))?;

    info!(
        "ps-hub daemon listening on http://{} (home={}, mode={}, lang={}, psn={})",
        config.bind_addr,
        home.display(),
        config.mode,
        config.lang,
        if psn_active { "enabled" } else { "disabled" }
    );

    let router = build_router(Arc::clone(&hub));
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal(shutdown_tx))
        .await
        .context("axum server exited with error")?;

    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        for handle in bg_handles {
            let _ = handle.await;
        }
    })
    .await;

    info!("ps-hub daemon shut down cleanly");
    Ok(())
}

fn build_psn_bridge(home: &Path, config: &HubConfig, store: Arc<Store>) -> Option<Arc<PsnBridge>> {
    if !config.psn.enabled {
        return None;
    }

    let group_id = match config
        .psn
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => id.to_string(),
        None => {
            warn!("PSN is enabled in config.json but group_id is unset; run `ps-hub psn-auth`");
            return None;
        }
    };

    let main_online_id = match config
        .psn
        .main_online_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => id.to_string(),
        None => {
            warn!(
                "PSN is enabled in config.json but main_online_id is unset; run `ps-hub psn-auth`"
            );
            return None;
        }
    };

    let token_path = home.join(PSN_TOKEN_FILE);
    if !token_path.exists() {
        warn!(
            "PSN is enabled in config.json but {} does not exist; run `ps-hub psn-auth`",
            token_path.display()
        );
        return None;
    }

    let client = match RustPsnClient::new(token_path) {
        Ok(c) => c,
        Err(err) => {
            warn!("failed to initialize RustPsnClient (running mobile-only): {err}");
            return None;
        }
    };

    if client.token_state().is_none() {
        warn!("PSN token file is missing or unreadable; run `ps-hub psn-auth`");
        return None;
    }

    let bridge_cfg = PsnBridgeConfig {
        group_id,
        main_online_id,
        bot_online_id: config.psn.bot_online_id.clone(),
        platforms: config.psn.platforms.clone(),
        lang: config.lang,
        poll: PsnPollConfig::default(),
    };

    Some(Arc::new(PsnBridge::new(
        Arc::new(client),
        store,
        bridge_cfg,
    )))
}

async fn shutdown_signal(shutdown_tx: watch::Sender<bool>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }

    let _ = shutdown_tx.send(true);
}

async fn cmd_hook(
    home: &Path,
    agent: AgentKind,
    event: &str,
    safety_override: Option<HookSafetyMode>,
) -> i32 {
    let mut stdin_raw = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_raw);

    let cfg = HubConfig::load_or_default(home).unwrap_or_default();
    let hook_token = read_existing_hook_token(home).unwrap_or_default();
    let hub_url = format!("http://{}", cfg.bind_addr);
    let platform = default_host();

    let output = hook_cmd::run_hook(
        agent,
        event,
        &stdin_raw,
        &hub_url,
        &hook_token,
        safety_override,
        platform.as_ref(),
    )
    .await;

    if let Some(stdout) = output.stdout {
        let _ = io::stdout().write_all(stdout.as_bytes());
        if !stdout.ends_with('\n') {
            let _ = io::stdout().write_all(b"\n");
        }
        let _ = io::stdout().flush();
    }
    if let Some(stderr) = output.stderr {
        let _ = io::stderr().write_all(stderr.as_bytes());
        if !stderr.ends_with('\n') {
            let _ = io::stderr().write_all(b"\n");
        }
        let _ = io::stderr().flush();
    }

    output.exit_code
}

fn read_existing_hook_token(home: &Path) -> Result<String> {
    let path = home.join("auth.json");
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read hook token at {}", path.display()))?;
    let auth: AuthFile = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    if auth.hook_token.trim().is_empty() {
        bail!("hook_token in {} is empty", path.display());
    }
    Ok(auth.hook_token)
}

fn cmd_init(home: &Path, lang: Option<Lang>, bind: Option<String>) -> Result<()> {
    ensure_secure_dir(home)?;

    let mut cfg = HubConfig::load_or_default(home)?;
    if let Some(l) = lang {
        cfg.lang = l;
    }
    if let Some(b) = bind {
        let trimmed = b.trim();
        if trimmed.is_empty() {
            bail!("--bind address cannot be empty");
        }
        cfg.bind_addr = trimmed.to_string();
    } else if cfg.bind_addr.trim().is_empty() {
        cfg.bind_addr = DEFAULT_BIND_ADDR.to_string();
    }
    cfg.save(home)?;

    let _ = load_or_create_hook_token(home)?;
    let vapid = VapidKeys::load_or_generate(home)?;
    let _ = Store::open(&home.join(DB_FILE))?;

    println!("Initialized PS Agent Hub at {}", home.display());
    println!("  config : {}", HubConfig::config_path(home).display());
    println!("  auth   : {} (0600)", home.join("auth.json").display());
    println!(
        "  vapid  : {} (0600, pub={}...)",
        VapidKeys::file_path(home).display(),
        &vapid.public_key[..vapid.public_key.len().min(16)]
    );
    println!("  db     : {} (0600)", home.join(DB_FILE).display());
    println!("  bind   : {}", cfg.bind_addr);
    println!("  mode   : {}", cfg.mode);
    println!("  lang   : {}", cfg.lang);
    println!();
    println!("Expose HTTPS privately for the mobile (iOS & Android) PWA + Web Push with Tailscale Serve:");
    println!("  tailscale serve --bg http://{}", cfg.bind_addr);
    println!();
    println!("Next steps:");
    println!("  1. (Optional) Configure PlayStation burner bot: ps-hub psn-auth --verify");
    println!("  2. Start daemon: ps-hub daemon  (or: ps-hub service install)");
    println!("  3. Pair mobile PWA: ps-hub pair --base-url https://<your-host>.ts.net");
    println!("  4. Install agent hooks: ps-hub install-hooks");

    Ok(())
}

async fn cmd_psn_auth(
    home: &Path,
    verify: bool,
    npsso_arg: Option<String>,
    group_id_arg: Option<String>,
    main_online_id_arg: Option<String>,
    bot_online_id_arg: Option<String>,
) -> Result<()> {
    ensure_secure_dir(home)?;
    let mut cfg = HubConfig::load_or_default(home)?;
    let token_path = home.join(PSN_TOKEN_FILE);

    println!("========================================================================");
    println!("  WARNING: BURNER PSN ACCOUNT REQUIRED & SONY TERMS OF SERVICE NOTICE");
    println!("========================================================================");
    println!("  ps-agent-hub uses unofficial PlayStation mobile endpoints. Automated");
    println!("  messaging may violate Sony's Terms of Service and carries account");
    println!("  suspension risk.");
    println!();
    println!("  - NEVER authenticate with your primary PSN account.");
    println!("  - Create a separate FREE burner/bot PSN account, add your main PSN");
    println!("    account as a friend, and start a 1-on-1 PlayStation group chat.");
    println!("  - Obtain the burner account's 'npsso' cookie by signing in to");
    println!("    playstation.com in a private browser window, then visiting:");
    println!("      https://ca.account.sony.com/api/v1/ssocookie");
    println!("========================================================================");
    println!();

    let client = RustPsnClient::new(token_path.clone())
        .map_err(|err| anyhow!("failed to initialize PSN client: {err}"))?;

    let existing_token = client.token_state().is_some();
    let npsso_input = match npsso_arg {
        Some(val) => Some(val),
        None => {
            let prompt = if existing_token {
                "Paste burner PSN npsso cookie (press Enter to reuse saved token): "
            } else {
                "Paste burner PSN npsso cookie: "
            };
            let line = prompt_line(prompt)?;
            if line.is_empty() && existing_token {
                None
            } else {
                Some(line)
            }
        }
    };

    if let Some(npsso) = npsso_input {
        if npsso.trim().is_empty() {
            bail!("npsso cookie cannot be empty");
        }
        println!("Exchanging npsso for PlayStation OAuth tokens...");
        let state = client
            .exchange_npsso(&npsso)
            .await
            .map_err(|err| anyhow!("PSN npsso exchange failed: {err}"))?;
        let days = state.days_until_refresh_expiry(chrono::Utc::now().timestamp());
        println!(
            "Saved PSN token to {} (0600, refresh token valid for ~{} days).",
            token_path.display(),
            days
        );
    } else {
        println!("Reusing existing PSN token at {}.", token_path.display());
    }

    // Discover PlayStation groups for easy selection
    let groups = match client.list_groups(20).await {
        Ok(list) => list,
        Err(err) => {
            warn!("Could not automatically list PSN groups: {err}");
            Vec::new()
        }
    };

    let mut selected_members: Vec<String> = Vec::new();
    let group_id = if let Some(gid) = group_id_arg {
        let trimmed = gid.trim().to_string();
        if trimmed.is_empty() {
            bail!("--group-id cannot be empty");
        }
        if let Some(found) = groups.iter().find(|g| g.group_id == trimmed) {
            selected_members = found.member_online_ids.clone();
        }
        trimmed
    } else if !groups.is_empty() {
        println!();
        println!("Discovered PlayStation chat groups:");
        for (idx, g) in groups.iter().enumerate() {
            let name = g.group_name.as_deref().unwrap_or("(unnamed)");
            let members = if g.member_online_ids.is_empty() {
                "unknown members".to_string()
            } else {
                g.member_online_ids.join(", ")
            };
            println!("  [{}] {} — {} ({})", idx + 1, g.group_id, name, members);
        }
        let default_hint = cfg.psn.group_id.as_deref().unwrap_or(&groups[0].group_id);
        let choice = prompt_line(&format!(
            "Select group number or paste group_id [{}]: ",
            default_hint
        ))?;
        if choice.is_empty() {
            if let Some(found) = groups.iter().find(|g| g.group_id == default_hint) {
                selected_members = found.member_online_ids.clone();
            }
            default_hint.to_string()
        } else if let Ok(num) = choice.parse::<usize>() {
            if num >= 1 && num <= groups.len() {
                selected_members = groups[num - 1].member_online_ids.clone();
                groups[num - 1].group_id.clone()
            } else {
                bail!("group selection {num} out of range (1..={})", groups.len());
            }
        } else {
            choice
        }
    } else {
        let default_gid = cfg.psn.group_id.as_deref().unwrap_or("");
        let prompt = if default_gid.is_empty() {
            "Enter PlayStation group_id: ".to_string()
        } else {
            format!("Enter PlayStation group_id [{default_gid}]: ")
        };
        let input = prompt_line(&prompt)?;
        let resolved = if input.is_empty() {
            default_gid.to_string()
        } else {
            input
        };
        if resolved.is_empty() {
            bail!("group_id is required");
        }
        resolved
    };

    let main_online_id = if let Some(id) = main_online_id_arg {
        id.trim().to_string()
    } else {
        let suggested = cfg
            .psn
            .main_online_id
            .as_deref()
            .or_else(|| selected_members.first().map(String::as_str))
            .unwrap_or("");
        let prompt = if suggested.is_empty() {
            "Your MAIN PlayStation Online ID (the account playing on PS5/PS4): ".to_string()
        } else {
            format!("Your MAIN PlayStation Online ID [{suggested}]: ")
        };
        let input = prompt_line(&prompt)?;
        if input.is_empty() {
            suggested.to_string()
        } else {
            input
        }
    };
    if main_online_id.is_empty() {
        bail!("main_online_id is required");
    }

    let bot_online_id = if let Some(id) = bot_online_id_arg {
        let trimmed = id.trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    } else {
        let suggested = cfg
            .psn
            .bot_online_id
            .as_deref()
            .or_else(|| {
                selected_members
                    .iter()
                    .find(|m| !m.eq_ignore_ascii_case(&main_online_id))
                    .map(String::as_str)
            })
            .unwrap_or("");
        let prompt = if suggested.is_empty() {
            "Burner/BOT PlayStation Online ID (optional, prevents self-reply loops): ".to_string()
        } else {
            format!("Burner/BOT PlayStation Online ID [{suggested}]: ")
        };
        let input = prompt_line(&prompt)?;
        let val = if input.is_empty() {
            suggested.to_string()
        } else {
            input
        };
        (!val.is_empty()).then_some(val)
    };

    cfg.psn.enabled = true;
    cfg.psn.group_id = Some(group_id.clone());
    cfg.psn.main_online_id = Some(main_online_id.clone());
    cfg.psn.bot_online_id = bot_online_id.clone();
    cfg.save(home)?;

    println!();
    println!(
        "Updated PSN configuration in {}:",
        HubConfig::config_path(home).display()
    );
    println!("  group_id       : {group_id}");
    println!("  main_online_id : {main_online_id}");
    println!(
        "  bot_online_id  : {}",
        bot_online_id.as_deref().unwrap_or("(unset)")
    );
    println!("  platforms      : {}", cfg.psn.platforms.join(", "));

    if verify {
        println!();
        println!("Running live PSN verification (--verify)...");
        let online = client
            .is_user_online_on_playstation(&main_online_id, &cfg.psn.platforms)
            .await
            .map_err(|err| anyhow!("live PSN presence check failed: {err}"))?;
        println!(
            "  Presence check : {} is currently {}",
            main_online_id,
            if online {
                "ONLINE on PlayStation"
            } else {
                "OFFLINE (or not on PS5/PS4)"
            }
        );

        let verify_msg = "[PS Agent Hub] Connection verified. Reply 's' when a prompt arrives.";
        client
            .send_group_message(&group_id, verify_msg)
            .await
            .map_err(|err| anyhow!("live PSN test message failed: {err}"))?;
        println!("  Test message   : sent to group {group_id}");
    }

    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn cmd_pair(home: &Path, base_url_arg: Option<String>, ttl_secs: u64) -> Result<()> {
    ensure_secure_dir(home)?;
    let mut cfg = HubConfig::load_or_default(home)?;
    let store = Store::open(&home.join(DB_FILE))?;

    let base_url = match base_url_arg {
        Some(raw) => {
            let trimmed = raw.trim().trim_end_matches('/').to_string();
            if trimmed.is_empty() {
                bail!("--base-url cannot be empty");
            }
            cfg.public_url = Some(trimmed.clone());
            cfg.save(home)?;
            trimmed
        }
        None => cfg
            .public_url
            .clone()
            .map(|u| u.trim_end_matches('/').to_string())
            .unwrap_or_else(|| format!("http://{}", cfg.bind_addr)),
    };

    let ttl_ms = (ttl_secs.max(30) as i64).saturating_mul(1000);
    let token = store.create_pairing_token(ttl_ms)?;
    let pair_url = format!("{base_url}/?code={token}");

    let qr = QrCode::new(pair_url.as_bytes()).context("failed to encode pairing QR code")?;
    let rendered = qr
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();

    println!("{rendered}");
    println!(
        "Pairing URL (single-use, expires in {}s):",
        ttl_secs.max(30)
    );
    println!("  {pair_url}");
    if base_url.starts_with("http://") {
        println!();
        println!(
            "Tip: For the mobile (iOS & Android) PWA & Web Push, pass your HTTPS Tailscale Serve URL:"
        );
        println!("  ps-hub pair --base-url https://<your-machine>.tail*.ts.net");
    }

    Ok(())
}

fn cmd_install_hooks(agents_spec: &str, bin_path_override: Option<PathBuf>) -> Result<()> {
    let agents = parse_agent_list(agents_spec)?;
    let bin_path = match bin_path_override {
        Some(p) => p,
        None => std::env::current_exe().context("failed to resolve current ps-hub binary path")?,
    };
    let paths = HookPaths::default_user_paths()?;
    let outcomes = install_hooks(&paths, &agents, &bin_path)?;

    for o in outcomes {
        let status = if o.changed { "updated" } else { "unchanged" };
        match o.backup_path {
            Some(bak) => println!(
                "[{:>11}] {} ({}) — backup: {}",
                o.agent,
                o.path.display(),
                status,
                bak.display()
            ),
            None => println!("[{:>11}] {} ({})", o.agent, o.path.display(), status),
        }
    }
    Ok(())
}

fn cmd_uninstall_hooks(agents_spec: &str) -> Result<()> {
    let agents = parse_agent_list(agents_spec)?;
    let paths = HookPaths::default_user_paths()?;
    let outcomes = uninstall_hooks(&paths, &agents)?;

    for o in outcomes {
        let status = if o.changed {
            "removed ps-hub entries"
        } else {
            "no ps-hub entries found"
        };
        match o.backup_path {
            Some(bak) => println!(
                "[{:>11}] {} ({}) — backup: {}",
                o.agent,
                o.path.display(),
                status,
                bak.display()
            ),
            None => println!("[{:>11}] {} ({})", o.agent, o.path.display(), status),
        }
    }
    Ok(())
}

struct DaemonClient {
    base_url: String,
    bearer_token: String,
    http: reqwest::Client,
}

impl DaemonClient {
    fn from_home(home: &Path) -> Result<Self> {
        let cfg = HubConfig::load_or_default(home)?;
        let bearer_token = read_existing_hook_token(home).with_context(|| {
            format!(
                "missing hook token in {} — run `ps-hub init` or start `ps-hub daemon` first",
                home.display()
            )
        })?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .context("failed to build HTTP client")?;
        Ok(Self {
            base_url: format!("http://{}", cfg.bind_addr),
            bearer_token,
            http,
        })
    }

    async fn get_state(&self) -> Result<HubStateSnapshot> {
        let url = format!("{}/v1/state", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.bearer_token)
            .send()
            .await
            .with_context(|| format!("could not reach ps-hub daemon at {}", self.base_url))?;
        check_status(resp, "GET /v1/state")
            .await?
            .json::<HubStateSnapshot>()
            .await
            .context("failed to decode /v1/state JSON")
    }

    async fn set_mode(&self, mode: RoutingMode) -> Result<()> {
        let url = format!("{}/v1/mode", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.bearer_token)
            .json(&json!({ "mode": mode }))
            .send()
            .await
            .with_context(|| format!("could not reach ps-hub daemon at {}", self.base_url))?;
        let _ = check_status(resp, "POST /v1/mode").await?;
        Ok(())
    }

    async fn resolve_decision(
        &self,
        id: &str,
        action: DecisionAction,
        text: Option<String>,
    ) -> Result<Value> {
        let url = format!("{}/v1/decisions/{id}/resolve", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.bearer_token)
            .json(&json!({
                "action": action,
                "text": text,
                "source": ResponseSource::MacCli,
            }))
            .send()
            .await
            .with_context(|| format!("could not reach ps-hub daemon at {}", self.base_url))?;
        check_status(resp, "POST /v1/decisions/{id}/resolve")
            .await?
            .json::<Value>()
            .await
            .context("failed to decode resolve response")
    }

    async fn list_grants(&self) -> Result<Vec<SessionGrant>> {
        #[derive(Deserialize)]
        struct GrantsResp {
            grants: Vec<SessionGrant>,
        }
        let url = format!("{}/v1/grants", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.bearer_token)
            .send()
            .await
            .with_context(|| format!("could not reach ps-hub daemon at {}", self.base_url))?;
        let body: GrantsResp = check_status(resp, "GET /v1/grants")
            .await?
            .json()
            .await
            .context("failed to decode /v1/grants JSON")?;
        Ok(body.grants)
    }

    async fn revoke_grant(&self, id: &str) -> Result<()> {
        let url = format!("{}/v1/grants/{id}", self.base_url);
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&self.bearer_token)
            .send()
            .await
            .with_context(|| format!("could not reach ps-hub daemon at {}", self.base_url))?;
        let _ = check_status(resp, "DELETE /v1/grants/{id}").await?;
        Ok(())
    }
}

async fn check_status(resp: reqwest::Response, label: &str) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    bail!(
        "{label} failed with HTTP {}: {}",
        status.as_u16(),
        body.trim()
    )
}

async fn cmd_mode(home: &Path, mode: RoutingMode) -> Result<()> {
    match DaemonClient::from_home(home) {
        Ok(client) => match client.set_mode(mode).await {
            Ok(()) => {
                println!("Routing mode set to '{mode}' (live daemon updated).");
                return Ok(());
            }
            Err(err) => {
                // Fall back to updating config.json directly if daemon is offline.
                let mut cfg = HubConfig::load_or_default(home)?;
                cfg.mode = mode;
                cfg.save(home)?;
                println!(
                    "Routing mode saved as '{mode}' in config.json (daemon unreachable: {err})."
                );
                return Ok(());
            }
        },
        Err(_) => {
            let mut cfg = HubConfig::load_or_default(home)?;
            cfg.mode = mode;
            cfg.save(home)?;
            println!("Routing mode saved as '{mode}' in config.json.");
        }
    }
    Ok(())
}

async fn cmd_inbox(home: &Path) -> Result<()> {
    let client = DaemonClient::from_home(home)?;
    let state = client.get_state().await?;

    println!(
        "mode={}  idle={}s/{}s  psn={:?}  pending={}",
        state.mode,
        state.idle_seconds,
        state.idle_threshold_secs,
        state.psn_health,
        state.pending.len()
    );

    if state.pending.is_empty() {
        println!("(no pending decisions)");
        return Ok(());
    }

    for req in &state.pending {
        println!(
            "  #{:<3} [{:<4}] {:<11} · {} — {} (id={})",
            req.short_id,
            req.risk.short_label(),
            req.agent.display_name(),
            req.project_name,
            req.summary,
            req.id
        );
    }

    Ok(())
}

fn find_pending_target<'a>(
    pending: &'a [DecisionRequest],
    selector: &str,
) -> Result<&'a DecisionRequest> {
    let trimmed = selector.trim();
    let numeric_str = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if let Ok(short_id) = numeric_str.parse::<u32>() {
        return pending
            .iter()
            .find(|r| r.short_id == short_id)
            .ok_or_else(|| anyhow!("no pending decision found with short_id #{short_id}"));
    }

    if let Some(exact) = pending.iter().find(|r| r.id == trimmed) {
        return Ok(exact);
    }

    let prefix_matches: Vec<&DecisionRequest> = pending
        .iter()
        .filter(|r| r.id.starts_with(trimmed))
        .collect();
    match prefix_matches.len() {
        1 => Ok(prefix_matches[0]),
        0 => bail!("no pending decision matching '{trimmed}'"),
        _ => bail!("ambiguous decision ID prefix '{trimmed}'"),
    }
}

async fn cmd_resolve(
    home: &Path,
    selector: &str,
    action: DecisionAction,
    reason: Option<String>,
) -> Result<()> {
    let client = DaemonClient::from_home(home)?;
    let state = client.get_state().await?;
    let target = find_pending_target(&state.pending, selector)?;
    let id = target.id.clone();
    let short_id = target.short_id;

    let result = client.resolve_decision(&id, action, reason).await?;
    let effective_action = result
        .get("response")
        .and_then(|r| r.get("action"))
        .and_then(Value::as_str)
        .unwrap_or("resolved");
    println!("Resolved #{short_id} ({id}) -> {effective_action}");
    Ok(())
}

async fn cmd_grants(home: &Path, action: Option<GrantsAction>) -> Result<()> {
    let client = DaemonClient::from_home(home)?;
    match action {
        None => {
            let grants = client.list_grants().await?;
            if grants.is_empty() {
                println!("(no active session grants)");
                return Ok(());
            }
            for g in grants {
                println!(
                    "  {}  {:<11}  session={}  tool={}  scope={}",
                    g.id,
                    g.agent,
                    g.session_id,
                    g.tool_name,
                    g.scope_pattern.as_deref().unwrap_or("*")
                );
            }
            Ok(())
        }
        Some(GrantsAction::Revoke { id }) => {
            client.revoke_grant(&id).await?;
            println!("Revoked session grant {id}");
            Ok(())
        }
    }
}

fn cmd_service(home: &Path, action: ServiceAction) -> Result<()> {
    let platform = default_host();

    #[cfg(target_os = "macos")]
    {
        let user_home =
            dirs::home_dir().ok_or_else(|| anyhow!("unable to determine user home directory"))?;
        let plist_path = user_home.join("Library").join("LaunchAgents").join(format!(
            "{}.plist",
            ps_agent_hub::platform::macos::LAUNCHD_LABEL
        ));
        let label = ps_agent_hub::platform::macos::LAUNCHD_LABEL;
        let domain = macos_gui_domain();

        match action {
            ServiceAction::Install { bin_path } => {
                ensure_secure_dir(home)?;
                ensure_secure_dir(&home.join("logs"))?;
                let resolved_bin = match bin_path {
                    Some(p) => p,
                    None => std::env::current_exe()
                        .context("failed to resolve current ps-hub binary path")?,
                };
                if let Some(parent) = plist_path.parent() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("failed to create LaunchAgents dir {}", parent.display())
                    })?;
                }
                let manifest = platform.render_service_manifest(&resolved_bin, home);
                fs::write(&plist_path, manifest)
                    .with_context(|| format!("failed to write {}", plist_path.display()))?;

                // Unload existing instance if any, then bootstrap
                let _ = Command::new("launchctl")
                    .args(["bootout", &domain, &plist_path.to_string_lossy()])
                    .output();

                let boot = Command::new("launchctl")
                    .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
                    .output()
                    .context("failed to execute launchctl bootstrap")?;
                if !boot.status.success() {
                    let fallback = Command::new("launchctl")
                        .args(["load", "-w", &plist_path.to_string_lossy()])
                        .output()
                        .context("failed to execute launchctl load -w")?;
                    if !fallback.status.success() {
                        let stderr = String::from_utf8_lossy(&boot.stderr);
                        let fb_err = String::from_utf8_lossy(&fallback.stderr);
                        bail!(
                            "launchctl bootstrap failed ({}) and load -w failed ({})",
                            stderr.trim(),
                            fb_err.trim()
                        );
                    }
                }

                println!(
                    "Installed and loaded launchd agent: {}",
                    plist_path.display()
                );
                Ok(())
            }
            ServiceAction::Uninstall => {
                if plist_path.exists() {
                    let _ = Command::new("launchctl")
                        .args(["bootout", &domain, &plist_path.to_string_lossy()])
                        .output();
                    let _ = Command::new("launchctl")
                        .args(["unload", "-w", &plist_path.to_string_lossy()])
                        .output();
                    fs::remove_file(&plist_path)
                        .with_context(|| format!("failed to remove {}", plist_path.display()))?;
                    println!(
                        "Unloaded and removed launchd agent: {}",
                        plist_path.display()
                    );
                } else {
                    println!("launchd agent not installed ({}).", plist_path.display());
                }
                Ok(())
            }
            ServiceAction::Status => {
                let installed = plist_path.exists();
                println!(
                    "plist     : {} ({})",
                    plist_path.display(),
                    if installed {
                        "installed"
                    } else {
                        "not installed"
                    }
                );
                let service_target = format!("{domain}/{label}");
                let out = Command::new("launchctl")
                    .args(["print", &service_target])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        let stdout = String::from_utf8_lossy(&o.stdout);
                        let state_line = stdout
                            .lines()
                            .find(|l| l.trim_start().starts_with("state ="))
                            .map(str::trim)
                            .unwrap_or("loaded");
                        println!("launchd   : active ({state_line})");
                    }
                    _ => {
                        let list_out = Command::new("launchctl").args(["list", label]).output();
                        match list_out {
                            Ok(o) if o.status.success() => println!("launchd   : loaded"),
                            _ => println!("launchd   : not running"),
                        }
                    }
                }
                Ok(())
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let user_home =
            dirs::home_dir().ok_or_else(|| anyhow!("unable to determine user home directory"))?;
        let unit_path = user_home
            .join(".config")
            .join("systemd")
            .join("user")
            .join("ps-agent-hub.service");

        match action {
            ServiceAction::Install { bin_path } => {
                ensure_secure_dir(home)?;
                let resolved_bin = match bin_path {
                    Some(p) => p,
                    None => std::env::current_exe()
                        .context("failed to resolve current ps-hub binary path")?,
                };
                if let Some(parent) = unit_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let manifest = platform.render_service_manifest(&resolved_bin, home);
                fs::write(&unit_path, manifest)?;
                println!("Wrote systemd user unit: {}", unit_path.display());
                println!("Enable and start with:");
                println!("  systemctl --user daemon-reload && systemctl --user enable --now ps-agent-hub.service");
                Ok(())
            }
            ServiceAction::Uninstall => {
                if unit_path.exists() {
                    fs::remove_file(&unit_path)?;
                    println!("Removed systemd user unit: {}", unit_path.display());
                } else {
                    println!("systemd user unit not installed ({}).", unit_path.display());
                }
                Ok(())
            }
            ServiceAction::Status => {
                println!(
                    "unit: {} ({})",
                    unit_path.display(),
                    if unit_path.exists() {
                        "installed"
                    } else {
                        "not installed"
                    }
                );
                Ok(())
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_gui_domain() -> String {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".to_string());
    format!("gui/{uid}")
}

async fn cmd_status(home: &Path) -> Result<()> {
    let cfg = HubConfig::load_or_default(home)?;
    println!(
        "ps-hub home={} bind={} mode={} lang={} psn_enabled={}",
        home.display(),
        cfg.bind_addr,
        cfg.mode,
        cfg.lang,
        cfg.psn.enabled
    );

    if let Ok(client) = DaemonClient::from_home(home) {
        if let Ok(state) = client.get_state().await {
            println!(
                "daemon=running pending={} grants={} psn_health={:?} idle={}s",
                state.pending.len(),
                state.grants.len(),
                state.psn_health,
                state.idle_seconds
            );
            return Ok(());
        }
    }
    println!("daemon=stopped");
    Ok(())
}

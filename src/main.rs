use anyhow::Result;
use clap::{Parser, Subcommand};
use ps5_agent_hub::config::{resolve_home_dir, HubConfig};

#[derive(Debug, Parser)]
#[command(
    name = "ps5-hub",
    version,
    about = "Remote approval hub for AI coding agents via PS5 PSN notifications and mobile PWA"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print the resolved configuration path and current settings
    Status,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let home = resolve_home_dir();
    match cli.command {
        Some(Commands::Status) | None => {
            let cfg = HubConfig::load_or_default(&home)?;
            println!(
                "ps5-hub home={} bind={} mode={} lang={}",
                home.display(),
                cfg.bind_addr,
                cfg.mode,
                cfg.lang
            );
        }
    }
    Ok(())
}

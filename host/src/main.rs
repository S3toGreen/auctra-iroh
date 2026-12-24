use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use auctra_iroh::{ClientConfig, PairArgs, run_pair};
use auctra_iroh_host::{HostArgs, resolve_services_secret, run_client, run_host};

/// Reads a secret from the environment first: unlike argv, `/proc/<pid>/environ` is not readable by
/// other users.
fn env_or_arg(name: &str, arg: Option<String>) -> Option<String> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Some(value.trim().to_string()),
        _ => arg,
    }
}

#[derive(Parser)]
#[command(
    name = "auctra-iroh",
    version,
    about = "AuctraFlow iroh ingress sidecar"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the Master-side host: authorize peers, relay bytes toward the loopback Kestrel port.
    Host {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        control_listen: SocketAddr,
        /// 64-hex control/preamble secret. Prefer AUCTRAFLOW_SIDECAR_SECRET: an argument is
        /// world-readable in the process table on Linux.
        #[arg(long)]
        sidecar_secret: Option<String>,
        #[arg(long, value_delimiter = ',')]
        relays: Vec<String>,
        /// iroh-services project API secret (defaults to IROH_SERVICES_API_SECRET).
        #[arg(long)]
        iroh_services_secret: Option<String>,
        /// Dial through the relay only: no direct IP path is used or advertised.
        #[arg(long)]
        relay_only: bool,
    },
    /// Run the device-side client: expose a loopback TCP port onto the Master endpoint.
    Client {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        target_node: String,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long, value_delimiter = ',')]
        relays: Vec<String>,
        /// `ip:port` addresses to dial directly (LAN or same host), skipping relay/DNS discovery.
        #[arg(long, value_delimiter = ',')]
        direct: Vec<String>,
        /// iroh-services project API secret (defaults to IROH_SERVICES_API_SECRET).
        #[arg(long)]
        iroh_services_secret: Option<String>,
        /// AUCTRA2 secret (64 hex chars) the loopback listener demands before relaying. Prefer
        /// AUCTRAFLOW_LOCAL_SECRET; without any, the loopback port is an open local relay.
        #[arg(long)]
        local_secret: Option<String>,
        /// Dial through the relay only: no direct IP path is used.
        #[arg(long)]
        relay_only: bool,
    },
    /// Redeem a pairing URI against a Master's one-time window.
    Pair {
        #[arg(long)]
        data_dir: PathBuf,
        /// Invitation URI. Prefer AUCTRAFLOW_PAIR_URI so the single-use code is not visible in
        /// the process table.
        #[arg(long)]
        uri: Option<String>,
        /// Pairing code (prefer AUCTRAFLOW_PAIR_CODE).
        #[arg(long)]
        code: Option<String>,
        #[arg(long, value_delimiter = ',')]
        relays: Vec<String>,
        /// iroh-services project API secret (defaults to IROH_SERVICES_API_SECRET).
        #[arg(long)]
        iroh_services_secret: Option<String>,
        /// Pair through the relay only: no direct IP path is used.
        #[arg(long)]
        relay_only: bool,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Host {
            data_dir,
            target,
            control_listen,
            sidecar_secret,
            relays,
            iroh_services_secret,
            relay_only,
        } => {
            let secret = env_or_arg("AUCTRAFLOW_SIDECAR_SECRET", sidecar_secret);
            match secret {
                Some(sidecar_secret) => run_host(HostArgs {
                    data_dir,
                    target,
                    control_listen,
                    sidecar_secret,
                    relays,
                    services_secret: iroh_services_secret,
                    relay_only,
                })
                .await
                .map(|_| 0),
                None => Err(anyhow::anyhow!(
                    "missing sidecar secret: set AUCTRAFLOW_SIDECAR_SECRET (preferred) or --sidecar-secret"
                )),
            }
        }
        Command::Client {
            data_dir,
            target_node,
            listen,
            relays,
            direct,
            iroh_services_secret,
            local_secret,
            relay_only,
        } => run_client(ClientConfig {
            data_dir,
            target_node,
            listen,
            relays,
            direct,
            services_secret: resolve_services_secret(iroh_services_secret.as_deref()),
            local_secret: env_or_arg("AUCTRAFLOW_LOCAL_SECRET", local_secret),
            relay_only,
        })
        .await
        .map(|_| 0),
        Command::Pair {
            data_dir,
            uri,
            code,
            relays,
            iroh_services_secret,
            relay_only,
        } => {
            let uri = env_or_arg("AUCTRAFLOW_PAIR_URI", uri);
            let code = env_or_arg("AUCTRAFLOW_PAIR_CODE", code);
            match uri {
                Some(uri) => {
                    run_pair(PairArgs {
                        data_dir,
                        uri,
                        code,
                        relays,
                        services_secret: resolve_services_secret(iroh_services_secret.as_deref()),
                        relay_only,
                    })
                    .await
                }
                None => Err(anyhow::anyhow!(
                    "missing invitation: set AUCTRAFLOW_PAIR_URI (preferred) or --uri"
                )),
            }
        }
    };

    match result {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("auctra-iroh: {err:#}");
            std::process::exit(1);
        }
    }
}

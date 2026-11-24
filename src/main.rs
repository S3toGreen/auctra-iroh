use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use auctra_iroh::{ClientArgs, HostArgs, PairArgs, run_client, run_host, run_pair};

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
        #[arg(long)]
        sidecar_secret: String,
        #[arg(long, value_delimiter = ',')]
        relays: Vec<String>,
        /// iroh-services project API secret (defaults to IROH_SERVICES_API_SECRET).
        #[arg(long)]
        iroh_services_secret: Option<String>,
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
        /// iroh-services project API secret (defaults to IROH_SERVICES_API_SECRET).
        #[arg(long)]
        iroh_services_secret: Option<String>,
    },
    /// Redeem a pairing URI against a Master's one-time window.
    Pair {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        uri: String,
        #[arg(long)]
        code: Option<String>,
        #[arg(long, value_delimiter = ',')]
        relays: Vec<String>,
        /// iroh-services project API secret (defaults to IROH_SERVICES_API_SECRET).
        #[arg(long)]
        iroh_services_secret: Option<String>,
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
        } => run_host(HostArgs {
            data_dir,
            target,
            control_listen,
            sidecar_secret,
            relays,
            services_secret: iroh_services_secret,
        })
        .await
        .map(|_| 0),
        Command::Client {
            data_dir,
            target_node,
            listen,
            relays,
            iroh_services_secret,
        } => run_client(ClientArgs {
            data_dir,
            target_node,
            listen,
            relays,
            services_secret: iroh_services_secret,
        })
        .await
        .map(|_| 0),
        Command::Pair {
            data_dir,
            uri,
            code,
            relays,
            iroh_services_secret,
        } => {
            run_pair(PairArgs {
                data_dir,
                uri,
                code,
                relays,
                services_secret: iroh_services_secret,
            })
            .await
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

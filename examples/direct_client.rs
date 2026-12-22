//! Start a direct-stream client session (no local TCP listener) and open one QUIC
//! bidirectional stream toward Master Port A.
//!
//! This example is compile-checked. Running it requires a reachable Master/host
//! and a previously paired client data directory:
//!   AUCTRA_IROH_TARGET_NODE='<master-node-id>' \
//!   AUCTRA_IROH_RELAYS='https://relay.example.com/' \
//!   cargo run --example direct_client

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};

use auctra_iroh::{ClientConfig, ClientSession};

#[tokio::main]
async fn main() -> Result<()> {
    let target_node =
        std::env::var("AUCTRA_IROH_TARGET_NODE").context("set AUCTRA_IROH_TARGET_NODE")?;
    let data_dir = PathBuf::from(
        std::env::var("AUCTRA_IROH_DATA_DIR").unwrap_or_else(|_| ".auctra-iroh".into()),
    );
    let relays: Vec<String> = std::env::var("AUCTRA_IROH_RELAYS")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let direct: Vec<String> = std::env::var("AUCTRA_IROH_DIRECT")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let session = ClientSession::start_direct(ClientConfig {
        data_dir,
        target_node,
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        relays,
        direct,
        services_secret: None,
        local_secret: None,
        relay_only: false,
    })
    .await?;

    println!("client_node_id={}", session.node_id);
    let (mut send, mut recv) = session.open_bi().await?;

    // Replace this with the AuctraFlow application protocol you are using.
    send.write_all(b"PING\n").await?;
    send.finish()?;
    let mut reply = [0u8; 128];
    let read = recv.read(&mut reply).await?.unwrap_or(0);
    println!("reply={}", String::from_utf8_lossy(&reply[..read]));

    session.shutdown().await;
    Ok(())
}

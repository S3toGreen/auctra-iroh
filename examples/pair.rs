//! Redeem a `pair://` invitation and print the reconnect material.
//!
//! Run with:
//!   AUCTRA_IROH_PAIR_URI='pair://...' AUCTRA_IROH_DATA_DIR=.auctra-iroh cargo run --example pair
//!
//! The pairing code is sensitive; do not paste real invitations into logs or tickets.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let uri = std::env::var("AUCTRA_IROH_PAIR_URI").context("set AUCTRA_IROH_PAIR_URI")?;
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

    let outcome = auctra_iroh::pair::redeem_with_policy(
        &uri,
        None,
        &relays,
        &data_dir,
        Duration::from_secs(30),
        None,
        false,
    )
    .await?;

    println!("master_id={}", outcome.master_id);
    for relay in &outcome.relays {
        println!("relay={relay}");
    }
    for direct in &outcome.direct {
        println!("direct={direct}");
    }
    println!("data_dir={}", data_dir.display());
    println!("persist master_id, relays, and direct with 0600 permissions for reconnect");
    Ok(())
}

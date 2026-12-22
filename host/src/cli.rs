//! Client subcommand loop used by the standalone sidecar CLI.

use anyhow::Result;

use auctra_iroh::{ClientConfig, ClientEvent, ClientSession, log};

pub async fn run_client(config: ClientConfig) -> Result<()> {
    let mut session = ClientSession::start(config).await?;

    log::raw(&format!(
        "CLIENT:READY port={} node={}",
        session.port, session.node_id
    ));

    loop {
        tokio::select! {
            event = session.next_event() => match event {
                Some(ClientEvent::Connected(id)) => log::line(&format!("client connected to {id}")),
                Some(ClientEvent::Disconnected(reason)) => {
                    log::line(&format!("client disconnected: {reason}"));
                }
                Some(ClientEvent::Revoked) => {
                    // Terminal state: the ControlApp must stop reconnecting and tell the operator to re-pair.
                    log::raw("CLIENT:REVOKED");
                    break;
                }
                Some(ClientEvent::Log(line)) => log::line(&line),
                None => break,
            },
            _ = tokio::signal::ctrl_c() => {
                log::line("ctrl-c received, shutting down");
                break;
            }
        }
    }

    session.shutdown().await;
    Ok(())
}

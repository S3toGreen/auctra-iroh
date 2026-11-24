//! Client mode: keeps one resilient QUIC connection and relays a loopback TCP listener onto it.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use iroh::endpoint::{ApplicationClose, Connection, ConnectionError};
use iroh::{Endpoint, EndpointId, SecretKey};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::keys::load_or_generate_key;
use crate::net;
use crate::proto::ALPN_RPC;
use crate::relay;

const CONNECT_WAIT: Duration = Duration::from_secs(10);
/// Application close code the host uses after an operator revokes this device.
const CLOSE_REVOKED: u32 = 0x52;

pub struct ClientArgs {
    pub data_dir: PathBuf,
    pub target_node: String,
    pub listen: SocketAddr,
    pub relays: Vec<String>,
    pub services_secret: Option<String>,
}

fn log(message: &str) {
    println!("[iroh] {message}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

pub async fn run_client(args: ClientArgs) -> Result<()> {
    let target: EndpointId = EndpointId::from_z32(args.target_node.trim())
        .map_err(|err| anyhow::anyhow!("invalid --target-node: {err}"))?;
    let dir = args.data_dir.clone();
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating data dir {}", dir.display()))?;
    let key: SecretKey = load_or_generate_key(&dir, "client.key")?;
    let relays = net::parse_relays(&args.relays)?;
    let services = net::services_secret(args.services_secret.as_deref());
    let endpoint =
        net::build_endpoint(key, vec![ALPN_RPC.to_vec()], &relays, services.as_deref()).await?;
    let local_id = endpoint.id();
    let remote = net::endpoint_addr(target, &relays);

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding {}", args.listen))?;
    let bound = listener.local_addr()?;

    let (tx, rx) = watch::channel::<Option<Connection>>(None);
    let mut supervisor = tokio::spawn(supervise(endpoint.clone(), remote, tx));

    println!(
        "CLIENT:READY port={} node={}",
        bound.port(),
        local_id.to_z32()
    );
    use std::io::Write;
    let _ = std::io::stdout().flush();

    let accept = async {
        loop {
            let (socket, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    log(&format!("local accept failed: {err}"));
                    continue;
                }
            };
            let rx = rx.clone();
            tokio::spawn(async move {
                match wait_for_connection(rx).await {
                    Some(conn) => match conn.open_bi().await {
                        Ok((send, recv)) => {
                            let token = CancellationToken::new();
                            if let Err(err) =
                                relay::relay_tcp(send, recv, socket, None, &token).await
                            {
                                log(&format!("local {peer} stream ended: {err:#}"));
                            }
                        }
                        Err(err) => log(&format!("opening stream for {peer} failed: {err:#}")),
                    },
                    None => log(&format!(
                        "closing local {peer}: no sidecar connection within {CONNECT_WAIT:?}"
                    )),
                }
            });
        }
    };

    let mut revoked = false;
    tokio::select! {
        _ = accept => {}
        _ = &mut supervisor => revoked = true,
        _ = tokio::signal::ctrl_c() => log("ctrl-c received, shutting down"),
    }

    endpoint.close().await;
    if revoked {
        // Terminal state: the ControlApp must stop reconnecting and tell the operator to re-pair.
        println!("CLIENT:REVOKED");
        let _ = std::io::stdout().flush();
        return Ok(());
    }
    Ok(())
}

fn is_revoked(reason: &ConnectionError) -> bool {
    matches!(
        reason,
        ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. })
            if error_code.into_inner() == CLOSE_REVOKED as u64
    )
}

async fn wait_for_connection(mut rx: watch::Receiver<Option<Connection>>) -> Option<Connection> {
    let wait = async {
        loop {
            if let Some(conn) = rx.borrow_and_update().clone()
                && conn.close_reason().is_none()
            {
                return Some(conn);
            }
            if rx.changed().await.is_err() {
                return None;
            }
        }
    };
    tokio::time::timeout(CONNECT_WAIT, wait)
        .await
        .ok()
        .flatten()
}

async fn supervise(
    endpoint: Endpoint,
    remote: iroh::EndpointAddr,
    tx: watch::Sender<Option<Connection>>,
) {
    let mut backoff = 1u64;
    loop {
        let started = Instant::now();
        match endpoint.connect(remote.clone(), ALPN_RPC).await {
            Ok(conn) => {
                log(&format!("client connected to {}", remote.id.to_z32()));
                tx.send_replace(Some(conn.clone()));
                let reason = conn.closed().await;
                tx.send_replace(None);
                if is_revoked(&reason) {
                    log("this device was revoked by the master; stopping");
                    return;
                }
                log("client disconnected");
                if started.elapsed() >= Duration::from_secs(60) {
                    backoff = 1;
                }
            }
            Err(err) => log(&format!("connect failed: {err}")),
        }

        let jitter = {
            let base = backoff as f64;
            let low = base * 0.8;
            let high = base * 1.2;
            let pick = low + rand::random::<f64>() * (high - low);
            Duration::from_millis((pick * 1000.0) as u64)
        };
        log(&format!("reconnecting in {:?}", jitter));
        tokio::time::sleep(jitter).await;
        backoff = (backoff * 2).min(30);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoked_close_code_is_recognised() {
        let revoked = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: CLOSE_REVOKED.into(),
            reason: b"revoked".to_vec().into(),
        });
        assert!(is_revoked(&revoked));

        let unauthorized = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: 0x51u32.into(),
            reason: b"unauthorized".to_vec().into(),
        });
        assert!(!is_revoked(&unauthorized));
    }
}

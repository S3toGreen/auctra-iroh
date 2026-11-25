//! Client mode: keeps one resilient QUIC connection and relays a loopback TCP listener onto it.
//!
//! The same [`ClientSession`] drives the `client` subcommand and the in-process FFI used by
//! ControlApp on desktop and mobile, so both transports share one implementation.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use iroh::endpoint::{ApplicationClose, Connection, ConnectionError};
use iroh::{Endpoint, EndpointId, SecretKey};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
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
    pub direct: Vec<String>,
    pub services_secret: Option<String>,
    /// Remove every IP transport: the peer is reachable through the relay only.
    pub relay_only: bool,
}

/// Configuration for one client session. `listen` normally asks the OS for a free loopback port.
pub struct ClientConfig {
    pub data_dir: PathBuf,
    pub target_node: String,
    pub listen: SocketAddr,
    pub relays: Vec<String>,
    /// `ip:port` addresses to dial directly (LAN or same host), skipped by relay/DNS discovery.
    pub direct: Vec<String>,
    pub services_secret: Option<String>,
    /// Remove every IP transport: the peer is reachable through the relay only.
    pub relay_only: bool,
}

/// Everything a host of the session needs to know. Delivered in order on one channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// The QUIC link to the master is up (payload: master node id).
    Connected(String),
    /// The link dropped and will be retried (payload: close reason).
    Disconnected(String),
    /// The master revoked this device. Terminal: the session stops reconnecting.
    Revoked,
    Log(String),
}

/// A running client session: a bound loopback listener plus the supervised QUIC link.
///
/// Dropping the session without [`ClientSession::shutdown`] leaves the tasks running until the
/// runtime stops, so callers always shut down explicitly.
pub struct ClientSession {
    pub port: u16,
    pub node_id: String,
    endpoint: Endpoint,
    cancel: CancellationToken,
    events: mpsc::UnboundedReceiver<ClientEvent>,
    tasks: Vec<JoinHandle<()>>,
}

impl ClientSession {
    /// Binds the loopback listener and starts connecting. Returns as soon as the port is known;
    /// whether the master is reachable is reported through [`ClientEvent::Connected`].
    pub async fn start(config: ClientConfig) -> Result<ClientSession> {
        let target: EndpointId = EndpointId::from_z32(config.target_node.trim())
            .map_err(|err| anyhow::anyhow!("invalid target node id: {err}"))?;
        std::fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("creating data dir {}", config.data_dir.display()))?;
        let key: SecretKey = load_or_generate_key(&config.data_dir, "client.key")?;
        let relays = net::parse_relays(&config.relays)?;
        let direct = net::parse_direct(&config.direct)?;
        let services = net::services_secret(config.services_secret.as_deref());
        let endpoint = net::build_endpoint_with_policy(
            key,
            vec![ALPN_RPC.to_vec()],
            &relays,
            services.as_deref(),
            config.relay_only,
        )
        .await?;
        let node_id = endpoint.id().to_z32();
        if let Some(secret) = services.as_deref() {
            net::spawn_reporting(endpoint.clone(), secret.to_string(), "client");
        }
        let remote = net::endpoint_addr(target, &relays, &direct);

        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("binding {}", config.listen))?;
        let port = listener.local_addr()?.port();

        let (events, receiver) = mpsc::unbounded_channel();
        if !direct.is_empty() {
            // Visible proof for operators (and tests) that the relay was not the chosen path.
            let _ = events.send(ClientEvent::Log(format!(
                "using {} direct address(es): {}",
                direct.len(),
                direct
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )));
        }
        let cancel = CancellationToken::new();

        let (tx, rx) = watch::channel::<Option<Connection>>(None);
        let supervisor = tokio::spawn(supervise(
            endpoint.clone(),
            remote,
            tx,
            events.clone(),
            cancel.clone(),
        ));
        let acceptor = tokio::spawn(accept_loop(listener, rx, events.clone(), cancel.clone()));

        Ok(ClientSession {
            port,
            node_id,
            endpoint,
            cancel,
            events: receiver,
            tasks: vec![supervisor, acceptor],
        })
    }

    /// Next event, or `None` once every producer has gone away.
    pub async fn next_event(&mut self) -> Option<ClientEvent> {
        self.events.recv().await
    }

    /// Stops the session (listener, connections, endpoint) and waits for its tasks.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.endpoint.close().await;
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

pub async fn run_client(args: ClientArgs) -> Result<()> {
    let mut session = ClientSession::start(ClientConfig {
        data_dir: args.data_dir,
        target_node: args.target_node,
        listen: args.listen,
        relays: args.relays,
        direct: args.direct,
        services_secret: args.services_secret,
        relay_only: args.relay_only,
    })
    .await?;

    println!(
        "CLIENT:READY port={} node={}",
        session.port, session.node_id
    );
    use std::io::Write;
    let _ = std::io::stdout().flush();

    let mut revoked = false;
    loop {
        tokio::select! {
            event = session.next_event() => match event {
                Some(ClientEvent::Connected(id)) => log(&format!("client connected to {id}")),
                Some(ClientEvent::Disconnected(reason)) => {
                    log(&format!("client disconnected: {reason}"));
                }
                Some(ClientEvent::Revoked) => {
                    // Terminal state: the ControlApp must stop reconnecting and tell the operator to re-pair.
                    println!("CLIENT:REVOKED");
                    let _ = std::io::stdout().flush();
                    revoked = true;
                    break;
                }
                Some(ClientEvent::Log(line)) => log(&line),
                None => break,
            },
            _ = tokio::signal::ctrl_c() => {
                log("ctrl-c received, shutting down");
                break;
            }
        }
    }

    session.shutdown().await;
    let _ = revoked;
    Ok(())
}

fn log(message: &str) {
    println!("[iroh] {message}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

pub fn is_revoked(reason: &ConnectionError) -> bool {
    matches!(
        reason,
        ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. })
            if error_code.into_inner() == CLOSE_REVOKED as u64
    )
}

async fn accept_loop(
    listener: TcpListener,
    rx: watch::Receiver<Option<Connection>>,
    events: mpsc::UnboundedSender<ClientEvent>,
    cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let (socket, peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                let _ = events.send(ClientEvent::Log(format!("local accept failed: {err}")));
                continue;
            }
        };
        let rx = rx.clone();
        let events = events.clone();
        tokio::spawn(async move {
            let connection = match wait_for_connection(rx).await {
                Some(connection) => connection,
                None => {
                    let _ = events.send(ClientEvent::Log(format!(
                        "closing local {peer}: no link within {CONNECT_WAIT:?}"
                    )));
                    return;
                }
            };
            match connection.open_bi().await {
                Ok((send, recv)) => {
                    let token = CancellationToken::new();
                    if let Err(err) = relay::relay_tcp(send, recv, socket, None, &token).await {
                        let _ = events.send(ClientEvent::Log(format!(
                            "local {peer} stream ended: {err:#}"
                        )));
                    }
                }
                Err(err) => {
                    let _ = events.send(ClientEvent::Log(format!(
                        "opening stream for {peer} failed: {err:#}"
                    )));
                }
            }
        });
    }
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
    events: mpsc::UnboundedSender<ClientEvent>,
    cancel: CancellationToken,
) {
    let mut backoff = 1u64;
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let started = Instant::now();
        match endpoint.connect(remote.clone(), ALPN_RPC).await {
            Ok(conn) => {
                let _ = events.send(ClientEvent::Connected(remote.id.to_z32()));
                let _ = events.send(ClientEvent::Log(format!(
                    "paths: {}",
                    net::summarize_paths(&conn)
                )));
                net::spawn_path_watcher(conn.clone(), "client");
                tx.send_replace(Some(conn.clone()));
                let reason = conn.closed().await;
                tx.send_replace(None);
                if is_revoked(&reason) {
                    let _ = events.send(ClientEvent::Revoked);
                    return;
                }
                let _ = events.send(ClientEvent::Disconnected(format!("{reason:?}")));
                if started.elapsed() >= Duration::from_secs(60) {
                    backoff = 1;
                }
            }
            Err(err) => {
                let _ = events.send(ClientEvent::Log(format!("connect failed: {err}")));
            }
        }

        let jitter = {
            let base = backoff as f64;
            let low = base * 0.8;
            let high = base * 1.2;
            let pick = low + rand::random::<f64>() * (high - low);
            Duration::from_millis((pick * 1000.0) as u64)
        };
        let _ = events.send(ClientEvent::Log(format!("reconnecting in {jitter:?}")));
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(jitter) => {}
        }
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

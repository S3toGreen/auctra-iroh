//! Client mode: keeps one resilient QUIC connection and relays a loopback TCP listener onto it.
//!
//! The same [`ClientSession`] drives the `client` subcommand and the in-process FFI used by
//! ControlApp on desktop and mobile, so both transports share one implementation.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use iroh::endpoint::{ApplicationClose, Connection, ConnectionError};
pub use iroh::endpoint::{RecvStream as RecvStreamReexport, SendStream as SendStreamReexport};
use iroh::{Endpoint, EndpointId, SecretKey};
use subtle::ConstantTimeEq;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::keys::load_or_generate_key;
use crate::net;
use crate::proto::{ALPN_RPC, CLOSE_REVOKED, auctra2_line};
use crate::relay;

const CONNECT_WAIT: Duration = Duration::from_secs(10);
/// Bound on the AUCTRA2 handshake: a peer that sends nothing usable is dropped this fast.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The AUCTRA2 line is `"AUCTRA2 " + 64 hex + "\\n"`; anything longer is not a handshake.
const MAX_HANDSHAKE_BYTES: usize = 256;

/// Configuration for one client session. `listen` normally asks the OS for a free loopback port.
pub struct ClientConfig {
    pub data_dir: PathBuf,
    pub target_node: String,
    pub listen: SocketAddr,
    pub relays: Vec<String>,
    /// `ip:port` addresses to dial directly (LAN or same host), skipped by relay/DNS discovery.
    pub direct: Vec<String>,
    pub services_secret: Option<String>,
    /// AUCTRA2 secret the loopback listener demands before relaying (64 hex chars).
    pub local_secret: Option<String>,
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

/// A running client session: optional bound loopback listener plus the supervised QUIC link.
///
/// Prefer [`ClientSession::shutdown`] for an orderly QUIC close. Dropping the session still
/// cancels and aborts its supervisor tasks so a reconnect with the same identity key cannot race
/// a leaked endpoint.
pub struct ClientSession {
    pub port: u16,
    pub node_id: String,
    endpoint: Endpoint,
    conn_rx: watch::Receiver<Option<Connection>>,
    cancel: CancellationToken,
    events: mpsc::UnboundedReceiver<ClientEvent>,
    tasks: Vec<JoinHandle<()>>,
}

/// Shared endpoint initialization for both loopback-relay and direct-stream sessions.
async fn init_session_endpoint(
    config: &ClientConfig,
) -> Result<(Endpoint, String, iroh::EndpointAddr, Vec<SocketAddr>)> {
    let target: EndpointId = EndpointId::from_z32(config.target_node.trim())
        .map_err(|err| anyhow::anyhow!("invalid target node id: {err}"))?;
    std::fs::create_dir_all(&config.data_dir)
        .with_context(|| format!("creating data dir {}", config.data_dir.display()))?;
    let key: SecretKey = load_or_generate_key(&config.data_dir, "client.key")?;
    let relays = net::parse_relays(&config.relays)?;
    let direct = net::parse_direct(&config.direct)?;
    let services = net::explicit_services_secret(config.services_secret.as_deref());
    let endpoint = net::build_endpoint_with_policy(
        key,
        vec![ALPN_RPC.to_vec()],
        &relays,
        services.as_deref(),
        config.relay_only,
    )
    .await?;
    let node_id = endpoint.id().to_z32();
    let remote = net::endpoint_addr(target, &relays, &direct);
    Ok((endpoint, node_id, remote, direct))
}

impl ClientSession {
    /// Binds the loopback listener and starts connecting. Returns as soon as the port is known;
    /// whether the master is reachable is reported through [`ClientEvent::Connected`].
    pub async fn start(config: ClientConfig) -> Result<ClientSession> {
        let local_secret = normalize_local_secret(config.local_secret.as_deref())?;
        let (endpoint, node_id, remote, direct) = init_session_endpoint(&config).await?;

        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("binding {}", config.listen))?;
        let port = listener.local_addr()?.port();

        let (events, receiver) = mpsc::unbounded_channel();
        if local_secret.is_none() {
            let _ = events.send(ClientEvent::Log(
                "[iroh-client] no local secret; loopback relay is open".to_string(),
            ));
        }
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
        let acceptor = tokio::spawn(accept_loop(
            listener,
            rx.clone(),
            events.clone(),
            cancel.clone(),
            local_secret,
        ));

        Ok(ClientSession {
            port,
            node_id,
            endpoint,
            conn_rx: rx,
            cancel,
            events: receiver,
            tasks: vec![supervisor, acceptor],
        })
    }

    /// Starts a direct-stream client session with NO loopback TCP listener and no AUCTRA2 relay.
    ///
    /// Intended for embedded Rust and mobile clients that open bidirectional QUIC streams directly
    /// via [`ClientSession::open_bi`]. `port` is always `0`.
    pub async fn start_direct(config: ClientConfig) -> Result<ClientSession> {
        let (endpoint, node_id, remote, direct) = init_session_endpoint(&config).await?;

        let (events, receiver) = mpsc::unbounded_channel();
        if !direct.is_empty() {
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

        Ok(ClientSession {
            port: 0,
            node_id,
            endpoint,
            conn_rx: rx,
            cancel,
            events: receiver,
            tasks: vec![supervisor],
        })
    }

    /// Waits for an active QUIC connection and opens a bidirectional stream directly onto it.
    pub async fn open_bi(
        &self,
    ) -> Result<(iroh::endpoint::SendStream, iroh::endpoint::RecvStream)> {
        let connection = wait_for_connection(self.conn_rx.clone())
            .await
            .ok_or_else(|| anyhow::anyhow!("no active iroh link within {CONNECT_WAIT:?}"))?;
        connection
            .open_bi()
            .await
            .context("opening QUIC bidirectional stream")
    }

    /// Next event, or `None` once every producer has gone away.
    pub async fn next_event(&mut self) -> Option<ClientEvent> {
        self.events.recv().await
    }

    /// Stops the session (listener, connections, endpoint) and waits for its tasks.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        self.endpoint.close().await;
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

/// Accepts only a 64-hex AUCTRA2 secret; anything else fails startup instead of silently weakening
/// the local gate to a short guessable string.
fn normalize_local_secret(value: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(anyhow::anyhow!(
            "local secret must be 64 hex characters (32 bytes), got {} characters",
            trimmed.len()
        ));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

/// Reads one `\n`-terminated handshake line, bounded in both length and time.
async fn read_handshake_line(socket: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let read = async {
        let mut line = Vec::with_capacity(80);
        let mut byte = [0u8; 1];
        loop {
            match socket.read(&mut byte).await {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                return Some(line);
            }
            if line.len() >= MAX_HANDSHAKE_BYTES {
                return None;
            }
        }
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, read)
        .await
        .ok()
        .flatten()
}

fn local_secret_matches(expected_secret: &str, line: &[u8]) -> bool {
    let expected = auctra2_line(expected_secret);
    let expected = expected.as_bytes();
    expected.len() == line.len() && bool::from(expected.ct_eq(line))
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
    local_secret: Option<String>,
) {
    let rejected_peers = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::<
        std::net::IpAddr,
    >::new()));
    let handshake_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
    let local_secret = local_secret.map(std::sync::Arc::<str>::from);
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let (mut socket, peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                let _ = events.send(ClientEvent::Log(format!("local accept failed: {err}")));
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            }
        };
        let permit = tokio::select! {
            _ = cancel.cancelled() => return,
            res = handshake_slots.clone().acquire_owned() => match res {
                Ok(permit) => permit,
                Err(_) => return,
            },
        };
        let rx = rx.clone();
        let events = events.clone();
        let cancel = cancel.clone();
        let local_secret = local_secret.clone();
        let rejected_peers = rejected_peers.clone();
        tokio::spawn(async move {
            // Perform the AUCTRA2 handshake off the accept loop so a stalled local peer
            // never blocks other clients for HANDSHAKE_TIMEOUT.
            if let Some(secret) = local_secret.as_deref() {
                let line = tokio::select! {
                    _ = cancel.cancelled() => return,
                    line = read_handshake_line(&mut socket) => line,
                };
                if !line.is_some_and(|line| local_secret_matches(secret, &line)) {
                    // One line per IP, not per ephemeral port: a local scanner must not flood the log.
                    let first = {
                        let mut peers = rejected_peers
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let inserted = peers.insert(peer.ip());
                        if peers.len() > 1024 {
                            peers.clear();
                        }
                        inserted
                    };
                    if first {
                        let _ = events.send(ClientEvent::Log(
                            "[iroh-client] local peer rejected (missing or bad AUCTRA2)"
                                .to_string(),
                        ));
                    }
                    drop(socket);
                    return;
                }
            }
            drop(permit);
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
                    if let Err(err) = relay::relay_tcp(send, recv, socket, None, &cancel).await
                        && !cancel.is_cancelled()
                    {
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
        let connect_result = tokio::select! {
            _ = cancel.cancelled() => return,
            res = endpoint.connect(remote.clone(), ALPN_RPC) => res,
        };
        match connect_result {
            Ok(conn) => {
                let _ = events.send(ClientEvent::Connected(remote.id.to_z32()));
                let _ = events.send(ClientEvent::Log(format!(
                    "paths: {}",
                    net::summarize_paths(&conn)
                )));
                let log_tx = events.clone();
                net::spawn_path_watcher_with(conn.clone(), "client", move |line| {
                    let _ = log_tx.send(ClientEvent::Log(line));
                });
                tx.send_replace(Some(conn.clone()));
                let reason = tokio::select! {
                    _ = cancel.cancelled() => {
                        tx.send_replace(None);
                        return;
                    }
                    reason = conn.closed() => reason,
                };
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn start_direct_opens_bi_without_loopback_listener() {
        let dir = std::env::temp_dir().join(format!(
            "auctra-iroh-direct-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let server_key = SecretKey::generate();
        let server_ep = net::build_endpoint_with(
            server_key,
            vec![ALPN_RPC.to_vec()],
            iroh::RelayMode::Disabled,
        )
        .await
        .unwrap();
        let server_node = server_ep.id().to_z32();
        let server_port = server_ep
            .bound_sockets()
            .first()
            .expect("bound socket")
            .port();
        let direct = format!("127.0.0.1:{server_port}");

        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.accept().unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"PING");
            send.write_all(b"PONG").await.unwrap();
            send.finish().unwrap();
            let _ = conn.closed().await;
        });

        let session = ClientSession::start_direct(ClientConfig {
            data_dir: dir.clone(),
            target_node: server_node,
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            relays: Vec::new(),
            direct: vec![direct],
            services_secret: None,
            local_secret: None,
            relay_only: false,
        })
        .await
        .unwrap();
        assert_eq!(session.port, 0);

        let (mut send, mut recv) = session.open_bi().await.unwrap();
        send.write_all(b"PING").await.unwrap();
        send.finish().unwrap();
        let mut reply = [0u8; 4];
        recv.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"PONG");

        session.shutdown().await;
        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_session_without_shutdown_cancels_and_aborts_supervisor_tasks() {
        let dir = std::env::temp_dir().join(format!(
            "auctra-iroh-drop-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let server_key = SecretKey::generate();
        let server_ep = net::build_endpoint_with(
            server_key,
            vec![ALPN_RPC.to_vec()],
            iroh::RelayMode::Disabled,
        )
        .await
        .unwrap();
        let server_port = server_ep
            .bound_sockets()
            .first()
            .expect("bound socket")
            .port();

        let session = ClientSession::start_direct(ClientConfig {
            data_dir: dir.clone(),
            target_node: server_ep.id().to_z32(),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            relays: Vec::new(),
            direct: vec![format!("127.0.0.1:{server_port}")],
            services_secret: None,
            local_secret: None,
            relay_only: false,
        })
        .await
        .unwrap();
        let cancel = session.cancel.clone();
        let handles: Vec<_> = session
            .tasks
            .iter()
            .map(tokio::task::JoinHandle::abort_handle)
            .collect();
        assert!(!handles.is_empty());
        assert!(!cancel.is_cancelled());

        drop(session);

        assert!(
            cancel.is_cancelled(),
            "Drop must cancel the supervisor token"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        for handle in handles {
            assert!(
                handle.is_finished(),
                "Drop without shutdown leaked a supervisor task"
            );
        }
        server_ep.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_handshake_does_not_block_second_client() {
        use tokio::io::AsyncWriteExt;

        let dir = std::env::temp_dir().join(format!(
            "auctra-iroh-hol-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let server_key = SecretKey::generate();
        let server_ep = net::build_endpoint_with(
            server_key,
            vec![ALPN_RPC.to_vec()],
            iroh::RelayMode::Disabled,
        )
        .await
        .unwrap();
        let server_node = server_ep.id().to_z32();
        let server_port = server_ep
            .bound_sockets()
            .first()
            .expect("bound socket")
            .port();

        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.accept().unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"PING");
            send.write_all(b"PONG").await.unwrap();
            send.finish().unwrap();
            let _ = conn.closed().await;
        });

        let mut session = ClientSession::start(ClientConfig {
            data_dir: dir.clone(),
            target_node: server_node,
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            relays: Vec::new(),
            direct: vec![format!("127.0.0.1:{server_port}")],
            services_secret: None,
            local_secret: Some(secret.to_string()),
            relay_only: false,
        })
        .await
        .unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], session.port));

        // Wait for the QUIC link first so the 3s assertion measures handshake isolation, not dial time.
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(ev) = session.next_event().await {
                if matches!(ev, ClientEvent::Connected(_)) {
                    break;
                }
            }
        })
        .await
        .expect("client must connect to local server");

        // First client opens and stalls silently without sending AUCTRA2.
        let _stalled = tokio::net::TcpStream::connect(addr).await.unwrap();

        // Second client must complete handshake and round-trip well under HANDSHAKE_TIMEOUT (10s).
        let started = Instant::now();
        let mut good =
            tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
                .await
                .expect("connect must not stall")
                .unwrap();
        good.write_all(auctra2_line(secret).as_bytes())
            .await
            .unwrap();
        good.write_all(b"PING").await.unwrap();
        let mut reply = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), good.read_exact(&mut reply))
            .await
            .expect("second client must not be blocked by stalled handshake")
            .unwrap();
        assert_eq!(&reply, b"PONG");
        assert!(started.elapsed() < Duration::from_secs(3));

        drop(_stalled);
        drop(good);
        session.shutdown().await;
        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

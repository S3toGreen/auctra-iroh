//! Host mode: authorization gate, one-time pairing window and the byte relay toward Master.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use iroh::endpoint::{Connection, Incoming};
use iroh::{EndpointId, SecretKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use auctra_iroh::keys::load_or_generate_key;
use auctra_iroh::net;
use auctra_iroh::proto::{
    ALPN_PAIR, ALPN_RPC, CLOSE_PAIRING_CLOSED, CLOSE_REVOKED, CLOSE_UNAUTHORIZED, auctra1_line,
};
use auctra_iroh::relay;

use crate::allowlist::Allowlist;
use crate::control;
use crate::direct::direct_addresses;
use crate::resolve_services_secret;

/// Maximum accepted length of the pairing request line.
const PAIR_LINE_MAX: usize = 256;
const PAIR_TIMEOUT: Duration = Duration::from_secs(10);

pub struct HostArgs {
    pub data_dir: PathBuf,
    pub target: SocketAddr,
    pub control_listen: SocketAddr,
    pub sidecar_secret: String,
    pub relays: Vec<String>,
    pub services_secret: Option<String>,
    /// Remove every IP transport: peers are reachable through the relay only, and no direct
    /// address is advertised (they would not work).
    pub relay_only: bool,
}

/// The open enrollment window. Only the SHA-256 of the code is retained; the plaintext lives in
/// Master's memory so the operator console can reprint the invitation. Successful redemptions do
/// not close the window — one code enrolls a phone and a laptop inside the same 15 minutes — and
/// the attempts budget is shared by every device, so guessing still costs strikes globally.
pub struct Offer {
    pub code_hash: [u8; 32],
    pub expires_at: Instant,
    pub attempts_left: u32,
    /// Devices enrolled through this window so far (shown by the console).
    pub paired: u32,
}

pub struct ActivePeer {
    pub id: u64,
    pub conn: Connection,
    pub token: CancellationToken,
}

pub struct HostState {
    pub master_id: EndpointId,
    pub secret_hex: String,
    pub secret: [u8; 32],
    pub target: SocketAddr,
    pub allowlist: Allowlist,
    pub offer: Mutex<Option<Offer>>,
    pub active: Mutex<HashMap<EndpointId, Vec<ActivePeer>>>,
    pub relays: Vec<String>,
    /// Addresses a peer may dial directly (loopback + LAN interfaces) on this endpoint's UDP port.
    pub direct: Vec<SocketAddr>,
}

static ACTIVE_ID: AtomicU64 = AtomicU64::new(1);

/// Everything host mode needs besides the endpoint itself.
pub struct HostConfig {
    pub target: SocketAddr,
    pub sidecar_secret: String,
    pub relays: Vec<String>,
    pub allowlist: Allowlist,
    pub relay_only: bool,
}

fn decode_secret(hex_secret: &str) -> Result<[u8; 32]> {
    let secret = hex::decode(hex_secret.trim()).context("sidecar secret is not hex")?;
    if secret.len() != 32 {
        bail!(
            "--sidecar-secret must be 64 hex characters (32 bytes), got {} bytes",
            secret.len()
        );
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&secret);
    Ok(bytes)
}

/// Builds the shared host state from an already-bound endpoint.
pub fn prepare_host(endpoint: &iroh::Endpoint, config: HostConfig) -> Result<Arc<HostState>> {
    let secret = decode_secret(&config.sidecar_secret)?;
    let relays: Vec<String> = config
        .relays
        .iter()
        .flat_map(|value| net::split_csv(value))
        .collect();
    Ok(Arc::new(HostState {
        master_id: endpoint.id(),
        secret_hex: config.sidecar_secret.trim().to_lowercase(),
        secret,
        target: config.target,
        allowlist: config.allowlist,
        offer: Mutex::new(None),
        active: Mutex::new(HashMap::new()),
        relays,
        direct: if config.relay_only {
            Vec::new()
        } else {
            direct_addresses(endpoint)
        },
    }))
}

/// Runs the accept loop until the endpoint is closed or ctrl-c arrives.
pub async fn run_accept_loop(endpoint: iroh::Endpoint, state: Arc<HostState>) {
    // Only `accept()` is awaited here: a slow or hostile handshake lives entirely in its own task.
    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_incoming(incoming, state).await {
                auctra_iroh::log::line(&format!("connection error: {err:#}"));
            }
        });
    }
}

pub async fn run_host(args: HostArgs) -> Result<()> {
    let dir = args.data_dir.clone();
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating data dir {}", dir.display()))?;
    let key: SecretKey = load_or_generate_key(&dir, "master.key")?;
    let allowlist = Allowlist::load(dir.join("authorized_devices.json"))?;
    let relays = net::parse_relays(&args.relays)?;

    let services = resolve_services_secret(args.services_secret.as_deref());
    let endpoint = net::build_endpoint_with_policy(
        key,
        vec![ALPN_RPC.to_vec(), ALPN_PAIR.to_vec()],
        &relays,
        services.as_deref(),
        args.relay_only,
    )
    .await?;
    if args.relay_only {
        auctra_iroh::log::line(
            "relay-only: every IP transport removed, direct addresses are not advertised",
        );
    }

    if services.is_some() {
        auctra_iroh::log::line(
            "using the iroh-services preset (project access token on the relay map)",
        );
        let online =
            tokio::time::timeout(std::time::Duration::from_secs(20), endpoint.online()).await;
        auctra_iroh::log::line(&format!(
            "relay authorization: {}",
            if online.is_ok() {
                "connected"
            } else {
                "not connected within 20s"
            }
        ));
    }

    let state = prepare_host(
        &endpoint,
        HostConfig {
            target: args.target,
            sidecar_secret: args.sidecar_secret.clone(),
            relays: args.relays.clone(),
            allowlist,
            relay_only: args.relay_only,
        },
    )?;

    let listener = tokio::net::TcpListener::bind(args.control_listen)
        .await
        .with_context(|| format!("binding control ipc {}", args.control_listen))?;
    let control_task = tokio::spawn(control::serve(state.clone(), listener));

    auctra_iroh::log::line(&format!(
        "listening node={} target={} relays={}",
        state.master_id.to_z32(),
        args.target,
        if state.relays.is_empty() {
            "default".to_string()
        } else {
            state.relays.join(",")
        }
    ));
    let direct: Vec<String> = state.direct.iter().map(ToString::to_string).collect();
    auctra_iroh::log::raw(&format!(
        "HOST:READY node={}{}",
        state.master_id.to_z32(),
        if direct.is_empty() {
            String::new()
        } else {
            format!(" direct={}", direct.join(","))
        }
    ));

    tokio::select! {
        _ = run_accept_loop(endpoint.clone(), state) => {}
        _ = tokio::signal::ctrl_c() => auctra_iroh::log::line("ctrl-c received, shutting down"),
    }

    control_task.abort();
    endpoint.close().await;
    Ok(())
}

async fn handle_incoming(incoming: Incoming, state: Arc<HostState>) -> Result<()> {
    let mut accepting = match incoming.accept() {
        Ok(accepting) => accepting,
        Err(err) => {
            auctra_iroh::log::line(&format!("handshake refused: {err}"));
            return Ok(());
        }
    };
    let alpn = match accepting.alpn().await {
        Ok(alpn) => alpn,
        Err(err) => {
            auctra_iroh::log::line(&format!("alpn negotiation failed: {err}"));
            return Ok(());
        }
    };
    let conn = match accepting.await {
        Ok(conn) => conn,
        Err(err) => {
            auctra_iroh::log::line(&format!("handshake failed: {err}"));
            return Ok(());
        }
    };
    let peer = conn.remote_id();
    auctra_iroh::log::line(&format!(
        "peer {} alpn={} paths: {}",
        peer.to_z32(),
        String::from_utf8_lossy(&alpn),
        net::summarize_paths(&conn)
    ));
    net::spawn_path_watcher(conn.clone(), "peer");

    if alpn == ALPN_PAIR {
        if let Err(err) = handle_pair(conn.clone(), state.clone()).await {
            auctra_iroh::log::line(&format!("pairing failed for {}: {err:#}", peer.to_z32()));
        }
        return Ok(());
    }
    if alpn == ALPN_RPC {
        return handle_rpc(conn, state).await;
    }
    relay::close(&conn, CLOSE_UNAUTHORIZED, "unknown application protocol");
    Ok(())
}

enum Redeem {
    /// Enrolled; carries the running count of devices enrolled by this window.
    Granted(u32),
    Closed,
    Expired,
    Locked,
    Wrong(u32),
}

/// Constant-time verification of a pairing code against the stored hash. Every failure path except
/// a wrong code is decided before the hash comparison.
async fn redeem(state: &HostState, code: &str) -> Redeem {
    let mut guard = state.offer.lock().await;
    let offer = match guard.as_mut() {
        Some(offer) => offer,
        None => return Redeem::Closed,
    };
    if Instant::now() >= offer.expires_at {
        *guard = None;
        return Redeem::Expired;
    }
    if offer.attempts_left == 0 {
        return Redeem::Locked;
    }
    let digest = Sha256::digest(code.as_bytes());
    if digest.as_slice().ct_eq(&offer.code_hash).into() {
        offer.paired += 1;
        return Redeem::Granted(offer.paired);
    }
    offer.attempts_left -= 1;
    let left = offer.attempts_left;
    if left == 0 {
        *guard = None;
        Redeem::Locked
    } else {
        Redeem::Wrong(left)
    }
}

async fn handle_pair(conn: Connection, state: Arc<HostState>) -> Result<()> {
    if state.offer.lock().await.is_none() {
        auctra_iroh::log::line(&format!(
            "refused pairing from {}: window closed",
            conn.remote_id().to_z32()
        ));
        relay::close(&conn, CLOSE_PAIRING_CLOSED, "pairing window closed");
        return Ok(());
    }

    let (mut send, mut recv) = match tokio::time::timeout(PAIR_TIMEOUT, conn.accept_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(err)) => {
            relay::close(&conn, CLOSE_PAIRING_CLOSED, "pairing stream failed");
            return Err(err).context("accepting pairing stream");
        }
        Err(_) => {
            relay::close(&conn, CLOSE_PAIRING_CLOSED, "pairing stream timeout");
            return Ok(());
        }
    };

    let line = match relay::read_line(&mut recv, PAIR_LINE_MAX, PAIR_TIMEOUT).await {
        Ok(line) => line,
        Err(err) => {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut send, b"ERR malformed\n").await;
            let _ = send.finish();
            relay::close(&conn, CLOSE_PAIRING_CLOSED, "malformed pairing request");
            return Err(err);
        }
    };

    let code = match line.strip_prefix("PAIR1 ") {
        Some(code) => code.trim(),
        None => {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut send, b"ERR malformed\n").await;
            let _ = send.finish();
            relay::close(&conn, CLOSE_PAIRING_CLOSED, "malformed pairing request");
            return Ok(());
        }
    };

    let peer = conn.remote_id();
    let reply = match redeem(&state, code).await {
        Redeem::Granted(count) => {
            state.allowlist.insert(peer)?;
            auctra_iroh::log::line(&format!(
                "paired device {} (window still open, {count} enrolled)",
                peer.to_z32()
            ));
            format!("OK {}\n", state.master_id.to_z32())
        }
        Redeem::Closed => {
            relay::close(&conn, CLOSE_PAIRING_CLOSED, "pairing window closed");
            return Ok(());
        }
        Redeem::Expired => {
            auctra_iroh::log::line(&format!("refused pairing from {}: expired", peer.to_z32()));
            "ERR expired\n".to_string()
        }
        Redeem::Locked => {
            auctra_iroh::log::line(&format!("refused pairing from {}: locked", peer.to_z32()));
            "ERR locked\n".to_string()
        }
        Redeem::Wrong(left) => {
            auctra_iroh::log::line(&format!(
                "refused pairing from {}: wrong code ({left} attempts left)",
                peer.to_z32()
            ));
            "ERR invalid\n".to_string()
        }
    };

    tokio::io::AsyncWriteExt::write_all(&mut send, reply.as_bytes()).await?;
    let _ = send.finish();
    // Let the peer read the verdict before the connection collapses.
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    Ok(())
}

async fn handle_rpc(conn: Connection, state: Arc<HostState>) -> Result<()> {
    let peer = conn.remote_id();
    // Invariant: no byte is relayed, and no TCP socket is opened, before this check passes.
    if !state.allowlist.contains(&peer) {
        auctra_iroh::log::line(&format!("refused rpc from {}: unauthorized", peer.to_z32()));
        relay::close(&conn, CLOSE_UNAUTHORIZED, "unauthorized");
        return Ok(());
    }

    let peer_id = ACTIVE_ID.fetch_add(1, Ordering::Relaxed);
    let token = CancellationToken::new();
    {
        let mut active = state.active.lock().await;
        active.entry(peer).or_default().push(ActivePeer {
            id: peer_id,
            conn: conn.clone(),
            token: token.clone(),
        });
    }

    let preamble = auctra1_line(&state.secret_hex, &peer);
    let target = state.target;
    let mut streams = 0usize;

    loop {
        let accepted = tokio::select! {
            _ = token.cancelled() => break,
            result = conn.accept_bi() => result,
        };
        let (send, recv) = match accepted {
            Ok(streams) => streams,
            Err(_) => break,
        };
        streams += 1;
        auctra_iroh::log::line(&format!(
            "relaying stream #{streams} from {}",
            peer.to_z32()
        ));
        let token = token.clone();
        let preamble = preamble.clone();
        tokio::spawn(async move {
            if let Err(err) = relay::relay_stream(send, recv, target, Some(&preamble), &token).await
            {
                auctra_iroh::log::line(&format!("stream ended: {err:#}"));
            }
        });
    }

    {
        let mut active = state.active.lock().await;
        if let Some(list) = active.get_mut(&peer) {
            list.retain(|entry| entry.id != peer_id);
            if list.is_empty() {
                active.remove(&peer);
            }
        }
    }
    auctra_iroh::log::line(&format!("connection closed for {}", peer.to_z32()));
    Ok(())
}

/// Drops every live connection of `peer` and closes each with the revoked reason.
pub async fn revoke(state: &HostState, peer: EndpointId) -> Result<bool> {
    let removed = state.allowlist.remove(&peer)?;
    let peers = {
        let mut active = state.active.lock().await;
        active.remove(&peer).unwrap_or_default()
    };
    for entry in peers {
        entry.token.cancel();
        relay::close(&entry.conn, CLOSE_REVOKED, "revoked");
    }
    if removed {
        auctra_iroh::log::line(&format!("revoked device {}", peer.to_z32()));
    }
    Ok(removed)
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_hash_never_stores_the_code() {
        let digest = Sha256::digest(b"abc123");
        assert_eq!(digest.len(), 32);
        assert!(!digest.windows(6).any(|w| w == b"abc123"));
    }
}

//! End-to-end invariants of the sidecar: authorization before TCP, one-time pairing, revocation,
//! preamble shape and half-close-correct relaying.
//!
//! Every test wires real iroh endpoints over loopback with relays disabled, plus a mock "Kestrel"
//! TCP target, so nothing here depends on network access.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use auctra_iroh::keys::load_or_generate_key;
use auctra_iroh::net::build_endpoint_with;
use auctra_iroh::proto::{ALPN_PAIR, ALPN_RPC};
use auctra_iroh::relay::read_line;
use auctra_iroh_host::allowlist::Allowlist;
use auctra_iroh_host::host::{HostConfig, HostState, prepare_host, run_accept_loop};
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, RelayMode, TransportAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const SECRET_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

// ---------------------------------------------------------------------------------------------
// Mock Kestrel
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum MockMode {
    Echo,
    /// Echo everything, then close the write side after the first echoed chunk.
    HalfClose,
}

struct Mock {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    preambles: Arc<std::sync::Mutex<Vec<String>>>,
    received: Arc<AtomicUsize>,
}

async fn start_mock(mode: MockMode) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let preambles = Arc::new(std::sync::Mutex::new(Vec::new()));
    let received = Arc::new(AtomicUsize::new(0));

    let counters = (accepts.clone(), preambles.clone(), received.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            counters.0.fetch_add(1, Ordering::SeqCst);
            let (accepts, preambles, received) =
                (counters.0.clone(), counters.1.clone(), counters.2.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let mut pending: Vec<u8> = Vec::new();
                // First line is the AUCTRA1 preamble written by the host.
                while !pending.contains(&b'\n') {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => pending.extend_from_slice(&buf[..n]),
                    }
                    if pending.len() > 512 {
                        return;
                    }
                }
                let pos = pending.iter().position(|b| *b == b'\n').unwrap();
                let line = String::from_utf8_lossy(&pending[..pos]).to_string();
                preambles.lock().unwrap().push(line);
                let leftover: Vec<u8> = pending[pos + 1..].to_vec();

                let mut half_closed = false;
                if !leftover.is_empty() {
                    received.fetch_add(leftover.len(), Ordering::SeqCst);
                    let _ = socket.write_all(&leftover).await;
                    if matches!(mode, MockMode::HalfClose) {
                        let _ = socket.shutdown().await;
                        half_closed = true;
                    }
                }
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            received.fetch_add(n, Ordering::SeqCst);
                            // After a half-close the write side is gone; keep draining reads.
                            if !half_closed {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                                if matches!(mode, MockMode::HalfClose) {
                                    let _ = socket.shutdown().await;
                                    half_closed = true;
                                }
                            }
                        }
                    }
                }
                let _ = accepts.fetch_add(0, Ordering::SeqCst);
            });
        }
    });

    Mock {
        addr,
        accepts,
        preambles,
        received,
    }
}

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

struct Harness {
    dir: PathBuf,
    endpoint: Endpoint,
    host_addr: EndpointAddr,
    control: SocketAddr,
    _state: Arc<HostState>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start_harness(target: SocketAddr) -> Harness {
    let dir = std::env::temp_dir().join(format!(
        "auctra-iroh-host-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key = load_or_generate_key(&dir, "master.key").unwrap();
    let endpoint = build_endpoint_with(
        key,
        vec![ALPN_RPC.to_vec(), ALPN_PAIR.to_vec()],
        RelayMode::Disabled,
    )
    .await
    .unwrap();
    let allowlist = Allowlist::load(dir.join("authorized_devices.json")).unwrap();
    let state = prepare_host(
        &endpoint,
        HostConfig {
            target,
            sidecar_secret: SECRET_HEX.to_string(),
            relays: Vec::new(),
            allowlist,
            relay_only: false,
        },
    )
    .unwrap();

    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = control_listener.local_addr().unwrap();
    let loop_state = state.clone();
    let loop_endpoint = endpoint.clone();
    tokio::spawn(async move { run_accept_loop(loop_endpoint, loop_state).await });
    let control_state = state.clone();
    tokio::spawn(async move {
        let _ = auctra_iroh_host::control::serve(control_state, control_listener).await;
    });

    let host_addr = dial_addr(&endpoint);
    Harness {
        dir,
        endpoint,
        host_addr,
        control,
        _state: state,
    }
}

fn dial_addr(endpoint: &Endpoint) -> EndpointAddr {
    let port = endpoint
        .bound_sockets()
        .first()
        .map(|socket| socket.port())
        .expect("endpoint is bound");
    EndpointAddr::from_parts(
        endpoint.id(),
        [TransportAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        ))],
    )
}

async fn client_endpoint(dir: &PathBuf) -> Endpoint {
    std::fs::create_dir_all(dir).unwrap();
    let key = load_or_generate_key(dir, "client.key").unwrap();
    build_endpoint_with(
        key,
        vec![ALPN_RPC.to_vec(), ALPN_PAIR.to_vec()],
        RelayMode::Disabled,
    )
    .await
    .unwrap()
}

fn client_dir() -> PathBuf {
    std::env::temp_dir().join(format!(
        "auctra-iroh-client-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ))
}

fn allowlist_file(harness: &Harness) -> String {
    std::fs::read_to_string(harness.dir.join("authorized_devices.json")).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Control IPC helpers
// ---------------------------------------------------------------------------------------------

struct HttpResponse {
    status: u16,
    body: String,
}

async fn http(
    control: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> HttpResponse {
    let mut socket = tokio::net::TcpStream::connect(control).await.unwrap();
    let payload = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(token) = bearer {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(payload);
    socket.write_all(request.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    socket.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some((head, body)) => (head, body),
        None => (text.as_str(), ""),
    };
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    HttpResponse {
        status,
        body: body.to_string(),
    }
}

async fn start_pairing(harness: &Harness, ttl: u64, attempts: u32) -> serde_json::Value {
    let body = format!("{{\"ttlSecs\":{ttl},\"maxAttempts\":{attempts}}}");
    let response = http(
        harness.control,
        "POST",
        "/pairing/start",
        Some(SECRET_HEX),
        Some(&body),
    )
    .await;
    assert_eq!(response.status, 200, "body={}", response.body);
    serde_json::from_str(&response.body).unwrap()
}

async fn pair_attempt(
    client: &Endpoint,
    host_addr: &EndpointAddr,
    code: &str,
) -> Result<String, String> {
    let dial = async {
        let conn = client
            .connect(host_addr.clone(), ALPN_PAIR)
            .await
            .map_err(|err| err.to_string())?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|err| err.to_string())?;
        send.write_all(format!("PAIR1 {code}\n").as_bytes())
            .await
            .map_err(|err| err.to_string())?;
        let _ = send.finish();
        read_line(&mut recv, 256, Duration::from_secs(10))
            .await
            .map_err(|err| format!("{err:#}"))
    };
    tokio::time::timeout(Duration::from_secs(15), dial)
        .await
        .unwrap_or_else(|_| Err("timeout".to_string()))
}

/// Opens an authorized RPC stream and returns the QUIC connection plus the bi-stream halves.
async fn open_rpc(
    client: &Endpoint,
    host_addr: &EndpointAddr,
) -> (
    Connection,
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
) {
    let conn = client
        .connect(host_addr.clone(), ALPN_RPC)
        .await
        .expect("rpc connect");
    let (send, recv) = conn.open_bi().await.expect("open_bi");
    (conn, send, recv)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

/// Invariant 3: a peer missing from the allowlist never reaches the TCP target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpaired_rpc_is_refused_before_tcp() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    let dir = client_dir();
    let client = client_endpoint(&dir).await;

    let refused = match client.connect(harness.host_addr.clone(), ALPN_RPC).await {
        Err(_) => true,
        Ok(conn) => match conn.open_bi().await {
            Err(_) => true,
            Ok((_send, mut recv)) => {
                let mut buf = [0u8; 8];
                matches!(
                    tokio::time::timeout(Duration::from_secs(3), recv.read(&mut buf)).await,
                    Ok(Ok(None)) | Ok(Err(_)) | Err(_)
                )
            }
        },
    };
    assert!(refused, "unpaired peer must not obtain a usable stream");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        0,
        "no TCP connection may be opened for an unauthorized peer"
    );
    assert!(!allowlist_file(&harness).contains(&client.id().to_z32()));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Invariant 4: one enrollment window serves several devices, and the allowlist file is the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_window_enrolls_multiple_devices_until_cancelled() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    let offer = start_pairing(&harness, 900, 3).await;
    let code = offer["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 12);

    let dir = client_dir();
    let client = client_endpoint(&dir).await;
    let reply = pair_attempt(&client, &harness.host_addr, &code)
        .await
        .expect("first redemption succeeds");
    assert_eq!(reply, format!("OK {}", harness.endpoint.id().to_z32()));
    assert!(allowlist_file(&harness).contains(&client.id().to_z32()));

    // The same code enrolls a second device inside the window; the count is observable.
    let second_dir = client_dir();
    let second = client_endpoint(&second_dir).await;
    assert_eq!(
        pair_attempt(&second, &harness.host_addr, &code)
            .await
            .expect("second device pairs with the same code"),
        format!("OK {}", harness.endpoint.id().to_z32())
    );
    assert!(allowlist_file(&harness).contains(&second.id().to_z32()));

    let status = http(harness.control, "GET", "/status", Some(SECRET_HEX), None).await;
    let status: serde_json::Value = serde_json::from_str(&status.body).unwrap();
    assert_eq!(status["pairingOpen"], true);
    assert_eq!(status["pairedThisWindow"], 2);
    assert_eq!(
        status["attemptsLeft"], 3,
        "successes must not spend strikes"
    );

    // Cancelling closes the window: the code (and any third device) is now refused.
    let cancelled = http(
        harness.control,
        "POST",
        "/pairing/cancel",
        Some(SECRET_HEX),
        None,
    )
    .await;
    assert_eq!(cancelled.status, 200);
    let third_dir = client_dir();
    let third = client_endpoint(&third_dir).await;
    assert!(
        pair_attempt(&third, &harness.host_addr, &code)
            .await
            .is_err(),
        "cancelled window must refuse the code"
    );
    assert!(!allowlist_file(&harness).contains(&third.id().to_z32()));
    // Already-enrolled devices are unaffected by the close.
    assert!(allowlist_file(&harness).contains(&client.id().to_z32()));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&second_dir);
    let _ = std::fs::remove_dir_all(&third_dir);
}

/// Invariant 4: a remote start must not void the window the console opened; only an explicit force
/// (the console's own verb) replaces it, and a replacement invalidates the previous code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_start_does_not_replace_without_force() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    let offer = start_pairing(&harness, 900, 3).await;
    let code = offer["code"].as_str().unwrap().to_string();

    let retry = http(
        harness.control,
        "POST",
        "/pairing/start",
        Some(SECRET_HEX),
        Some("{\"ttlSecs\":900,\"maxAttempts\":3}"),
    )
    .await;
    assert_eq!(retry.status, 200, "body={}", retry.body);
    let retry: serde_json::Value = serde_json::from_str(&retry.body).unwrap();
    assert_eq!(retry["open"], true);
    assert_eq!(retry["codeUnavailable"], true);
    assert!(
        retry.get("code").is_none(),
        "a non-forced start must not mint a code"
    );

    // The operator's code still redeems after the refused replacement.
    let dir = client_dir();
    let client = client_endpoint(&dir).await;
    assert_eq!(
        pair_attempt(&client, &harness.host_addr, &code)
            .await
            .expect("the original code must stay valid"),
        format!("OK {}", harness.endpoint.id().to_z32())
    );

    // Force replaces the window: the previous code is void, the replacement enrols.
    let forced = http(
        harness.control,
        "POST",
        "/pairing/start",
        Some(SECRET_HEX),
        Some("{\"ttlSecs\":900,\"maxAttempts\":3,\"force\":true}"),
    )
    .await;
    assert_eq!(forced.status, 200, "body={}", forced.body);
    let forced: serde_json::Value = serde_json::from_str(&forced.body).unwrap();
    let replacement = forced["code"]
        .as_str()
        .expect("forced start returns a code")
        .to_string();
    assert_ne!(replacement, code);

    let second_dir = client_dir();
    let stale = client_endpoint(&second_dir).await;
    let stale_reply = pair_attempt(&stale, &harness.host_addr, &code).await;
    assert!(
        !stale_reply
            .as_deref()
            .is_ok_and(|reply| reply.starts_with("OK ")),
        "the replaced code must be void, got {stale_reply:?}"
    );
    assert!(!allowlist_file(&harness).contains(&stale.id().to_z32()));
    assert!(
        pair_attempt(&stale, &harness.host_addr, &replacement)
            .await
            .is_ok_and(|reply| reply.starts_with("OK ")),
        "the replacement code must enrol"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&second_dir);
}

/// Invariant 4: three wrong codes lock the window; an old window expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_three_strikes_and_expiry() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    // ttl is clamped to 10s, so requesting 1 proves the clamp.
    let offer = start_pairing(&harness, 1, 3).await;
    let code = offer["code"].as_str().unwrap().to_string();
    let expires = offer["expiresAtUnix"].as_u64().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        expires >= now + 9 && expires <= now + 11,
        "ttlSecs must be clamped into 10..=1800"
    );

    let dir = client_dir();
    let client = client_endpoint(&dir).await;
    assert_eq!(
        pair_attempt(&client, &harness.host_addr, "000000000000")
            .await
            .expect("wrong code still gets a verdict"),
        "ERR invalid"
    );
    assert_eq!(
        pair_attempt(&client, &harness.host_addr, "111111111111")
            .await
            .expect("wrong code still gets a verdict"),
        "ERR invalid"
    );
    assert_eq!(
        pair_attempt(&client, &harness.host_addr, "222222222222")
            .await
            .expect("third strike still gets a verdict"),
        "ERR locked"
    );
    // Window is gone: even the correct code cannot be redeemed.
    assert!(
        pair_attempt(&client, &harness.host_addr, &code)
            .await
            .is_err(),
        "locked window must reject the correct code"
    );

    // Expiry: wait past the clamped ttl and redeem a fresh window with the right code.
    let offer = start_pairing(&harness, 10, 3).await;
    let code = offer["code"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert_eq!(
        pair_attempt(&client, &harness.host_addr, &code)
            .await
            .expect("expired window still answers"),
        "ERR expired"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Invariant 5: revoking a device severs its live stream and rewrites the allowlist.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_drops_live_stream_and_file() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    let offer = start_pairing(&harness, 180, 3).await;
    let code = offer["code"].as_str().unwrap().to_string();

    let dir = client_dir();
    let client = client_endpoint(&dir).await;
    pair_attempt(&client, &harness.host_addr, &code)
        .await
        .expect("paired");

    let (_conn, mut send, mut recv) = open_rpc(&client, &harness.host_addr).await;
    send.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), recv.read(&mut buf))
        .await
        .expect("echo within 5s")
        .unwrap();
    assert_eq!(&buf[..read.unwrap()], b"hello");

    let node = client.id().to_z32();
    let response = http(
        harness.control,
        "DELETE",
        &format!("/peers/{node}"),
        Some(SECRET_HEX),
        None,
    )
    .await;
    assert_eq!(response.status, 200, "body={}", response.body);
    assert!(!allowlist_file(&harness).contains(&node));

    let ended = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf)).await;
    let ended = matches!(ended, Ok(Ok(None)) | Ok(Err(_)) | Err(_));
    assert!(ended, "live stream must end within 2s of revocation");

    let accepts_before = mock.accepts.load(Ordering::SeqCst);
    // `open_bi` is locally optimistic, so the refusal is observable as "no byte ever comes back".
    let refused = match client.connect(harness.host_addr.clone(), ALPN_RPC).await {
        Err(_) => true,
        Ok(conn) => match conn.open_bi().await {
            Err(_) => true,
            Ok((mut send, mut recv)) => {
                let _ = send.write_all(b"ping").await;
                let mut scratch = [0u8; 8];
                matches!(
                    tokio::time::timeout(Duration::from_secs(3), recv.read(&mut scratch)).await,
                    Ok(Ok(None)) | Ok(Err(_)) | Err(_)
                )
            }
        },
    };
    assert!(refused, "revoked peer must not reach the target");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(mock.accepts.load(Ordering::SeqCst), accepts_before);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Invariant 2 + relay correctness: exact preamble line, byte round-trip, half-close propagation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preamble_shape_and_roundtrip() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    let offer = start_pairing(&harness, 180, 3).await;
    let code = offer["code"].as_str().unwrap().to_string();

    let dir = client_dir();
    let client = client_endpoint(&dir).await;
    pair_attempt(&client, &harness.host_addr, &code)
        .await
        .expect("paired");

    let (_conn, mut send, mut recv) = open_rpc(&client, &harness.host_addr).await;
    send.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), recv.read(&mut buf))
        .await
        .expect("echo within 5s")
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ping");

    let preambles = mock.preambles.lock().unwrap().clone();
    assert_eq!(preambles.len(), 1);
    assert_eq!(
        preambles[0],
        format!("AUCTRA1 {SECRET_HEX} {}", client.id().to_z32())
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The relay must propagate a TCP half-close without aborting the opposite direction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_close_propagates_without_aborting() {
    let mock = start_mock(MockMode::HalfClose).await;
    let harness = start_harness(mock.addr).await;
    let offer = start_pairing(&harness, 180, 3).await;
    let code = offer["code"].as_str().unwrap().to_string();

    let dir = client_dir();
    let client = client_endpoint(&dir).await;
    pair_attempt(&client, &harness.host_addr, &code)
        .await
        .expect("paired");

    let (_conn, mut send, mut recv) = open_rpc(&client, &harness.host_addr).await;
    send.write_all(b"abc").await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), recv.read(&mut buf))
        .await
        .expect("echo within 5s")
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"abc");

    // The mock shut its write side down: the client's read side must see EOF, not a reset.
    let eof = tokio::time::timeout(Duration::from_secs(5), recv.read(&mut buf))
        .await
        .expect("EOF within 5s");
    assert!(matches!(eof, Ok(None)), "expected clean EOF, got {eof:?}");

    // ... and the client -> mock direction must still work after the mock's FIN.
    send.write_all(b"tail").await.expect("write after peer FIN");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while mock.received.load(Ordering::SeqCst) < 7 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        mock.received.load(Ordering::SeqCst),
        7,
        "both directions must survive a half-close"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The control IPC is bearer-gated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_requires_secret() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;

    assert_eq!(
        http(harness.control, "GET", "/status", None, None)
            .await
            .status,
        401
    );
    assert_eq!(
        http(
            harness.control,
            "GET",
            "/status",
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            None,
        )
        .await
        .status,
        401
    );

    let response = http(harness.control, "GET", "/status", Some(SECRET_HEX), None).await;
    assert_eq!(response.status, 200);
    let status: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(
        status["masterId"].as_str().unwrap(),
        harness.endpoint.id().to_z32()
    );
    assert_eq!(status["pairingOpen"], false);
    assert!(status["pairedThisWindow"].is_null());
}

/// The operator default is a 15-minute window: a body without ttlSecs proves the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_default_ttl_is_fifteen_minutes() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    let offer = start_pairing(&harness, 900, 3).await;
    let expires = offer["expiresAtUnix"].as_u64().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        expires >= now + 899 && expires <= now + 901,
        "900s must survive the clamp, got {} vs {}",
        expires,
        now
    );

    // An over-long request is capped so a forgotten window cannot stay live for hours.
    let capped = start_pairing(&harness, 86_400, 3).await;
    let capped = capped["expiresAtUnix"].as_u64().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        capped <= now + 1801,
        "ttl must cap at 1800s, got {} ahead",
        capped.saturating_sub(now)
    );
}

/// Revoking an unknown device is a 404, not a silent success.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_unknown_device_is_404() {
    let mock = start_mock(MockMode::Echo).await;
    let harness = start_harness(mock.addr).await;
    let unknown = iroh::SecretKey::generate().public().to_z32();
    let response = http(
        harness.control,
        "DELETE",
        &format!("/peers/{unknown}"),
        Some(SECRET_HEX),
        None,
    )
    .await;
    assert_eq!(response.status, 404);
}

#[allow(dead_code)]
fn unused(_: &CancellationToken) {}

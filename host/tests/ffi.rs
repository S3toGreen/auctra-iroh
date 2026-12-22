//! The C ABI ControlApp links in-process: start a client, relay bytes, observe revocation, stop.
//!
//! Real endpoints over loopback with relay and discovery disabled, so the test needs no network.

use std::ffi::{CStr, CString, c_char};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use auctra_iroh::ffi::{
    AuctraIrohClientConfig, EVENT_CONNECTED, EVENT_REVOKED, auctra_iroh_free_string,
    auctra_iroh_pair, auctra_iroh_start_client, auctra_iroh_stop_client,
};
use auctra_iroh::keys::{load_or_generate_key, write_atomic_0600};
use auctra_iroh::net::build_endpoint_with;
use auctra_iroh::proto::{ALPN_PAIR, ALPN_RPC};
use auctra_iroh_host::allowlist::Allowlist;
use auctra_iroh_host::host::{HostConfig, HostState, prepare_host, run_accept_loop};
use iroh::{Endpoint, RelayMode, SecretKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SECRET_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

// ---------------------------------------------------------------------------------------------
// Shared event sink for the C callback (the ABI carries no user pointer)
// ---------------------------------------------------------------------------------------------

static EVENTS: Mutex<Vec<(u32, String)>> = Mutex::new(Vec::new());
static WAKE: Condvar = Condvar::new();

extern "C" fn on_event(kind: u32, message: *const c_char, _user: *mut std::ffi::c_void) {
    let text = if message.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(message) }
            .to_string_lossy()
            .into_owned()
    };
    let mut guard = EVENTS.lock().unwrap();
    guard.push((kind, text));
    WAKE.notify_all();
}

fn take_event(kind: u32, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    let mut guard = EVENTS.lock().unwrap();
    loop {
        if let Some(index) = guard.iter().position(|(seen, _)| *seen == kind) {
            return Some(guard.remove(index).1);
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let (next, _) = WAKE.wait_timeout(guard, deadline - now).unwrap();
        guard = next;
    }
}

// ---------------------------------------------------------------------------------------------
// Mock Kestrel + host
// ---------------------------------------------------------------------------------------------

struct Mock {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    preamble: Arc<Mutex<String>>,
}

async fn start_mock() -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let preamble = Arc::new(Mutex::new(String::new()));
    let counters = (accepts.clone(), preamble.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            counters.0.fetch_add(1, Ordering::SeqCst);
            let counters = counters.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let mut pending = Vec::new();
                while !pending.contains(&b'\n') {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => pending.extend_from_slice(&buf[..n]),
                    }
                }
                let pos = pending.iter().position(|b| *b == b'\n').unwrap();
                *counters.1.lock().unwrap() = String::from_utf8_lossy(&pending[..pos]).to_string();
                let leftover: Vec<u8> = pending[pos + 1..].to_vec();
                if !leftover.is_empty() {
                    let _ = socket.write_all(&leftover).await;
                }
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Mock {
        addr,
        accepts,
        preamble,
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "auctra-iroh-ffi-{prefix}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ))
}

async fn direct_addr(endpoint: &Endpoint) -> SocketAddr {
    let port = endpoint
        .bound_sockets()
        .first()
        .map(|socket| socket.port())
        .expect("endpoint is bound");
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

async fn http_delete(control: SocketAddr, path: &str) {
    let mut socket = TcpStream::connect(control).await.unwrap();
    let request = format!(
        "DELETE {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {SECRET_HEX}\r\nConnection: close\r\n\r\n"
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    socket.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "revoke must succeed: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_abi_relays_bytes_and_reports_revocation() {
    let mock = start_mock().await;

    // Host: one-time allowlist inserted for the client key we are about to create.
    let host_dir = temp_dir("host");
    std::fs::create_dir_all(&host_dir).unwrap();
    let host_key = load_or_generate_key(&host_dir, "master.key").unwrap();
    let host_endpoint = build_endpoint_with(
        host_key,
        vec![ALPN_RPC.to_vec(), ALPN_PAIR.to_vec()],
        RelayMode::Disabled,
    )
    .await
    .unwrap();
    let allowlist = Allowlist::load(host_dir.join("authorized_devices.json")).unwrap();

    // Client identity is created before start so the host can authorize it up front.
    let client_dir = temp_dir("client");
    std::fs::create_dir_all(&client_dir).unwrap();
    let client_key: SecretKey = SecretKey::generate();
    write_atomic_0600(&client_dir.join("client.key"), &client_key.to_bytes()).unwrap();
    allowlist.insert(client_key.public()).unwrap();

    let direct_string = direct_addr(&host_endpoint).await.to_string();
    let state: Arc<HostState> = prepare_host(
        &host_endpoint,
        HostConfig {
            target: mock.addr,
            sidecar_secret: SECRET_HEX.to_string(),
            relays: Vec::new(),
            allowlist: allowlist.clone(),
            relay_only: false,
        },
    )
    .unwrap();
    let loop_state = state.clone();
    let loop_endpoint = host_endpoint.clone();
    tokio::spawn(async move { run_accept_loop(loop_endpoint, loop_state).await });

    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = control_listener.local_addr().unwrap();
    let control_state = state.clone();
    tokio::spawn(async move {
        let _ = auctra_iroh_host::control::serve(control_state, control_listener).await;
    });

    // Start the in-process client through the C ABI (blocking call, so off the runtime threads).
    let host_node = host_endpoint.id().to_z32();
    let client_dir_for_start = client_dir.clone();
    let local_secret_value = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let (handle, port, node_id, error) = tokio::task::spawn_blocking(move || {
        let target_node = CString::new(host_node).unwrap();
        let data_dir = CString::new(client_dir_for_start.to_string_lossy().as_ref()).unwrap();
        let direct = CString::new(direct_string).unwrap();
        let local_secret = CString::new(local_secret_value).unwrap();
        let config = AuctraIrohClientConfig {
            data_dir: data_dir.as_ptr(),
            target_node: target_node.as_ptr(),
            listen_port: 0,
            relays_csv: std::ptr::null(),
            direct_addrs_csv: direct.as_ptr(),
            services_secret: std::ptr::null(),
            local_secret: local_secret.as_ptr(),
        };

        let mut port: u16 = 0;
        let mut node: *mut c_char = std::ptr::null_mut();
        let mut error: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            auctra_iroh_start_client(
                &config,
                Some(on_event),
                std::ptr::null_mut(),
                &mut port,
                &mut node,
                &mut error,
            )
        };
        let take = |ptr: *mut c_char| {
            if ptr.is_null() {
                String::new()
            } else {
                let text = unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { auctra_iroh_free_string(ptr) };
                text
            }
        };
        (handle as usize, port, take(node), take(error))
    })
    .await
    .unwrap();

    assert_ne!(handle, 0, "start failed: {error}");
    assert!(error.is_empty(), "start failed: {error}");
    assert!(port > 0, "no loopback port reported");
    assert_eq!(node_id, client_key.public().to_z32());

    let connected = take_event(EVENT_CONNECTED, Duration::from_secs(15))
        .expect("client must report the connection");
    assert_eq!(connected, host_endpoint.id().to_z32());

    // The loopback listener refuses to relay until it has seen the AUCTRA2 line.
    // 1. No handshake at all: the socket is dropped and nothing reaches the host.
    let mut bare = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    bare.write_all(b"hello\n").await.unwrap();
    let mut byte = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(5), bare.read(&mut byte))
        .await
        .expect("the listener must close a socket without the AUCTRA2 line")
        .unwrap_or(0);
    assert_eq!(
        closed, 0,
        "a socket without AUCTRA2 must be closed, not relayed"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        0,
        "an unauthenticated local peer must never reach the host"
    );

    // 2. Wrong secret: same verdict.
    let mut wrong = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    wrong
        .write_all(
            b"AUCTRA2 0000000000000000000000000000000000000000000000000000000000000000\nhello",
        )
        .await
        .unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(5), wrong.read(&mut byte))
        .await
        .expect("the listener must close a socket with a bad AUCTRA2 line")
        .unwrap_or(0);
    assert_eq!(closed, 0, "a bad AUCTRA2 secret must close the socket");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);

    // 3. The exact line: bytes round-trip through the loopback listener and the host writes the
    // AUCTRA1 preamble.
    let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    socket
        .write_all(b"AUCTRA2 11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff\n")
        .await
        .unwrap();
    socket.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut buf))
        .await
        .expect("echo within 5 s")
        .unwrap();
    assert_eq!(&buf, b"hello");
    assert_eq!(
        mock.preamble.lock().unwrap().as_str(),
        format!("AUCTRA1 {SECRET_HEX} {node_id}")
    );

    // Revocation is pushed to the callback and is terminal.
    http_delete(control, &format!("/peers/{node_id}")).await;
    take_event(EVENT_REVOKED, Duration::from_secs(5)).expect("revocation must be reported");

    let accepts_after_revoke = mock.accepts.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        accepts_after_revoke,
        "a revoked device must not open new relayed streams"
    );

    tokio::task::spawn_blocking(move || unsafe { auctra_iroh_stop_client(handle as *mut _) })
        .await
        .unwrap();

    host_endpoint.close().await;
    let _ = std::fs::remove_dir_all(&host_dir);
    let _ = std::fs::remove_dir_all(&client_dir);
}

#[test]
fn pair_abi_reports_a_refused_uri() {
    let uri = CString::new("pair://not-a-node/?code=1").unwrap();
    let dir = temp_dir("pair");
    std::fs::create_dir_all(&dir).unwrap();
    let data_dir = CString::new(dir.to_string_lossy().as_ref()).unwrap();
    let mut master: *mut c_char = std::ptr::null_mut();
    let mut reason: *mut c_char = std::ptr::null_mut();
    let code = unsafe {
        auctra_iroh_pair(
            uri.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            data_dir.as_ptr(),
            1_000,
            std::ptr::null(),
            &mut master,
            &mut reason,
        )
    };
    assert_eq!(code, 1);
    let text = unsafe { CStr::from_ptr(reason) }
        .to_string_lossy()
        .into_owned();
    unsafe { auctra_iroh_free_string(reason) };
    assert!(text.contains("invalid master node id"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

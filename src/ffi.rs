//! C ABI used by ControlApp (desktop and mobile) so the device side never spawns a process.
//!
//! The boundary is intentionally tiny:
//! - [`auctra_iroh_start_client`] binds a loopback port and supervises the QUIC link, reporting
//!   progress through a callback;
//! - [`auctra_iroh_pair`] redeems a `pair://` invitation synchronously (call it off the UI thread);
//! - [`auctra_iroh_stop_client`] tears the session down and joins its runtime thread.
//!
//! Strings returned through `out_*` pointers are owned by the caller and must be released with
//! [`auctra_iroh_free_string`]. Event messages are only valid for the duration of the callback.

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::client::{ClientConfig, ClientEvent, ClientSession};
use crate::pair;

/// Progress callback. `kind` is one of the `EVENT_*` constants; `message` is UTF-8 and only valid
/// inside the call; `user` is the pointer given to [`auctra_iroh_start_client`]. Called from a
/// background thread, never reentrantly.
pub type AuctraIrohEventCallback =
    extern "C" fn(kind: u32, message: *const c_char, user: *mut c_void);

pub const EVENT_LOG: u32 = 0;
pub const EVENT_CONNECTED: u32 = 1;
pub const EVENT_DISCONNECTED: u32 = 2;
pub const EVENT_REVOKED: u32 = 3;

/// C ABI version. Bump only for incompatible struct or function-signature changes.
pub const ABI_VERSION: &str = "1";

/// Client settings. Optional pointers accept null.
#[repr(C)]
pub struct AuctraIrohClientConfig {
    /// Directory holding `client.key`; created when missing.
    pub data_dir: *const c_char,
    /// Master node id (z-base-32).
    pub target_node: *const c_char,
    /// Loopback port to bind, 0 for an OS-assigned one.
    pub listen_port: u16,
    /// Comma-separated relay URLs, or null for the iroh-services default relays.
    pub relays_csv: *const c_char,
    /// Comma-separated `ip:port` addresses to dial directly (LAN or same host), or null.
    pub direct_addrs_csv: *const c_char,
    /// Optional iroh-services project API secret, or null for no project preset. Requires the SDK
    /// crate feature `iroh-services`.
    pub services_secret: *const c_char,
    /// AUCTRA2 secret (64 hex chars) the loopback listener demands before relaying, or null to
    /// leave it open. ControlApp always sets one: without it the listener is an unauthenticated
    /// bridge into Master's admin plane.
    pub local_secret: *const c_char,
}

/// Opaque session handle.
pub struct AuctraIrohHandle {
    port: u16,
    node_id: CString,
    cancel: CancellationToken,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Starts the client. Blocks until the loopback listener is bound (bounded by 30 s), not until the
/// master is reachable — connection progress arrives through `callback`.
///
/// Returns null on failure and writes the reason to `out_error` when non-null.
///
/// # Safety
/// All pointers must be null or valid for the call; `out_port`/`out_node` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn auctra_iroh_start_client(
    config: *const AuctraIrohClientConfig,
    callback: Option<AuctraIrohEventCallback>,
    user_data: *mut c_void,
    out_port: *mut u16,
    out_node: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> *mut AuctraIrohHandle {
    let result = std::panic::catch_unwind(|| -> Result<ClientConfig, String> {
        let config = unsafe { config.as_ref() }.ok_or("config pointer is null")?;
        let data_dir = unsafe { required_string(config.data_dir, "data_dir") }?;
        let target_node = unsafe { required_string(config.target_node, "target_node") }?;
        let relays = unsafe { optional_string(config.relays_csv) }
            .map(|value| crate::net::split_csv(&value))
            .unwrap_or_default();
        let direct = unsafe { optional_string(config.direct_addrs_csv) }
            .map(|value| crate::net::split_csv(&value))
            .unwrap_or_default();
        let services_secret = unsafe { optional_string(config.services_secret) };
        let local_secret = unsafe { optional_string(config.local_secret) };
        let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), config.listen_port);

        Ok(ClientConfig {
            data_dir: PathBuf::from(data_dir),
            target_node,
            listen,
            relays,
            direct,
            services_secret,
            local_secret,
            relay_only: false,
        })
    });

    let config = match result {
        Ok(Ok(config)) => config,
        Ok(Err(message)) => {
            unsafe { write_out_string(out_error, message) };
            return std::ptr::null_mut();
        }
        Err(_) => {
            unsafe { write_out_string(out_error, "panic while reading the client config") };
            return std::ptr::null_mut();
        }
    };

    let (ready_tx, ready_rx) = mpsc::channel::<Result<(u16, String, CancellationToken), String>>();
    let cancel = CancellationToken::new();
    let thread_cancel = cancel.clone();

    // The raw pointer is only ever passed back to the callback on the session thread.
    let user_data = SendPtr(user_data);
    let thread = std::thread::Builder::new()
        .name("auctra-iroh-client".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("auctra-iroh-w")
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    let _ = ready_tx.send(Err(format!("creating the async runtime: {err}")));
                    return;
                }
            };

            // A panic in the transport must stop this session only, never abort the host app.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime.block_on(async move {
                    let mut session = match tokio::select! {
                        _ = thread_cancel.cancelled() => return,
                        res = ClientSession::start(config) => res,
                    } {
                        Ok(session) => session,
                        Err(err) => {
                            let _ = ready_tx.send(Err(format!("{err:#}")));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok((
                        session.port,
                        session.node_id.clone(),
                        thread_cancel.clone(),
                    )));

                    loop {
                        tokio::select! {
                            _ = thread_cancel.cancelled() => break,
                            event = session.next_event() => match event {
                                Some(event) => fire(callback, user_data, event),
                                None => break,
                            },
                        }
                    }
                    session.shutdown().await;
                });
            }));
        });

    let thread = match thread {
        Ok(thread) => thread,
        Err(err) => {
            unsafe { write_out_string(out_error, format!("spawning the client thread: {err}")) };
            return std::ptr::null_mut();
        }
    };

    let (port, node_id, session_cancel) = match ready_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok(ready)) => ready,
        Ok(Err(message)) => {
            let _ = thread.join();
            unsafe { write_out_string(out_error, message) };
            return std::ptr::null_mut();
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            cancel.cancel();
            let _ = thread.join();
            unsafe { write_out_string(out_error, "the client thread exited before binding") };
            return std::ptr::null_mut();
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            cancel.cancel();
            let _ = thread.join();
            unsafe { write_out_string(out_error, "the client did not bind within 30 s") };
            return std::ptr::null_mut();
        }
    };

    let node_c = CString::new(node_id).unwrap_or_default();
    if !out_port.is_null() {
        unsafe { *out_port = port };
    }
    if !out_node.is_null() {
        unsafe { *out_node = node_c.clone().into_raw() };
    }

    Box::into_raw(Box::new(AuctraIrohHandle {
        port,
        node_id: node_c,
        cancel: session_cancel,
        thread: Some(thread),
    }))
}

/// Wrapper so the opaque callback pointer can cross into the session thread.
#[derive(Clone, Copy)]
struct SendPtr(*mut c_void);
unsafe impl Send for SendPtr {}

fn fire(callback: Option<AuctraIrohEventCallback>, user_data: SendPtr, event: ClientEvent) {
    let Some(callback) = callback else { return };
    let (kind, message) = match event {
        ClientEvent::Log(message) => (EVENT_LOG, message),
        ClientEvent::Connected(node) => (EVENT_CONNECTED, node),
        ClientEvent::Disconnected(reason) => (EVENT_DISCONNECTED, reason),
        ClientEvent::Revoked => (EVENT_REVOKED, String::new()),
    };
    let Ok(message) = CString::new(message) else {
        return;
    };
    callback(kind, message.as_ptr(), user_data.0);
}

/// Stops the session and releases the handle. Blocks until the network thread has exited.
///
/// # Safety
/// `handle` must come from [`auctra_iroh_start_client`] and must not be used again. Never call it
/// from inside the event callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn auctra_iroh_stop_client(handle: *mut AuctraIrohHandle) {
    if handle.is_null() {
        return;
    }
    let mut handle = unsafe { Box::from_raw(handle) };
    handle.cancel.cancel();
    if let Some(thread) = handle.thread.take() {
        let _ = thread.join();
    }
}

/// Loopback port the session is listening on. Valid until [`auctra_iroh_stop_client`].
///
/// # Safety
/// `handle` must be a live handle from [`auctra_iroh_start_client`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn auctra_iroh_client_port(handle: *const AuctraIrohHandle) -> u16 {
    match unsafe { handle.as_ref() } {
        Some(handle) => handle.port,
        None => 0,
    }
}

/// This device's node id. The pointer stays valid for the lifetime of the handle.
///
/// # Safety
/// `handle` must be a live handle from [`auctra_iroh_start_client`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn auctra_iroh_client_node_id(
    handle: *const AuctraIrohHandle,
) -> *const c_char {
    match unsafe { handle.as_ref() } {
        Some(handle) => handle.node_id.as_ptr(),
        None => std::ptr::null(),
    }
}

/// Redeems a `pair://` invitation. Returns 0 on success, 1 when the master refused, 2 on bad
/// arguments or a local failure; `out_reason` holds the operator-facing text in both failure cases.
///
/// Blocks for at most `timeout_ms` (clamped to 1 s..2 min), so call it off the UI thread.
///
/// # Safety
/// Pointers must be null or valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn auctra_iroh_pair(
    uri: *const c_char,
    code: *const c_char,
    relays_csv: *const c_char,
    data_dir: *const c_char,
    timeout_ms: u32,
    services_secret: *const c_char,
    out_master: *mut *mut c_char,
    out_reason: *mut *mut c_char,
) -> i32 {
    let result = std::panic::catch_unwind(|| {
        let uri = unsafe { required_string(uri, "uri") }.map_err(|message| (2, message))?;
        let code = unsafe { optional_string(code) };
        let data_dir =
            unsafe { required_string(data_dir, "data_dir") }.map_err(|message| (2, message))?;
        let relays = unsafe { optional_string(relays_csv) }
            .map(|value| crate::net::split_csv(&value))
            .unwrap_or_default();
        let services_secret = unsafe { optional_string(services_secret) };
        let timeout = Duration::from_millis(u64::from(timeout_ms.clamp(1_000, 120_000)));
        Ok((uri, code, data_dir, relays, services_secret, timeout))
    });

    let (uri, code, data_dir, relays, services_secret, timeout) = match result {
        Ok(Ok(values)) => values,
        Ok(Err((code, message))) => {
            unsafe { write_out_string(out_reason, message) };
            return code;
        }
        Err(_) => {
            unsafe { write_out_string(out_reason, "panic while reading the pair arguments") };
            return 2;
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("auctra-iroh-pair")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            unsafe { write_out_string(out_reason, format!("creating the async runtime: {err}")) };
            return 2;
        }
    };

    let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(pair::redeem(
            &uri,
            code.as_deref(),
            &relays,
            std::path::Path::new(&data_dir),
            timeout,
            services_secret.as_deref(),
        ))
    })) {
        Ok(outcome) => outcome,
        Err(_) => {
            unsafe { write_out_string(out_reason, "panic during pairing") };
            return 2;
        }
    };

    match outcome {
        Ok(outcome) => {
            unsafe { write_out_string(out_master, outcome.master_id) };
            0
        }
        Err(failure) => {
            unsafe { write_out_string(out_reason, failure.reason) };
            1
        }
    }
}

/// Frees a string returned by any `out_*` parameter.
///
/// # Safety
/// `value` must be a pointer this library returned, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn auctra_iroh_free_string(value: *mut c_char) {
    if value.is_null() {
        return;
    }
    drop(unsafe { CString::from_raw(value) });
}

static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
static ABI_VERSION_C: &str = "1\0";

/// Library version, NUL-terminated and static.
#[unsafe(no_mangle)]
pub extern "C" fn auctra_iroh_version() -> *const c_char {
    VERSION.as_ptr() as *const c_char
}

/// C ABI version, NUL-terminated and static.
#[unsafe(no_mangle)]
pub extern "C" fn auctra_iroh_abi_version() -> *const c_char {
    ABI_VERSION_C.as_ptr() as *const c_char
}

unsafe fn required_string(value: *const c_char, name: &str) -> Result<String, String> {
    if value.is_null() {
        return Err(format!("{name} is null"));
    }
    let text = unsafe { CStr::from_ptr(value) }
        .to_str()
        .map_err(|_| format!("{name} is not valid UTF-8"))?
        .trim()
        .to_string();
    if text.is_empty() {
        return Err(format!("{name} is empty"));
    }
    Ok(text)
}

unsafe fn optional_string(value: *const c_char) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let text = unsafe { CStr::from_ptr(value) }.to_str().ok()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

unsafe fn write_out_string(out: *mut *mut c_char, value: impl Into<String>) {
    if out.is_null() {
        return;
    }
    let text = value.into();
    let c = CString::new(text).unwrap_or_default();
    unsafe { *out = c.into_raw() };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_reported() {
        let version = auctra_iroh_version();
        assert!(!version.is_null());
        let text = unsafe { CStr::from_ptr(version) }.to_str().unwrap();
        assert!(!text.is_empty());

        let abi = auctra_iroh_abi_version();
        assert!(!abi.is_null());
        let abi_text = unsafe { CStr::from_ptr(abi) }.to_str().unwrap();
        assert_eq!(abi_text, ABI_VERSION);
    }

    #[test]
    fn null_config_reports_an_error() {
        let mut error: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            auctra_iroh_start_client(
                std::ptr::null(),
                None,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut error,
            )
        };
        assert!(handle.is_null());
        assert!(!error.is_null());
        let message = unsafe { CStr::from_ptr(error) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { auctra_iroh_free_string(error) };
        assert!(message.contains("null"), "{message}");
    }

    #[test]
    fn pair_rejects_a_bad_invitation_without_network() {
        let uri = CString::new("https://not-a-pair-uri").unwrap();
        let dir = std::env::temp_dir().join("auctra-iroh-ffi-test-pair");
        let data_dir = CString::new(dir.to_string_lossy().as_ref()).unwrap();
        let mut reason: *mut c_char = std::ptr::null_mut();
        let code = unsafe {
            auctra_iroh_pair(
                uri.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                data_dir.as_ptr(),
                1_000,
                std::ptr::null(),
                std::ptr::null_mut(),
                &mut reason,
            )
        };
        assert_eq!(code, 1);
        let message = unsafe { CStr::from_ptr(reason) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { auctra_iroh_free_string(reason) };
        assert!(message.contains("pair://"), "{message}");
    }
}

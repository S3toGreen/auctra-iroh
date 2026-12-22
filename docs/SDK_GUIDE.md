# Client SDK Guide

`auctra-iroh` is the client-side transport SDK for connecting a remote GUI, mobile app, or third-party client to one AuctraFlow Master.

The host sidecar (`auctra-iroh-host`) is an internal server component. Do not link it into clients or expose its control IPC.

## 1. Choose a client transport

| Use case | API | Notes |
| --- | --- | --- |
| Native Rust/mobile client with direct QUIC streams | `ClientSession::start_direct` + `open_bi` | No local TCP listener; preferred for new integrations |
| Legacy/embedded client that needs a loopback TCP bridge | `ClientSession::start` + `AUCTRA2` | Binds `127.0.0.1:<port>`; always set `local_secret` |
| C# Remote GUI / C ABI consumers | `include/auctra_iroh.h` | Calls `libauctra_iroh` in-process; no child process |

All modes share the same `ClientConfig`, pairing logic, relay selection, reconnect supervisor, and revocation handling.

## 2. Pair a device

A pairing invitation has this shape:

```text
pair://<master-node-id>/?code=<pairing-code>&relays=<urlencoded-relay-list>&direct=<urlencoded-ip-port-list>
```

The optional `PAIRING:` prefix printed by Master is accepted. Parse or redeem it with:

```rust
use std::path::Path;
use std::time::Duration;

let invitation = auctra_iroh::pair::parse_invitation(uri)?;
println!("node={} has_code={}", invitation.node, invitation.code.is_some());

let outcome = auctra_iroh::pair::redeem_with_policy(
    uri,
    None,                    // optional code override
    &[],                     // extra relays supplied by the app
    Path::new(".auctra-iroh"),
    Duration::from_secs(30),
    None,                    // do not pass an iroh-services project secret in a public client
    false,                   // relay_only
).await?;

println!("paired with {}", outcome.master_id);
println!("relays: {:?}", outcome.relays);
println!("direct: {:?}", outcome.direct);
```

Pairing behavior:

- The host must have an open pairing window. Master's console `pair` command opens it (default 15 minutes, 3 shared wrong-code attempts).
- A wrong code decrements the shared attempts budget; the window locks at zero.
- A successful pairing adds the client endpoint id to Master's allowlist. The pairing window stays open until expiry or cancellation so one code can enroll a phone and a laptop.
- `PairFailure.reason` is operator-facing text: `invalid`, `expired`, `locked`, `pairing window closed`, `timeout`, `malformed`, or a local/network error.
- Pairing does not by itself establish an RPC link. After pairing, start a `ClientSession` with the returned master id, relays, and direct addresses.
- **Persist the outcome** if you support reconnect links: store `master_id`, `relays`, and `direct` in your own peer file with `0600` permissions. The SDK does not silently write a `peer.json`; the optional terminal does that in its own state directory.

For the C ABI, `auctra_iroh_pair(...)` redeems an invitation and returns the master node id. It blocks; call it off the UI thread. The timeout is clamped to 1 second–2 minutes.

## 3. Connect

### Direct streams (recommended)

```rust
use std::net::SocketAddr;
use auctra_iroh::{ClientConfig, ClientSession};

let session = ClientSession::start_direct(ClientConfig {
    data_dir: ".auctra-iroh".into(),
    target_node: master_id,
    listen: SocketAddr::from(([127, 0, 0, 1], 0)), // ignored by start_direct; port is 0
    relays,
    direct,
    services_secret: None,
    local_secret: None,
    relay_only: false,
}).await?;

let (mut send, mut recv) = session.open_bi().await?;
// Write the application protocol (HTTP/2, WebSocket framing, or custom framing) to `send`
// and read responses from `recv`.

session.shutdown().await;
```

`start_direct` returns as soon as the endpoint is bound and the supervisor is running; it does **not** wait for the master to be reachable. `open_bi` waits up to 10 seconds for an active QUIC connection and then opens one bidirectional stream. The stream is relayed to Master Port A, where the host writes the `AUCTRA1` preamble before forwarding bytes.

### Loopback bridge (legacy compatibility)

`ClientSession::start` additionally binds `127.0.0.1:<listen_port>`. Every local TCP connection must first send:

```text
AUCTRA2 <64-hex-local-secret>\n
```

before the HTTP/2/application preface. Generate a fresh 32-byte random secret per session and keep it in process memory. `ClientConfig.local_secret` accepts exactly 64 hex characters; invalid values fail startup. Without a secret, the loopback listener is an open local bridge into Master's admin plane and is logged as a warning—do not use that mode in a shipped client.

`ClientSession::start` is what the C# Remote GUI uses through the C ABI. The C ABI's `local_secret` field is the same secret.

### Events and lifecycle

`ClientSession::next_event()` yields:

- `ClientEvent::Connected(master_node_id)` — QUIC link is up.
- `ClientEvent::Disconnected(reason)` — link dropped; the supervisor retries with backoff and jitter.
- `ClientEvent::Revoked` — terminal state: the device was removed from the allowlist. Stop reconnecting and require a new pairing.
- `ClientEvent::Log(message)` — diagnostic line (never a secret).

Call `session.shutdown().await` for an orderly close. Dropping a session cancels and aborts its supervisor tasks; the next session with the same identity key can then bind without an endpoint-id race. Never call `auctra_iroh_stop_client` from inside an event callback.

## 4. Relays and direct paths

`ClientConfig` accepts:

- `relays`: explicit relay URLs (for example `https://relay.example.com/`). If non-empty, the endpoint uses those relays and does not require DNS/pkarr lookup.
- `direct`: explicit `ip:port` addresses for LAN/same-host connections.
- `relay_only`: removes all IP transports and uses relays exclusively (useful for restricted networks and relay-path tests).
- `services_secret`: optional n0 `iroh-services` project integration; requires the SDK crate feature `iroh-services`. **Do not ship a project API secret in a public client.** Use explicit relay URLs from the invitation/configuration instead.

Invitation relay selection precedence:

1. Relays passed as `extra_relays` to `redeem`/`redeem_with_policy`.
2. Relays embedded in `pair://...&relays=...` / `relay=...`.
3. If neither is present and no services secret is configured, the SDK uses the n0 default relay preset (which includes DNS/pkarr lookup).

If explicit relays are present and no services secret is configured, the endpoint uses `RelayMode::custom(relays)`. If no relay and no direct address is supplied, the SDK falls back to the n0 preset so a bare `iroh://<node>` can resolve through DNS.

For a self-hosted GCP relay, see [RELAY_DEPLOYMENT.md](RELAY_DEPLOYMENT.md). Include the relay URL in the invitation's `relays=` parameter and persist it for reconnect.

## 5. C ABI reference

Header: [`include/auctra_iroh.h`](../include/auctra_iroh.h).

Key points:

- `auctra_iroh_version()` returns the library version; `auctra_iroh_abi_version()` returns `"1"`.
- `auctra_iroh_pair(uri, code, relays_csv, data_dir, timeout_ms, services_secret, &master, &reason)` returns `0` on success, `1` when Master refused, `2` for bad arguments/local failure.
- `auctra_iroh_start_client(&config, callback, user_data, &port, &node, &error)` returns an opaque handle or `NULL`; it blocks until the loopback listener is bound (bounded at 30 seconds), not until Master is reachable.
- Callback event kinds: `AUCTRA_IROH_EVENT_LOG=0`, `CONNECTED=1`, `DISCONNECTED=2`, `REVOKED=3`. Messages are valid only during the callback.
- `auctra_iroh_client_port` / `auctra_iroh_client_node_id` query a live handle.
- `auctra_iroh_stop_client` blocks until the network thread exits; never call it from the callback thread.
- Free every returned string with `auctra_iroh_free_string`.

The C ABI intentionally exposes the loopback bridge for existing clients. New Rust clients should use `start_direct`/`open_bi` to avoid opening a local port.

## 6. Troubleshooting

| Symptom | Likely cause / action |
| --- | --- |
| `invalid target node id` | The master id is not a valid z-base-32 endpoint id; copy the full id from `pair://` or `iroh://`. |
| `invalid relay url` | Use a full URL such as `https://relay.example.com/`; check percent-decoding in invitations. |
| `pairing window closed` | Master has no open window, or the window expired/cancelled. Run `pair` on Master again. |
| `invalid` | Wrong pairing code; retry within the shared attempts budget. |
| `expired` / `locked` | Open a fresh pairing window on Master. |
| `timeout` | Check relay reachability, invitation relays, and whether the client can reach the relay; try `relay_only` diagnostics. |
| Client keeps reconnecting after a server restart | Expected: the supervisor retries with backoff. If the device was revoked, the session becomes terminal (`Revoked`) and requires re-pairing. |
| `iroh-services support is not enabled` | The client build has the optional feature off; pass explicit relay URLs or build with `--features iroh-services` only for trusted host/admin tools. |
| `The iroh transport is missing from this build` (C# UI) | Place `libauctra_iroh` beside the UI or set `AUCTRAFLOW_IROH_LIB`. |

## 7. Testing without a network

The workspace integration tests run real iroh endpoints over loopback with `RelayMode::Disabled`, a mock Master TCP target, and real host allowlist/pairing/revocation code. Run:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

For a manual relay-only check, start Master + the host sidecar with `--relays <relay>` and use `ClientConfig { relay_only: true, .. }` or `auctra-iroh host ... --relay-only`. Inspect host/client path logs: `relay` means bytes crossed the relay; `direct` means they did not.

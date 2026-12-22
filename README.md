# auctra-iroh

AuctraFlow remote transport for authenticated desktop, mobile, and third-party clients.

This repository contains two deliberately separate products:

| Package | Artifact | Audience |
| --- | --- | --- |
| `auctra-iroh` (root package) | `libauctra_iroh` Rust SDK + C ABI | **Public client SDK** |
| `auctra-iroh-host` (`host/`) | `auctra-iroh` host sidecar binary | **Internal server runtime** shipped with Master |

The host is not a client SDK. The client SDK does not contain host administration, allowlist control, or pairing-window internals.

## Architecture

```
Remote GUI / mobile / third-party client
  (auctra-iroh client SDK or libauctra_iroh C ABI)
        │
        │  QUIC, ALPN /auctra/pair/1 and /auctra/rpc/1
        ▼
iroh relay (optional public rendezvous/relay, e.g. GCP e2-micro)
        │
        ▼
auctra-iroh host (one per Master, child of Master)
        │  validates device allowlist, writes AUCTRA1 preamble
        ▼
Master Port A (127.0.0.1:7443)
  └── routes /app/<id>/ to registered services
```

- Master, the broker daemon, Garnet, and extension APIs bind loopback only.
- One host sidecar per Master owns the QUIC endpoint, device allowlist, pairing window, and revocation.
- All services under Master are reached through Master's routing; services and extensions never embed iroh.
- The client SDK is the only component remote client developers need.
- The relay only forwards/rendezvouses QUIC traffic; it never holds broker credentials or Master state.

See [docs/SDK_GUIDE.md](docs/SDK_GUIDE.md), [docs/PROTOCOL.md](docs/PROTOCOL.md), [docs/RELAY_DEPLOYMENT.md](docs/RELAY_DEPLOYMENT.md), and [docs/RELEASE.md](docs/RELEASE.md).

## Repository layout

```text
src/                 Client SDK + C ABI (root package `auctra-iroh`)
  client.rs          ClientSession, ClientConfig, ClientEvent, direct-stream API
  pair.rs            pair:// invitation parsing and redemption
  ffi.rs             C ABI for legacy/embedded ControlApp clients
  net.rs             endpoint construction and relay/direct helpers
  keys.rs            atomic 0600 identity-key persistence
  proto.rs           ALPNs, AUCTRA1/AUCTRA2 lines, close codes, protocol version
  relay.rs           half-close-correct QUIC/TCP relay
host/                Internal host sidecar package `auctra-iroh-host`
  src/host.rs        allowlist check, pairing exchange, RPC relay toward Master
  src/control.rs     loopback control IPC used by Master
  src/allowlist.rs   authorized_devices.json persistence
  src/direct.rs      LAN/loopback direct-address discovery
  src/cli.rs         standalone `auctra-iroh client` diagnostic loop
  src/main.rs        `auctra-iroh` CLI (host/client/pair)
include/auctra_iroh.h C header for the client ABI
docs/                SDK, protocol, relay, and release guides
examples/            Rust and C integration examples
```

## Build

From this directory:

```bash
# Default workspace build: client lib + host sidecar binary.
cargo build --release
# Produces:
#   target/release/libauctra_iroh.so   (or .dylib / auctra_iroh.dll)
#   target/release/auctra-iroh         (host sidecar binary)

# Client SDK library only (no host binary):
cargo build --release -p auctra-iroh --lib

# Host sidecar only:
cargo build --release -p auctra-iroh-host
```

`auctra-core` expects `libauctra_iroh` beside the remote GUI and `auctra-iroh` beside `AuctraFlow.Master`; the default workspace build keeps both paths unchanged.

Optional feature:

- `iroh-services`: enables the n0 `iroh-services` project preset (relay map/project token). It is disabled by default in the client SDK. The host package enables it. Never embed `IROH_SERVICES_API_SECRET` in a shipped client; use explicit relay URLs for client distribution.

## Rust quickstart

```rust
use std::net::SocketAddr;
use auctra_iroh::{ClientConfig, ClientEvent, ClientSession};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let session = ClientSession::start_direct(ClientConfig {
        data_dir: ".auctra-iroh".into(),
        target_node: "<master-node-id>".into(),
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        relays: vec!["https://relay.example.com/".into()],
        direct: Vec::new(),
        services_secret: None,
        local_secret: None,
        relay_only: false,
    }).await?;

    // Wait for the supervised link, then open a bidirectional stream to Master Port A.
    let (mut send, mut recv) = session.open_bi().await?;
    // Application protocol bytes go here (HTTP/2/gRPC/WebSocket or your own framing).
    let _ = (&mut send, &mut recv);

    session.shutdown().await;
    Ok(())
}
```

Pairing first with an invitation:

```rust
use std::path::Path;
use std::time::Duration;

let outcome = auctra_iroh::pair::redeem(
    "pair://<master-node-id>/?code=<code>&relays=https%3A%2F%2Frelay.example.com%2F",
    None,
    &[],
    Path::new(".auctra-iroh"),
    Duration::from_secs(30),
    None,
).await?;
println!("master={} relays={:?} direct={:?}", outcome.master_id, outcome.relays, outcome.direct);
```

The SDK returns the relays and direct addresses from the invitation; persist them with the master id (for example `0600` `peer.json`) if you want `iroh://<master-node-id>` reconnect without a new code.

## C ABI

`libauctra_iroh` exports the stable client ABI used by the legacy C# Remote GUI:

- `auctra_iroh_version()`
- `auctra_iroh_abi_version()`
- `auctra_iroh_pair(...)`
- `auctra_iroh_start_client(...)`
- `auctra_iroh_client_port(...)`
- `auctra_iroh_client_node_id(...)`
- `auctra_iroh_stop_client(...)`
- `auctra_iroh_free_string(...)`

Include [`include/auctra_iroh.h`](include/auctra_iroh.h). The loopback bridge requires a per-session `local_secret` (`AUCTRA2 <64-hex>\n`) before relaying; in-process Rust clients should prefer `ClientSession::start_direct` and `open_bi` instead of opening a local TCP port.

## Host sidecar

The host is normally started by `AuctraFlow.Master`, which supervises it as a child process for crash isolation. Manual invocation for debugging/tests:

```bash
AUCTRAFLOW_SIDECAR_SECRET="$(openssl rand -hex 32)" \
  ./target/release/auctra-iroh host \
  --data-dir ./state/iroh \
  --target 127.0.0.1:7443 \
  --control-listen 127.0.0.1:0 \
  --relays https://relay.example.com/
```

The host prints machine-readable markers such as `HOST:READY node=<z32> ...` and exposes a bearer-authenticated loopback control IPC to Master. It never binds a public TCP port; only the outbound QUIC endpoint is exposed through the relay/direct path.

## Security rules

- Never put broker credentials, daemon secrets, Master extension tokens, or `IROH_SERVICES_API_SECRET` in a client SDK binary.
- Treat `pair://` invitations and pairing codes as secrets; they are one-time, short-lived, and attempt-limited.
- Keep `client.key` and persisted peer metadata at mode `0600`; use the SDK's `keys::write_atomic_0600` helper for files you persist.
- The host checks the device allowlist before opening any TCP socket or relaying any byte.
- Revoking a device closes its live QUIC connections with `CLOSE_REVOKED`; clients must stop reconnecting until re-paired.
- The relay sees connection metadata, not application payloads; still keep it isolated from Master, daemon, and broker credentials.

## License and release status

This workspace is marked `Proprietary` and `publish = false` until the SDK distribution/licensing decision is finalized. See [docs/RELEASE.md](docs/RELEASE.md). GitHub Releases from `.github/workflows/sdk-release.yml` package the client SDK and header without publishing the internal host crate.

For LLM/agent usage, start with [`llms.txt`](llms.txt) and [`skills/auctra-iroh-client/SKILL.md`](skills/auctra-iroh-client/SKILL.md).

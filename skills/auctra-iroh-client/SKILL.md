---
name: auctra-iroh-client
description: Integrate, troubleshoot, or release the AuctraFlow auctra-iroh client SDK (Rust + C ABI) for authenticated remote QUIC sessions over iroh. Use when building a remote GUI/mobile/third-party client, pairing a device, handling relay/direct configuration, or packaging the SDK.
---

# AuctraFlow iroh client SDK

## Scope

- The public client SDK is the root `auctra-iroh` package and `libauctra_iroh` C ABI.
- `host/` (`auctra-iroh-host`, binary `auctra-iroh`) is an internal Master-side sidecar. Do not link or ship it as a client SDK.
- The relay (`iroh-relay`) is infrastructure only. One host per Master routes all services through Master Port A; extensions/services do not embed iroh.

## Hard rules

- Never put `IROH_SERVICES_API_SECRET`, broker credentials, daemon secrets, extension tokens, or Master sidecar secrets in a client SDK/binary.
- Treat `pair://` invitations and pairing codes as secrets; never log them.
- Use a fresh 64-hex `local_secret` for `ClientSession::start` loopback bridges; prefer `ClientSession::start_direct` + `open_bi` for new Rust clients.
- Keep identity keys and persisted peer metadata at `0600` (`keys::write_atomic_0600`).
- A `ClientEvent::Revoked` session is terminal: stop reconnecting until re-paired.
- Preserve the existing C ABI symbol names and `libauctra_iroh` filename for the legacy C# Remote GUI.

## Quick start

```rust
use std::net::SocketAddr;
use std::time::Duration;
use auctra_iroh::{ClientConfig, ClientSession, pair};

// 1. Pair once with a one-time invitation (code may be embedded in ?code=).
let outcome = pair::redeem(
    "pair://<master-node-id>/?code=<code>&relays=https%3A%2F%2Frelay.example.com%2F",
    None, &[], std::path::Path::new(".auctra-iroh"), Duration::from_secs(30), None,
).await?;

// 2. Persist outcome.master_id, outcome.relays, outcome.direct yourself with 0600.
// 3. Connect and open streams.
let session = ClientSession::start_direct(ClientConfig {
    data_dir: ".auctra-iroh".into(),
    target_node: outcome.master_id,
    listen: SocketAddr::from(([127, 0, 0, 1], 0)),
    relays: outcome.relays,
    direct: outcome.direct,
    services_secret: None,
    local_secret: None,
    relay_only: false,
}).await?;
let (mut send, mut recv) = session.open_bi().await?;
// write/read application protocol bytes here
session.shutdown().await;
```

## Key facts

- Invitation: `pair://<node>/?code=...&relays=...&direct=...` (optional `PAIRING:` prefix).
- ALPNs: `/auctra/pair/1`, `/auctra/rpc/1`; `PROTOCOL_VERSION = "auctra/1"`.
- Pairing: client sends `PAIR1 <code>\n`; host replies `OK <master-node-id>\n` or `ERR invalid|expired|locked|malformed\n`.
- Host allowlist check happens before any TCP socket or byte relay. Host writes `AUCTRA1 <secret> <peer-node-id>\n` to Master Port A.
- Close codes: `0x50` pairing closed, `0x51` unauthorized, `0x52` revoked.
- C ABI header: `include/auctra_iroh.h`; `auctra_iroh_abi_version()` returns `"1"`.
- Optional feature `iroh-services` is off by default in the client SDK; the host package enables it. For public clients use explicit relay URLs instead.

## Build and verify

```bash
cd auctra-iroh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release   # target/release/libauctra_iroh.* + target/release/auctra-iroh
```

## Docs

- `docs/SDK_GUIDE.md` — integration guide and troubleshooting.
- `docs/PROTOCOL.md` — exact wire contract and invitation grammar.
- `docs/RELAY_DEPLOYMENT.md` — GCP e2-micro relay setup and capacity warnings.
- `docs/RELEASE.md` — versioning, artifacts, licensing, and release checklist.
- `llms.txt` — compact machine-readable summary.

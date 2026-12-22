# SDK Release Guide

## Release boundary

Publish only the client SDK. The host sidecar is an internal server component.

| Artifact | Package | Public SDK? | Release channel |
| --- | --- | --- | --- |
| `libauctra_iroh` + `include/auctra_iroh.h` + docs | `auctra-iroh` | **Yes** | GitHub Release `iroh-sdk-vX.Y.Z` |
| `auctra-iroh` host sidecar binary | `auctra-iroh-host` | **No** | Shipped/signed with `AuctraFlow.Master` |
| `iroh-relay` container/config | infrastructure | **No** | Relay deployment (pinned image digest) |

The root workspace default build still produces both `target/release/libauctra_iroh.*` and `target/release/auctra-iroh` so existing Master/C# build scripts keep working. SDK release archives must include only client artifacts, header, examples, and docs.

## Versioning

- SDK package version: SemVer (`0.1.0` currently; treat pre-1.0 as unstable API).
- Wire protocol: `PROTOCOL_VERSION = "auctra/1"` in `src/proto.rs`; ALPNs `/auctra/pair/1` and `/auctra/rpc/1`.
- C ABI: `auctra_iroh_abi_version()` returns `"1"`; bump only for incompatible struct/signature changes.
- `iroh` dependency is currently `1.5.0`; upgrade only with integration tests and a compatibility note.
- Compatibility matrix to publish with every SDK release: SDK version ↔ minimum Master/host version ↔ protocol version ↔ `iroh` version. Host must support the previous protocol ALPN during a migration window when changing wire versions.

## Local verification

```bash
cd auctra-iroh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p auctra-iroh --no-default-features
cargo check -p auctra-iroh --features iroh-services
cargo build --release
test -f target/release/libauctra_iroh.so -o -f target/release/libauctra_iroh.dylib -o -f target/release/auctra_iroh.dll
test -x target/release/auctra-iroh
```

The integration tests use real iroh endpoints over loopback with relays disabled, plus host allowlist/pairing/revocation/relay behavior. No network access is required.

## Release workflow

`.github/workflows/sdk-release.yml` runs on `iroh-sdk-v*` tags (and manual dispatch):

1. **check** (Ubuntu): fmt, clippy, workspace tests, feature matrix (`iroh-services` off/on), release build of both client and host to verify output paths.
2. **package** matrix (Linux x86_64, macOS, Windows): build client-only `cargo build --release -p auctra-iroh --lib`; archive the platform library (`libauctra_iroh.so`/`.dylib` or `auctra_iroh.dll` plus import/static libs), `include/auctra_iroh.h`, README/docs/llms/examples; generate checksums.
3. **release**: collect archives and publish a GitHub Release with generated notes.

`.github/workflows/ci.yml` runs the same checks on push/PR.

## Packaging checklist

- [ ] Version in `Cargo.toml` matches tag (`iroh-sdk-vX.Y.Z`).
- [ ] `PROTOCOL_VERSION`, ALPNs, and `ABI_VERSION` are consistent with docs.
- [ ] `libauctra_iroh` exports the documented C symbols; header matches `src/ffi.rs` (`auctra_iroh_version`, `auctra_iroh_abi_version`, `auctra_iroh_pair`, `auctra_iroh_start_client`, `auctra_iroh_client_port`, `auctra_iroh_client_node_id`, `auctra_iroh_stop_client`, `auctra_iroh_free_string`).
- [ ] No host-only symbols/modules in the client crate; no host binary in SDK archive.
- [ ] No secrets in examples/docs; `services_secret` is null/None in public examples.
- [ ] License and third-party notices approved; currently workspace is `Proprietary` and `publish = false`.
- [ ] Artifacts checksummed and attached to the release; sign with your chosen artifact-signing system if available.
- [ ] `llms.txt` and `skills/auctra-iroh-client/SKILL.md` updated.
- [ ] Master/C#/terminal consumers pinned to the tagged SDK revision after green CI.

## Licensing decision

Current workspace metadata:

```toml
license = "Proprietary"
publish = false
```

`iroh` and `iroh-services` are `MIT OR Apache-2.0`; include their notices in any binary/source distribution. To publish to crates.io or an open-source SDK, explicitly choose and add a license file, update the package license/publish metadata, and add a `cargo publish` job. Until then, distribute signed source/binaries through GitHub Releases under the product's proprietary terms.

## Host and relay releases

- `auctra-iroh-host` is built by `auctra-core/scripts/build.sh` and installed next to `AuctraFlow.Master`. Keep its version aligned with the client SDK's protocol version.
- The host binary intentionally runs as a child process of Master for crash isolation; do not embed it into Master or publish it as a public client crate.
- Relay deployments pin `n0computer/iroh-relay:v1.5.0` (prefer digest pinning) and are independent of SDK tags; see [RELAY_DEPLOYMENT.md](RELAY_DEPLOYMENT.md).

# Wire Protocol (`auctra/1`)

This document defines the wire contract between the `auctra-iroh` client SDK and the Master-side `auctra-iroh host` sidecar. The ALPN identifiers are versioned; breaking changes require new ALPNs and a compatibility window.

## Identity and state

- Client identity: 32 raw Ed25519 secret bytes in `<data_dir>/client.key`, written atomically with mode `0600` on Unix. The node id is the z-base-32 representation of the public endpoint id.
- Master identity: `<state_dir>/master.key` (same format) owned by the host sidecar.
- Allowlist: `<state_dir>/authorized_devices.json`, a JSON array of z-base-32 endpoint ids. Missing file means empty; malformed file is fatal.
- Pairing window: in-memory on the host. Only the SHA-256 digest of the 12-character Crockford pairing code is retained. Defaults from control IPC: TTL 900 seconds (clamped 10–1800), 3 shared attempts (clamped 1–10). A successful redemption does not close the window; it increments the enrolled count.
- Peer metadata (`peer.json`) is a client/application convention, not written by the SDK. Clients should persist `master_id`, `relays`, and `direct` with `0600` permissions if they support `iroh://` reconnect without a new invitation.

## ALPNs

| ALPN | Purpose |
| --- | --- |
| `/auctra/pair/1` | One-time pairing exchange |
| `/auctra/rpc/1` | Bidirectional streams relayed to Master Port A |

Protocol version constant: `auctra/1` (`auctra_iroh::PROTOCOL_VERSION`).

## Pairing exchange (`/auctra/pair/1`)

1. Client opens a QUIC connection to the Master node id using the invitation/configured relays and direct addresses.
2. Client opens one bidirectional stream and writes exactly one UTF-8 line, newline-terminated:

   ```text
   PAIR1 <code>\n
   ```

3. Host requires an open, unexpired pairing window. If none is open it closes the connection with application code `CLOSE_PAIRING_CLOSED` (`0x50`), reason `"pairing window closed"`.
4. Host reads the line with a 256-byte cap and 10-second timeout.
5. Host replies on the stream:

   | Reply | Meaning |
   | --- | --- |
   | `OK <master-node-id>\n` | Code accepted; peer endpoint id added to the allowlist |
   | `ERR invalid\n` | Wrong code; shared attempt budget decremented |
   | `ERR expired\n` | Pairing window expired |
   | `ERR locked\n` | Attempt budget exhausted / window closed |
   | `ERR malformed\n` | Line did not start with `PAIR1 ` or exceeded limits |

6. Client treats `OK <id>` as `PairOutcome { master_id, relays, direct }`. A transport error before a reply maps to `pairing window closed` (the host closes on closed window) or `timeout`.

The pairing code is sensitive. Do not log it or include it in diagnostics.

## RPC relay (`/auctra/rpc/1`)

1. Client connects with ALPN `/auctra/rpc/1`.
2. Host checks `state.allowlist.contains(peer_id)` **before** opening any TCP socket or relaying any byte.
   - Unauthorized peers are closed with `CLOSE_UNAUTHORIZED` (`0x51`), reason `"unauthorized"`.
3. For each client-opened bidirectional stream, the host opens a fresh TCP connection to Master's loopback Port A (`--target`, default `127.0.0.1:7443`) and writes the preamble:

   ```text
   AUCTRA1 <64-hex-sidecar-secret> <peer-node-id-z32>\n
   ```

4. The host relays bytes bidirectionally with half-close propagation:
   - normal EOF from one side becomes FIN to the other side; the opposite direction drains;
   - the first I/O error resets the QUIC send side and drops the TCP socket;
   - cancellation/revocation resets both transports.
5. Master validates `AUCTRA1` and routes streams on Port A. The sidecar never routes directly to extension app ports.

Close codes:

| Code | Constant | Meaning |
| --- | --- | --- |
| `0x50` | `CLOSE_PAIRING_CLOSED` | Pairing window closed / malformed pairing |
| `0x51` | `CLOSE_UNAUTHORIZED` | Peer not in allowlist or unknown ALPN |
| `0x52` | `CLOSE_REVOKED` | Device revoked; terminal for this session |

Revocation removes the peer from the allowlist and closes all active connections with `CLOSE_REVOKED`. A client receiving `CLOSE_REVOKED` must stop reconnecting until re-paired.

## Local loopback bridge (`AUCTRA2`)

Only for `ClientSession::start` / legacy C ABI clients:

- The client binds `127.0.0.1:<listen_port>` (or port `0` for an OS-assigned port).
- Before relaying a local TCP socket, the client reads one line with a 10-second timeout and 256-byte cap:

  ```text
  AUCTRA2 <64-hex-local-secret>\n
  ```

- Comparison is constant-time. Missing/wrong lines drop the socket. A missing secret is accepted only for local diagnostics and logs `[iroh-client] no local secret; loopback relay is open`.
- Each accepted local socket opens one QUIC bidirectional stream on the `/auctra/rpc/1` connection and relays bytes (no `AUCTRA1` preamble from client; host writes it toward Master).

`ClientSession::start_direct` skips this listener entirely; `port` is `0`.

## Invitation grammar

Accepted forms:

```text
PAIRING:pair://<node>/?code=<code>&relays=<list>&direct=<list>
pair://<node>/?code=<code>&relays=<list>&direct=<list>
pair://<node>
```

- `node` is the Master endpoint id (z-base-32), trailing `/` trimmed.
- Query parameters are percent-decoded; `+` decodes to space.
- `relays` (alias `relay`) is a comma-separated list of relay URLs.
- `direct` is a comma-separated list of `ip:port` addresses.
- Unknown query parameters are ignored.
- A `code` argument to `redeem` overrides the URI code. If neither exists, pairing fails with `no pairing code: pass a code or embed ?code= in the URI`.
- Relay precedence: explicit `extra_relays` first, then invitation relays. If no relays and no services secret are present, the endpoint uses the n0 default preset; if explicit relays are present without a services secret, it uses a custom relay mode.
- `relay_only` disables IP transports and ignores direct addresses for dialing.

## Endpoint selection

| Configuration | Endpoint preset |
| --- | --- |
| `services_secret` present (`iroh-services` feature enabled) | n0 preset with project token and optional relay override |
| `services_secret` present without feature | Error: feature not enabled |
| No services secret, explicit `relays` non-empty | `RelayMode::custom(relays)` |
| No services secret, no relays, no direct | n0 default preset |
| `relay_only` | Remove all IP transports from whichever endpoint was built |

The host sidecar additionally advertises loopback/LAN direct addresses unless `--relay-only` is set.

## Versioning rules

- Bump an ALPN path segment (`/auctra/rpc/2`, `/auctra/pair/2`) for incompatible wire changes.
- Keep `PROTOCOL_VERSION` in `src/proto.rs` synchronized with the wire docs.
- Bump the C ABI version only for incompatible C struct/signature changes; add new functions/fields compatibly where possible.
- The host may accept the previous ALPN version during a defined migration window; clients should negotiate only ALPNs they implement.

# Relay Deployment Guide (GCP e2-micro)

The relay is **infrastructure**, not part of the client SDK. It provides QUIC relaying and QUIC address discovery for clients that cannot establish a direct path. It must not run Master, the broker daemon, Garnet, extension tokens, or broker credentials.

`auctra-iroh` is built against `iroh = 1.5.0`; run the matching `n0computer/iroh-relay:v1.5.0` image (pin by digest in production).

## Topology

```text
Trading host (Master + auctra-iroh host)  ──outbound QUIC──▶ relay VM (GCP e2-micro)
Remote GUI / mobile client (client SDK)   ──outbound QUIC──▶ relay VM
```

The relay is stateless with respect to AuctraFlow application state. It forwards encrypted QUIC packets and helps endpoints learn their public address. It cannot read application payloads.

## GCP firewall and DNS

Required public ingress (both GCP VPC firewall and guest firewall must allow):

| Port | Protocol | Purpose |
| --- | --- | --- |
| 80 | TCP | ACME HTTP-01 certificate challenge |
| 443 | TCP | Relay TLS and WebSocket fallback |
| 7842 | UDP | QUIC address discovery (iroh-relay 1.5.0 has no STUN/3478 listener) |

- Reserve a **static external IP** and point a DNS A record at it.
- Do **not** proxy the hostname through Cloudflare orange-cloud or another QUIC-terminating proxy; QUIC/WebSocket upgrades break.
- Keep SSH restricted to the operator; do not expose metrics publicly.
- The existing `iroh-services/oracle-relay` scripts are Oracle Cloud-specific (`apt/dnf` + Oracle instance firewall handling). Do not run them unchanged on GCP. Use GCP VPC firewall rules and a normal Docker/systemd deployment.

Example (review names/region before running):

```bash
gcloud compute addresses create auctra-iroh-relay-ip --region=us-central1
gcloud compute firewall-rules create auctra-iroh-relay \
  --allow=tcp:80,tcp:443,udp:7842 \
  --source-ranges=0.0.0.0/0 \
  --target-tags=auctra-iroh-relay
```

Attach the `auctra-iroh-relay` network tag to the instance and confirm the guest firewall does not reject the same ports.

## Relay configuration

Minimal `/etc/iroh-relay/config.toml` shape (rendered with your hostname):

```toml
http_bind_addr = "[::]:80"
enable_quic_addr_discovery = true
enable_metrics = false

[tls]
https_bind_addr = "[::]:443"
quic_bind_addr = "[::]:7842"
hostname = "relay.example.com"
cert_mode = "LetsEncrypt"
cert_dir = "/var/lib/iroh-relay/certs"
contact = "ops@example.com"
```

Example `docker-compose.yml`:

```yaml
services:
  iroh-relay:
    image: n0computer/iroh-relay:v1.5.0   # pin by @sha256:<digest> in production
    container_name: iroh-relay
    network_mode: host
    restart: unless-stopped
    command: ["iroh-relay", "--config-path", "/etc/iroh-relay/config.toml"]
    volumes:
      - ./config.relay.generated.toml:/etc/iroh-relay/config.toml:ro
      - ./certs:/var/lib/iroh-relay/certs
```

Verify from outside:

```bash
curl --fail https://relay.example.com/healthz
```

The health endpoint is on the TLS listener (443), not port 80.

## Point host and clients at the relay

Host (Master normally passes `--iroh-relays` to the sidecar; manual invocation):

```bash
./target/release/auctra-iroh host \
  --data-dir ./state/iroh \
  --target 127.0.0.1:7443 \
  --control-listen 127.0.0.1:0 \
  --relays https://relay.example.com/
```

Master option:

```text
AuctraFlow.Master --iroh-relays https://relay.example.com/
```

The host/Master pairing console puts the relay list into `pair://...&relays=...`. Clients that redeem the invitation inherit it; persist `outcome.relays` with the master id for `iroh://` reconnect. Clients can also override with `ClientConfig.relays` or `auctra-iroh client --relays`.

Do not ship `IROH_SERVICES_API_SECRET` in a client SDK. For public SDK clients, use explicit relay URLs (custom relay mode). The optional `iroh-services` feature is for trusted host/project integrations; the host package enables it.

## Relay-only vs direct upgrade

- Normal operation leaves IP transports enabled. Clients start through the relay when needed and can upgrade to a direct QUIC path; direct traffic does not consume relay bandwidth.
- `relay_only` removes every IP transport. Use it for restricted-network deployments and diagnostics, not as the default for high-volume streaming.
- Host logs include path summaries (`relay`/`direct`, tx/rx bytes, RTT) and selected-path changes. Use them to verify which path actually carries application data.

## Capacity warning for GCP e2-micro

GCP Always Free e2-micro is attractive for pairing/rendezvous and light fallback, but verify current quotas before production:

- Always Free e2-micro is limited to specific US regions; users in Taiwan may see higher relay latency.
- Free network egress is very small (classically 1 GB/month; check current GCP terms). Orderflow/terminal streaming over a relay-only path can exhaust it quickly.
- Set a budget alert and monitor relay egress. For production latency and bandwidth, use a paid Asia-region VM or add a second relay.
- One relay is a single point of failure. Include alternate relay URLs in production invitations/configurations when availability matters.

## Security checklist

- Relay VM holds no Master state, broker credentials, extension tokens, or signing keys.
- TLS certificate issuance uses port 80; keep port 80 open only for ACME if possible after issuance.
- Keep metrics disabled or bound to loopback/private monitoring.
- Use a dedicated service account and least-privilege firewall; automate OS/container updates.
- Log connection metadata minimally; do not log payloads or pairing codes.
- Rotate/revoke devices on Master, not on the relay; the relay is not an authorization authority.

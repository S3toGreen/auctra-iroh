//! Endpoint construction shared by all three modes.

use anyhow::{Context, Result};
use iroh::{Endpoint, RelayMode, RelayUrl, SecretKey, endpoint::presets};

/// Environment variable the iroh-services preset reads, so the same secret works for every sidecar
/// process without threading it through a command line.
pub const SERVICES_SECRET_ENV: &str = iroh_services::api_secret::API_SECRET_ENV_VAR_NAME;

/// Resolves the project API secret: an explicit `--iroh-services-secret` wins over the environment.
pub fn services_secret(explicit: Option<&str>) -> Option<String> {
    if let Some(value) = explicit {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    std::env::var(SERVICES_SECRET_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Splits a comma-separated argument value: trims each part and drops empties.
pub fn split_csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parses a comma-separated relay list. Empty means "use the n0 default relays".
pub fn parse_relays(values: &[String]) -> Result<Vec<RelayUrl>> {
    let mut urls = Vec::new();
    for value in values {
        for part in split_csv(value) {
            let url: RelayUrl = part
                .parse()
                .with_context(|| format!("invalid relay url {part}"))?;
            urls.push(url);
        }
    }
    Ok(urls)
}

/// Builds the production endpoint.
///
/// Three configurations, in order of precedence:
///
/// 1. **iroh-services project secret** (`--iroh-services-secret` or `IROH_SERVICES_API_SECRET`):
///    the preset applies `presets::N0`, overlays the relay map (the public n0 relays unless
///    `--relays` is given) and attaches a project access token scoped to this endpoint's key, which
///    raises the relay bandwidth and attributes the traffic to the project.
/// 2. **Explicit relay list** (`--relays`): the relay URLs travel inside the `EndpointAddr`, so no
///    address lookup is needed and none is configured.
/// 3. **Nothing**: `presets::N0`, i.e. the public n0 relays plus the DNS/pkarr lookup without which
///    a bare `pair://<node>` URI cannot be resolved at all.
///
/// `relay_only` removes every IP transport, so the endpoint can reach peers exclusively through the
/// relay. Used to prove the relay path (and by operators behind a UDP policy that forbids direct
/// peer traffic); with it, advertising direct addresses would be a lie, so the host publishes none.
pub async fn build_endpoint_with_policy(
    secret: SecretKey,
    alpns: Vec<Vec<u8>>,
    relays: &[RelayUrl],
    services_secret: Option<&str>,
    relay_only: bool,
) -> Result<Endpoint> {
    let builder = if let Some(api_secret) = services_secret {
        let mut preset = iroh_services::preset()
            .secret_key(secret)
            .api_secret_from_str(api_secret)
            .map_err(|err| anyhow::anyhow!("invalid iroh-services API secret: {err}"))?;

        if !relays.is_empty() {
            preset = preset
                .relays(relays.iter().map(|url| url.to_string()))
                .map_err(|err| anyhow::anyhow!("invalid relay url for iroh-services: {err}"))?;
        }

        let preset = preset
            .build()
            .map_err(|err| anyhow::anyhow!("building the iroh-services preset: {err}"))?;
        Endpoint::builder(preset)
    } else if relays.is_empty() {
        Endpoint::builder(presets::N0).secret_key(secret)
    } else {
        Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .relay_mode(RelayMode::custom(relays.iter().cloned()))
    };

    let builder = if relay_only {
        builder.clear_ip_transports()
    } else {
        builder
    };

    let endpoint = builder
        .alpns(alpns)
        .bind()
        .await
        .context("binding iroh endpoint")?;
    Ok(endpoint)
}

pub async fn build_endpoint_with(
    secret: SecretKey,
    alpns: Vec<Vec<u8>>,
    mode: RelayMode,
) -> Result<Endpoint> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .alpns(alpns)
        .relay_mode(mode)
        .bind()
        .await
        .context("binding iroh endpoint")?;
    Ok(endpoint)
}

/// One-line description of every open QUIC path of `conn`, with the byte counters the endpoint
/// actually sent and received on each. This is the ground truth an operator (or a relay dashboard)
/// is compared against: `relay` means the bytes crossed the relay, `direct` means they did not.
pub fn summarize_paths(conn: &iroh::endpoint::Connection) -> String {
    let mut parts = Vec::new();
    for path in conn.paths().iter() {
        let stats = path.stats();
        parts.push(format!(
            "{}{} {} tx={}B rx={}B rtt={}ms",
            if path.is_relay() { "relay" } else { "direct" },
            if path.is_selected() { "*" } else { "" },
            path.remote_addr(),
            stats.udp_tx.bytes,
            stats.udp_rx.bytes,
            stats.rtt.as_millis(),
        ));
    }

    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(" | ")
    }
}

/// Logs the path whenever the selected transport changes (relay → direct upgrade, or the reverse).
/// A peer that starts on the relay and is upgraded keeps both paths open, so the transition is the
/// interesting event; per-path byte counters are printed with it.
pub fn spawn_path_watcher(conn: iroh::endpoint::Connection, tag: &'static str) {
    spawn_path_watcher_with(conn, tag, |msg| {
        println!("{msg}");
    });
}

/// As [`spawn_path_watcher`], but routes formatted path lines through `on_log` instead of stdout.
pub fn spawn_path_watcher_with(
    conn: iroh::endpoint::Connection,
    tag: &'static str,
    on_log: impl Fn(String) + Send + 'static,
) {
    /// A relay→direct upgrade changes the selected path; byte counters move continuously, so those
    /// are reported on a slow heartbeat instead of every tick.
    const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(30);

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Seed from the connection: the caller prints this same summary when it connects, so an
        // empty seed reprinted the whole line on the first tick, two seconds later. Seeded, the
        // first line this watcher prints is a real change (an upgrade) or the heartbeat.
        let mut last = summarize_paths(&conn);
        let mut last_kind = selected_kind(&conn);
        let mut last_log = std::time::Instant::now();
        loop {
            tokio::select! {
                _ = conn.closed() => {
                    on_log(format!("[iroh] {tag} closed; last paths: {last}"));
                    break;
                }
                _ = ticker.tick() => {
                    let summary = summarize_paths(&conn);
                    if summary == last {
                        continue;
                    }
                    let kind = selected_kind(&conn);
                    let upgraded = kind != last_kind;
                    if upgraded || last_log.elapsed() >= HEARTBEAT {
                        let label = if upgraded { "paths changed" } else { "paths" };
                        on_log(format!("[iroh] {tag} {label}: {summary}"));
                        last_log = std::time::Instant::now();
                    }
                    last = summary;
                    last_kind = kind;
                }
            }
        }
    });
}

/// `relay` / `direct` for the path currently selected for application data.
fn selected_kind(conn: &iroh::endpoint::Connection) -> String {
    conn.paths()
        .iter()
        .find(|path| path.is_selected())
        .map(|path| if path.is_relay() { "relay" } else { "direct" }.to_string())
        .unwrap_or_default()
}

/// Parses comma-separated socket addresses (`ip:port`) for direct dialing on a LAN or on the same
/// host, where a relay/DNS round trip is pointless.
pub fn parse_direct(values: &[String]) -> Result<Vec<std::net::SocketAddr>> {
    let mut addrs = Vec::new();
    for value in values {
        for part in value.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let addr: std::net::SocketAddr = part
                .parse()
                .with_context(|| format!("invalid direct address {part}"))?;
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

/// Addresses a peer can dial directly, without a relay: loopback first, then each non-loopback IPv4
/// interface carrying the endpoint's bound UDP port. Only unicast, routable addresses are listed.
#[cfg(feature = "host")]
pub fn direct_addresses(endpoint: &Endpoint) -> Vec<std::net::SocketAddr> {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // Prefer IPv4 sockets: a peer that only knows an IPv4 address can reach them, and they carry the
    // same port for loopback and LAN dialing. IPv6-only hosts fall back to every bound socket.
    let bound = endpoint.bound_sockets();
    let mut ports: Vec<u16> = bound
        .iter()
        .filter(|addr| addr.is_ipv4())
        .map(|addr| addr.port())
        .collect();
    if ports.is_empty() {
        ports = bound.iter().map(|addr| addr.port()).collect();
    }
    ports.sort_unstable();
    ports.dedup();

    let mut out: Vec<SocketAddr> = ports
        .iter()
        .map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port))
        .collect();

    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return out;
    };
    let mut seen: HashSet<Ipv4Addr> = HashSet::new();
    for interface in interfaces {
        if interface.is_loopback() {
            continue;
        }
        let IpAddr::V4(address) = interface.ip() else {
            continue;
        };
        if address.is_link_local() || address.is_unspecified() || !seen.insert(address) {
            continue;
        }
        for port in &ports {
            out.push(SocketAddr::new(IpAddr::V4(address), *port));
        }
    }
    out
}

/// Dials `target` with explicit addresses when available, otherwise lets the address lookup
/// service (n0 DNS) resolve the endpoint.
pub fn endpoint_addr(
    target: iroh::EndpointId,
    relays: &[RelayUrl],
    direct: &[std::net::SocketAddr],
) -> iroh::EndpointAddr {
    if relays.is_empty() && direct.is_empty() {
        return iroh::EndpointAddr::new(target);
    }
    iroh::EndpointAddr::from_parts(
        target,
        relays
            .iter()
            .cloned()
            .map(iroh::TransportAddr::Relay)
            .chain(direct.iter().copied().map(iroh::TransportAddr::Ip)),
    )
}

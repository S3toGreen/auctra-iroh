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

/// Parses a comma-separated relay list. Empty means "use the n0 default relays".
pub fn parse_relays(values: &[String]) -> Result<Vec<RelayUrl>> {
    let mut urls = Vec::new();
    for value in values {
        for part in value.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let url: RelayUrl = part
                .parse()
                .with_context(|| format!("invalid relay url {part}"))?;
            urls.push(url);
        }
    }
    Ok(urls)
}

pub fn relay_mode(urls: &[RelayUrl]) -> RelayMode {
    if urls.is_empty() {
        RelayMode::Default
    } else {
        RelayMode::custom(urls.iter().cloned())
    }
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
pub async fn build_endpoint(
    secret: SecretKey,
    alpns: Vec<Vec<u8>>,
    relays: &[RelayUrl],
    services_secret: Option<&str>,
) -> Result<Endpoint> {
    build_endpoint_with_policy(secret, alpns, relays, services_secret, false).await
}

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

/// Dashboard name for this endpoint role: `auctraflow-<role>@<hostname>`, which is what the
/// iroh-services endpoint list shows next to the node id.
pub fn reporting_name(role: &str) -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default();
    let host = host.trim();
    let name = if host.is_empty() {
        format!("auctraflow-{role}")
    } else {
        format!("auctraflow-{role}@{host}")
    };
    name.chars().take(128).collect()
}

/// Registers this endpoint with iroh-services so the project dashboard lists it and its traffic.
///
/// `preset()` only authenticates the relay; it does not report anything, which is why an endpoint
/// can be happily relaying while the dashboard shows nothing. The client below is the reporter: it
/// authenticates with the same API secret, sets the display name, and pushes endpoint metrics on an
/// interval. The task owns the client for the process lifetime (dropping the client aborts the
/// actor) and parks; a failure is logged once and never affects ingress.
pub fn spawn_reporting(endpoint: Endpoint, secret: String, role: &'static str) {
    tokio::spawn(async move {
        let name = reporting_name(role);
        let built = iroh_services::Client::builder(&endpoint)
            .api_secret_from_str(&secret)
            .and_then(|builder| builder.name(name.clone()));
        let client = match built {
            Ok(builder) => match builder.build().await {
                Ok(client) => client,
                Err(err) => {
                    println!("[iroh] iroh-services: dashboard reporting unavailable: {err:#}");
                    return;
                }
            },
            Err(err) => {
                println!("[iroh] iroh-services: dashboard reporting unavailable: {err:#}");
                return;
            }
        };

        // `ping` proves the backend accepted the capability, unlike a lazily failing actor.
        match client.ping().await {
            Ok(_) => println!(
                "[iroh] iroh-services: endpoint {name} registered (metrics pushed to the dashboard)"
            ),
            Err(err) => {
                println!("[iroh] iroh-services: endpoint {name} registered, ping failed: {err:#}")
            }
        }

        // Park: `client` must outlive this task, and the task must outlive the endpoint.
        let _keep = client;
        std::future::pending::<()>().await
    });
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
    /// A relay→direct upgrade changes the selected path; byte counters move continuously, so those
    /// are reported on a slow heartbeat instead of every tick.
    const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(30);

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last = String::new();
        let mut last_kind = String::new();
        let mut last_log = std::time::Instant::now();
        loop {
            tokio::select! {
                _ = conn.closed() => {
                    println!("[iroh] {tag} closed; last paths: {last}");
                    break;
                }
                _ = ticker.tick() => {
                    let summary = summarize_paths(&conn);
                    if summary == last {
                        continue;
                    }
                    let kind = selected_kind(&conn);
                    let upgraded = !last.is_empty() && kind != last_kind;
                    if last.is_empty() || upgraded || last_log.elapsed() >= HEARTBEAT {
                        let label = if last.is_empty() {
                            "paths"
                        } else if upgraded {
                            "paths changed"
                        } else {
                            "paths"
                        };
                        println!("[iroh] {tag} {label}: {summary}");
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

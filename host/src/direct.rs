//! Direct-address discovery used by the host sidecar to advertise LAN/loopback paths.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use iroh::Endpoint;

/// Addresses a peer can dial directly, without a relay: loopback first, then each non-loopback IPv4
/// interface carrying the endpoint's bound UDP port. Only unicast, routable addresses are listed.
pub(crate) fn direct_addresses(endpoint: &Endpoint) -> Vec<SocketAddr> {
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

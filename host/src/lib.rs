//! Master-side host sidecar: authorization gate, pairing window, control IPC, and relay
//! toward Master's loopback Port A.
//!
//! This package is an internal server component. It is not part of the public client SDK.

pub mod allowlist;
pub mod cli;
pub mod control;
pub mod direct;
pub mod host;

pub use cli::run_client;
pub use host::{HostArgs, run_host};

/// Environment variable the host/CLI reads for the iroh-services project preset.
pub const SERVICES_SECRET_ENV: &str = "IROH_SERVICES_API_SECRET";

/// Resolves the host/CLI project API secret: an explicit value wins over the environment.
///
/// This intentionally lives in the host package, never in the client SDK.
pub fn resolve_services_secret(explicit: Option<&str>) -> Option<String> {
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

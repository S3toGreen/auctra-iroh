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

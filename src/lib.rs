//! Client-side and host-side primitives of the `auctra-iroh` sidecar.

pub mod allowlist;
pub mod client;
pub mod control;
pub mod ffi;
pub mod host;
pub mod keys;
pub mod log;
pub mod pair;
pub mod proto;
pub mod relay;

pub use client::{ClientConfig, ClientEvent, ClientSession, run_client};
pub use host::{HostArgs, run_host};
pub use pair::{PairArgs, run_pair};
pub mod net;

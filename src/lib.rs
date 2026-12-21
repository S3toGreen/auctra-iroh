//! Client-side and host-side primitives of the `auctra-iroh` sidecar.

#[cfg(feature = "host")]
pub mod allowlist;
pub mod client;
#[cfg(feature = "host")]
pub mod control;
pub mod ffi;
#[cfg(feature = "host")]
pub mod host;
pub mod keys;
pub mod log;
pub mod net;
pub mod pair;
pub mod proto;
pub mod relay;

#[cfg(feature = "host")]
pub use client::run_client;
pub use client::{ClientConfig, ClientEvent, ClientSession};
#[cfg(feature = "host")]
pub use host::{HostArgs, run_host};
pub use pair::{PairArgs, run_pair};

//! AuctraFlow client SDK for authenticated remote QUIC sessions over iroh.
//!
//! This crate is the **client-side** transport SDK. The Master-side host sidecar is
//! intentionally a separate, internal package (`auctra-iroh-host`); clients never need
//! host, allowlist, or control IPC code.

pub mod client;
pub mod ffi;
pub mod keys;
pub mod log;
pub mod net;
pub mod pair;
pub mod proto;
pub mod relay;

pub use client::{ClientConfig, ClientEvent, ClientSession};
pub use pair::{
    Invitation, PairArgs, PairFailure, PairOutcome, parse_invitation, redeem, run_pair,
};
pub use proto::PROTOCOL_VERSION;

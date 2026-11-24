//! ALPN identifiers and the `AUCTRA1` line preamble shared by host and Master.

use iroh::EndpointId;

/// Ordered-stream RPC: byte stream relayed onto Master's remote (Port A) listener.
pub const ALPN_RPC: &[u8] = b"/auctra/rpc/1";
/// One-time pairing exchange.
pub const ALPN_PAIR: &[u8] = b"/auctra/pair/1";

/// Close codes used on the app layer (QUIC application error codes).
pub const CLOSE_PAIRING_CLOSED: u32 = 0x50;
pub const CLOSE_UNAUTHORIZED: u32 = 0x51;
pub const CLOSE_REVOKED: u32 = 0x52;

/// The exact line the host writes toward Kestrel before relaying bytes.
///
/// Kestrel's `Auctra1ConnectionMiddleware` consumes and validates it, then pins the peer identity
/// on the connection so MagicOnion filters can trust `IrohPeerFeature`.
pub fn auctra1_line(secret_hex: &str, node_id: &EndpointId) -> String {
    format!("AUCTRA1 {secret_hex} {}\n", node_id.to_z32())
}

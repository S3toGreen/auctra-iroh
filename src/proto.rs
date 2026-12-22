//! ALPN identifiers and the `AUCTRA1` line preamble shared by host and Master.

use iroh::EndpointId;

/// Wire protocol version shared by the client SDK and the host sidecar.
pub const PROTOCOL_VERSION: &str = "auctra/1";

/// Ordered-stream RPC: byte stream relayed onto Master's remote (Port A) listener.
pub const ALPN_RPC: &[u8] = b"/auctra/rpc/1";

/// One-time pairing exchange.
pub const ALPN_PAIR: &[u8] = b"/auctra/pair/1";

/// Local handshake line a client's loopback listener requires before relaying a socket.
///
/// The client listener is otherwise an unauthenticated bridge into Master's admin plane: anything
/// that finds the port would get the host's admin preamble. The in-process ControlApp transport
/// generates a fresh secret per session; the gRPC channel sends this line before the HTTP/2
/// preface, and the client drops the socket when the line is missing or wrong.
pub const AUCTRA2: &str = "AUCTRA2";

/// The exact line (newline included) the client listener expects.
pub fn auctra2_line(secret_hex: &str) -> String {
    format!("{AUCTRA2} {secret_hex}\n")
}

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

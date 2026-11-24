//! Half-close-correct bidirectional relay between a QUIC bi-stream and a TCP socket.
//!
//! Both copies run under `tokio::try_join!`: a normal end of one direction propagates as a FIN and
//! lets the opposite direction drain (`tcp_tx.shutdown()` finishes toward TCP, `send.finish()`
//! finishes toward QUIC), while the first I/O error drops the sibling immediately — otherwise a
//! reset QUIC stream whose TCP peer keeps writing would hang the task forever. Cancellation
//! (revocation) resets both transports.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// Relays exactly one QUIC bi-stream onto a fresh TCP connection to `target`.
///
/// `preamble` is written to the TCP socket before any relayed byte; the host mode uses it to prove
/// the peer identity to Master's Kestrel listener. The client mode passes `None`.
pub async fn relay_stream(
    send: SendStream,
    recv: RecvStream,
    target: SocketAddr,
    preamble: Option<&str>,
    token: &CancellationToken,
) -> Result<()> {
    let tcp = TcpStream::connect(target)
        .await
        .with_context(|| format!("connecting {target}"))?;
    relay_tcp(send, recv, tcp, preamble, token).await
}

/// Relays onto an already-connected TCP socket (client mode: the socket came from the local
/// listener).
pub async fn relay_tcp(
    send: SendStream,
    recv: RecvStream,
    tcp: TcpStream,
    preamble: Option<&str>,
    token: &CancellationToken,
) -> Result<()> {
    let mut tcp = tcp;
    let _ = tcp.set_nodelay(true);
    if let Some(line) = preamble {
        tcp.write_all(line.as_bytes()).await?;
        tcp.flush().await?;
    }
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();
    let mut send = send;
    let mut recv = recv;

    let to_tcp = async {
        let result = tokio::io::copy(&mut recv, &mut tcp_tx).await;
        let _ = tcp_tx.shutdown().await;
        result
    };
    let to_quic = async {
        let result = tokio::io::copy(&mut tcp_rx, &mut send).await;
        let _ = send.finish();
        result
    };

    tokio::select! {
        _ = token.cancelled() => {
            let _ = send.reset(VarInt::from_u32(0));
            bail!("revoked");
        }
        result = async { tokio::try_join!(to_tcp, to_quic) } => {
            match result {
                Ok(_) => Ok(()),
                Err(err) => {
                    // Drop both halves now: this resets the QUIC send side and closes the TCP
                    // socket, so the peer sees the failure instead of a half-open stream.
                    let _ = send.reset(VarInt::from_u32(0));
                    Err(err).context("relaying stream")
                }
            }
        }
    }
}

/// Reads one `\n`-terminated UTF-8 line from a QUIC receive stream with a hard byte cap and a
/// deadline. The terminator is stripped; a stream that ends without one yields whatever arrived.
pub async fn read_line(recv: &mut RecvStream, max_bytes: usize, dur: Duration) -> Result<String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 512];
    let deadline = tokio::time::Instant::now() + dur;
    loop {
        if buf.contains(&b'\n') {
            break;
        }
        if buf.len() > max_bytes {
            bail!("line exceeds {max_bytes} bytes");
        }
        let read = tokio::time::timeout_at(deadline, recv.read(&mut chunk))
            .await
            .context("timed out waiting for line")?
            .context("reading line")?;
        match read {
            None | Some(0) => break,
            Some(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    if buf.len() > max_bytes {
        bail!("line exceeds {max_bytes} bytes");
    }
    let line = match buf.iter().position(|b| *b == b'\n') {
        Some(pos) => &buf[..pos],
        None => &buf[..],
    };
    let line = String::from_utf8(line.to_vec()).context("line is not utf-8")?;
    Ok(line.trim_end_matches('\r').to_string())
}

/// Closes a connection with an application error code and a reason string.
pub fn close(conn: &Connection, code: u32, reason: &str) {
    conn.close(VarInt::from_u32(code), reason.as_bytes());
}

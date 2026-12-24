//! Pair mode: redeem a `pair://` URI (or node id + code) against a host's one-time window.
//!
//! [`redeem`] is the whole exchange; the `pair` subcommand and the ControlApp FFI both call it.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::{EndpointId, SecretKey};

use crate::keys::load_or_generate_key;
use crate::net;
use crate::proto::ALPN_PAIR;
use crate::relay;

pub struct PairArgs {
    pub data_dir: PathBuf,
    pub uri: String,
    pub code: Option<String>,
    pub relays: Vec<String>,
    pub services_secret: Option<String>,
    /// Remove every IP transport: the host is reached through the relay only.
    pub relay_only: bool,
}

/// A redeemed invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairOutcome {
    pub master_id: String,
    pub relays: Vec<String>,
    pub direct: Vec<String>,
}

/// Why pairing failed, as the operator-facing reason (`invalid`, `expired`, `locked`,
/// `pairing window closed`, `timeout`, or the host's own text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairFailure {
    pub reason: String,
}

impl PairFailure {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl fmt::Display for PairFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for PairFailure {}

pub async fn run_pair(args: PairArgs) -> Result<i32> {
    match redeem_with_policy(
        &args.uri,
        args.code.as_deref(),
        &args.relays,
        &args.data_dir,
        Duration::from_secs(30),
        args.services_secret.as_deref(),
        args.relay_only,
    )
    .await
    {
        Ok(outcome) => {
            crate::log::raw(&format!(
                "PAIR:OK {{\"masterId\":\"{}\",\"paired\":true}}",
                outcome.master_id
            ));
            Ok(0)
        }
        Err(failure) => {
            crate::log::raw(&format!("PAIR:FAIL {}", failure.reason));
            Ok(1)
        }
    }
}

/// Redeems `uri` (or `node` + `code`) and returns the master's node id.
///
/// `relays` in the URI are used in addition to an explicitly supplied project secret / the
/// default relays, so a client paired with a custom relay set keeps using it on every later
/// connect.
pub async fn redeem(
    uri: &str,
    code: Option<&str>,
    extra_relays: &[String],
    data_dir: &Path,
    timeout: Duration,
    services_secret: Option<&str>,
) -> Result<PairOutcome, PairFailure> {
    redeem_with_policy(
        uri,
        code,
        extra_relays,
        data_dir,
        timeout,
        services_secret,
        false,
    )
    .await
}

/// As [`redeem`], with the relay-only policy for diagnostics (no IP transport is created).
#[allow(clippy::too_many_arguments)]
pub async fn redeem_with_policy(
    uri: &str,
    code: Option<&str>,
    extra_relays: &[String],
    data_dir: &Path,
    timeout: Duration,
    services_secret: Option<&str>,
    relay_only: bool,
) -> Result<PairOutcome, PairFailure> {
    let invitation = parse_invitation(uri).map_err(|err| PairFailure::new(format!("{err:#}")))?;
    let code = match code.map(str::trim).filter(|value| !value.is_empty()) {
        Some(code) => code.to_string(),
        None => match invitation.code.clone() {
            Some(code) if !code.trim().is_empty() => code.trim().to_string(),
            _ => {
                return Err(PairFailure::new(
                    "no pairing code: pass a code or embed ?code= in the URI",
                ));
            }
        },
    };
    let target: EndpointId = EndpointId::from_z32(invitation.node.trim())
        .map_err(|err| PairFailure::new(format!("invalid master node id: {err}")))?;

    // Explicit relays first, then the ones carried by the invitation.
    let mut relay_values: Vec<String> = extra_relays.to_vec();
    relay_values.extend(invitation.relays.iter().cloned());
    let relays =
        net::parse_relays(&relay_values).map_err(|err| PairFailure::new(format!("{err:#}")))?;
    let direct = net::parse_direct(&invitation.direct)
        .map_err(|err| PairFailure::new(format!("{err:#}")))?;

    std::fs::create_dir_all(data_dir)
        .map_err(|err| PairFailure::new(format!("creating {}: {err}", data_dir.display())))?;
    let key: SecretKey = load_or_generate_key(data_dir, "client.key")
        .map_err(|err| PairFailure::new(format!("{err:#}")))?;
    let services = net::explicit_services_secret(services_secret);
    let endpoint = net::build_endpoint_with_policy(
        key,
        vec![ALPN_PAIR.to_vec()],
        &relays,
        services.as_deref(),
        relay_only,
    )
    .await
    .map_err(|err| PairFailure::new(format!("{err:#}")))?;
    // Relay-only means the direct candidates in the invitation are useless; do not dial them.
    let remote = net::endpoint_addr(target, &relays, if relay_only { &[] } else { &direct });

    let outcome = tokio::time::timeout(timeout, async {
        let conn = endpoint.connect(remote, ALPN_PAIR).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let line = format!("PAIR1 {code}\n");
        tokio::io::AsyncWriteExt::write_all(&mut send, line.as_bytes()).await?;
        let _ = send.finish();
        let reply = relay::read_line(&mut recv, 256, Duration::from_secs(15)).await?;
        Ok::<String, anyhow::Error>(reply)
    })
    .await;

    let result = match outcome {
        Ok(Ok(reply)) => match reply.strip_prefix("OK ") {
            Some(master_id) => Ok(PairOutcome {
                master_id: master_id.trim().to_string(),
                relays: relay_values,
                direct: invitation.direct,
            }),
            None => {
                let reason = reply
                    .strip_prefix("ERR ")
                    .map(|value| value.trim().to_string())
                    .unwrap_or_else(|| reply.trim().to_string());
                Err(PairFailure::new(reason))
            }
        },
        // The host closes the connection outright when no pairing window is open.
        Ok(Err(_)) => Err(PairFailure::new("pairing window closed")),
        Err(_) => Err(PairFailure::new("timeout")),
    };

    endpoint.close().await;
    result
}

pub struct Invitation {
    pub node: String,
    pub code: Option<String>,
    pub relays: Vec<String>,
    pub direct: Vec<String>,
}

pub fn parse_invitation(raw: &str) -> Result<Invitation> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix("PAIRING:").unwrap_or(trimmed);
    let rest = trimmed
        .strip_prefix("pair://")
        .context("pairing URI must start with pair://")?;
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, query),
        None => (rest, ""),
    };
    let node = authority.trim_end_matches('/');
    if node.is_empty() {
        bail!("pairing URI has no node id");
    }
    let mut code = None;
    let mut relays = Vec::new();
    let mut direct = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some(parts) => parts,
            None => continue,
        };
        let value = percent_decode(value);
        match key {
            "code" => code = Some(value),
            "relays" | "relay" => {
                relays = value
                    .split(',')
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect();
            }
            "direct" => {
                direct = value
                    .split(',')
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect();
            }
            _ => {}
        }
    }
    Ok(Invitation {
        node: node.to_string(),
        code,
        relays,
        direct,
    })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = &value[index + 1..index + 3];
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uri_with_code_and_relays() {
        let invitation = parse_invitation(
            "pair://abc/?code=xy-z&relays=https%3A%2F%2Fr.example%2F&direct=192.168.1.5%3A41000%2C127.0.0.1%3A41000",
        )
        .unwrap();
        assert_eq!(invitation.node, "abc");
        assert_eq!(invitation.code.as_deref(), Some("xy-z"));
        assert_eq!(invitation.relays, vec!["https://r.example/"]);
        assert_eq!(
            invitation.direct,
            vec!["192.168.1.5:41000", "127.0.0.1:41000"]
        );
    }

    #[test]
    fn accepts_pairing_prefix_and_bare_authority() {
        let invitation = parse_invitation("PAIRING:pair://node1?code=1").unwrap();
        assert_eq!(invitation.node, "node1");
        let bare = parse_invitation("pair://node2").unwrap();
        assert_eq!(bare.node, "node2");
        assert!(bare.code.is_none());
    }

    #[test]
    fn rejects_foreign_scheme() {
        assert!(parse_invitation("https://x/?code=1").is_err());
    }
}

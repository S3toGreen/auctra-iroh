//! Pair mode: redeem a `pair://` URI (or node id + code) against a host's one-time window.

use std::path::PathBuf;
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
}

struct Invitation {
    node: String,
    code: Option<String>,
    relays: Vec<String>,
}

pub async fn run_pair(args: PairArgs) -> Result<i32> {
    let invitation = parse_invitation(&args.uri)?;
    let code = match args.code.clone().or(invitation.code.clone()) {
        Some(code) if !code.trim().is_empty() => code.trim().to_string(),
        _ => bail!("no pairing code: pass --code or embed ?code= in the URI"),
    };
    let target: EndpointId = EndpointId::from_z32(invitation.node.trim())
        .map_err(|err| anyhow::anyhow!("invalid master node id: {err}"))?;

    let mut relay_values: Vec<String> = args.relays.clone();
    relay_values.extend(invitation.relays.iter().cloned());

    let dir = args.data_dir.clone();
    std::fs::create_dir_all(&dir)?;
    let key: SecretKey = load_or_generate_key(&dir, "client.key")?;
    let relays = net::parse_relays(&relay_values)?;
    let services = net::services_secret(args.services_secret.as_deref());
    let endpoint =
        net::build_endpoint(key, vec![ALPN_PAIR.to_vec()], &relays, services.as_deref()).await?;
    let remote = net::endpoint_addr(target, &relays);

    let outcome = tokio::time::timeout(Duration::from_secs(30), async {
        let conn = endpoint.connect(remote, ALPN_PAIR).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let line = format!("PAIR1 {code}\n");
        tokio::io::AsyncWriteExt::write_all(&mut send, line.as_bytes()).await?;
        let _ = send.finish();
        let reply = relay::read_line(&mut recv, 256, Duration::from_secs(15)).await?;
        let _ = conn.close_reason();
        Ok::<String, anyhow::Error>(reply)
    })
    .await;

    let reply = match outcome {
        Ok(Ok(reply)) => reply,
        Ok(Err(err)) => {
            // The host closes the connection outright when no pairing window is open.
            println!("PAIR:FAIL pairing window closed");
            use std::io::Write;
            let _ = std::io::stdout().flush();
            eprintln!("[iroh] pair failed: {err:#}");
            endpoint.close().await;
            return Ok(1);
        }
        Err(_) => {
            println!("PAIR:FAIL timeout");
            use std::io::Write;
            let _ = std::io::stdout().flush();
            endpoint.close().await;
            return Ok(1);
        }
    };

    endpoint.close().await;

    if let Some(master_id) = reply.strip_prefix("OK ") {
        println!(
            "PAIR:OK {{\"masterId\":\"{}\",\"paired\":true}}",
            master_id.trim()
        );
        use std::io::Write;
        let _ = std::io::stdout().flush();
        return Ok(0);
    }
    let reason = reply
        .strip_prefix("ERR ")
        .map(|value| value.trim().to_string())
        .unwrap_or(reply.trim().to_string());
    println!("PAIR:FAIL {reason}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    Ok(1)
}

fn parse_invitation(raw: &str) -> Result<Invitation> {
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
            _ => {}
        }
    }
    Ok(Invitation {
        node: node.to_string(),
        code,
        relays,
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
                    Ok(decoded) => {
                        out.push(decoded);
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
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uri_with_authority_slash_and_relays() {
        let invite = parse_invitation(
            "pair://abc234/?code=1a2b3c4d5e6f&relays=https%3A%2F%2Frelay-ap.auctraflow.com%2F",
        )
        .unwrap();
        assert_eq!(invite.node, "abc234");
        assert_eq!(invite.code.as_deref(), Some("1a2b3c4d5e6f"));
        assert_eq!(invite.relays, vec!["https://relay-ap.auctraflow.com/"]);
    }

    #[test]
    fn parses_uri_without_query() {
        let invite = parse_invitation("PAIRING:pair://abc234?code=x").unwrap();
        assert_eq!(invite.node, "abc234");
        assert_eq!(invite.code.as_deref(), Some("x"));
        assert!(invite.relays.is_empty());
    }
}

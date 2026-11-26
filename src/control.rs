//! Loopback control IPC used by Master to open pairing windows and list/revoke devices.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use iroh::EndpointId;
use rand::Rng;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::host::{HostState, Offer, revoke, unix_now};

const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const CODE_LEN: usize = 12;

#[derive(Deserialize, Default)]
#[serde(default)]
struct StartBody {
    #[serde(rename = "ttlSecs")]
    ttl_secs: Option<u64>,
    #[serde(rename = "maxAttempts")]
    max_attempts: Option<u32>,
    /// Replace an already-open window. Only the host console sets this; a paired admin device that
    /// opened a second window would otherwise void the code the operator is reading off the console.
    force: bool,
}

pub async fn serve(state: Arc<HostState>, listener: tokio::net::TcpListener) -> anyhow::Result<()> {
    let router = Router::new()
        .route("/status", get(status))
        .route("/pairing/start", post(start_pairing))
        .route("/pairing/cancel", post(cancel_pairing))
        .route("/peers", get(peers))
        .route("/peers/{node_id}", delete(revoke_peer))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_secret,
        ))
        .with_state(state);

    axum::serve(listener, router)
        .await
        .map_err(|err| anyhow::anyhow!("control ipc failed: {err}"))
}

async fn require_secret(
    State(state): State<Arc<HostState>>,
    request: Request,
    next: Next,
) -> Response {
    if bearer_authorized(request.headers(), &state.secret) {
        next.run(request).await
    } else {
        (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
    }
}

fn bearer_authorized(headers: &HeaderMap, secret: &[u8; 32]) -> bool {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    let Ok(bytes) = hex::decode(token.trim()) else {
        return false;
    };
    bytes.len() == secret.len() && bytes.ct_eq(secret).into()
}

async fn status(State(state): State<Arc<HostState>>) -> Json<Value> {
    let now = Instant::now();
    let (open, expires, attempts_left, paired) = {
        let guard = state.offer.lock().await;
        match guard.as_ref() {
            Some(offer) if now < offer.expires_at => (
                true,
                Some(unix_now() + offer.expires_at.saturating_duration_since(now).as_secs()),
                Some(offer.attempts_left),
                Some(offer.paired),
            ),
            _ => (false, None, None, None),
        }
    };
    let online: Vec<String> = {
        let active = state.active.lock().await;
        active.keys().map(|id| id.to_z32()).collect()
    };
    let direct: Vec<String> = state.direct.iter().map(ToString::to_string).collect();
    Json(json!({
        "masterId": state.master_id.to_z32(),
        "pairingOpen": open,
        "pairingExpiresAtUnix": expires,
        "attemptsLeft": attempts_left,
        "pairedThisWindow": paired,
        "online": online,
        "relays": state.relays,
        "direct": direct,
    }))
}

async fn start_pairing(State(state): State<Arc<HostState>>, body: Bytes) -> Response {
    let request: StartBody = if body.is_empty() {
        StartBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (StatusCode::BAD_REQUEST, format!("invalid body: {err}")).into_response();
            }
        }
    };
    // 900s is the operator default: one window enrolls a phone and a laptop. The cap keeps a
    // forgotten window from staying live for an hour; the floor keeps tests and demos short.
    let ttl = request.ttl_secs.unwrap_or(900).clamp(10, 1800);
    let max_attempts = request.max_attempts.unwrap_or(3).clamp(1, 10);

    {
        let mut guard = state.offer.lock().await;
        let now = Instant::now();
        if !request.force
            && let Some(existing) = guard.as_ref()
            && now < existing.expires_at
        {
            let expires = unix_now() + existing.expires_at.saturating_duration_since(now).as_secs();
            return Json(json!({
                "open": true,
                "codeUnavailable": true,
                "expiresAtUnix": expires,
                "attemptsLeft": existing.attempts_left,
            }))
            .into_response();
        }

        let code = generate_code();
        let digest = Sha256::digest(code.as_bytes());
        let mut hash = [0u8; 32];
        hash.copy_from_slice(digest.as_slice());

        *guard = Some(Offer {
            code_hash: hash,
            expires_at: Instant::now() + Duration::from_secs(ttl),
            attempts_left: max_attempts,
            paired: 0,
        });

        drop(guard);
        println!("[iroh] pairing window opened ttl={ttl}s attempts={max_attempts}");
        let direct: Vec<String> = state.direct.iter().map(ToString::to_string).collect();
        Json(json!({
            "code": code,
            "expiresAtUnix": unix_now() + ttl,
            "direct": direct,
        }))
        .into_response()
    }
}

async fn cancel_pairing(State(state): State<Arc<HostState>>) -> Json<Value> {
    let cleared = state.offer.lock().await.take().is_some();
    if cleared {
        println!("[iroh] pairing window cancelled");
    }
    Json(json!({ "ok": true }))
}

async fn peers(State(state): State<Arc<HostState>>) -> Json<Value> {
    let mut devices: Vec<String> = state.allowlist.ids().iter().map(|id| id.to_z32()).collect();
    devices.sort();
    Json(json!({ "devices": devices }))
}

async fn revoke_peer(State(state): State<Arc<HostState>>, Path(node_id): Path<String>) -> Response {
    let Ok(peer) = EndpointId::from_z32(node_id.trim()) else {
        return (StatusCode::BAD_REQUEST, "invalid endpoint id").into_response();
    };
    match revoke(&state, peer).await {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown device").into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("revoke failed: {err:#}"),
        )
            .into_response(),
    }
}

fn generate_code() -> String {
    let mut rng = rand::rng();
    (0..CODE_LEN)
        .map(|_| CROCKFORD[rng.random_range(0..CROCKFORD.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_twelve_crockford_chars() {
        for _ in 0..64 {
            let code = generate_code();
            assert_eq!(code.len(), CODE_LEN);
            assert!(code.bytes().all(|b| CROCKFORD.contains(&b)));
        }
    }
}

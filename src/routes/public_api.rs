use crate::{
    crypto::{
        build_watermark_block, decrypt_chunk, derive_transport_key, derive_x25519_transport_key,
        ed25519_sign_hex, encrypt_chunk, hash_api_key, x25519_handshake, WATERMARK_SLOT_LEN,
    },
    rate_limit::extract_client_ip,
    routes::{logs::record_audit, parse_iso, to_iso},
    state::AppState,
    webhook::dispatch_webhook,
};
use axum::{
    body::Body,
    extract::{ConnectInfo, Extension, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::Path as FsPath;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ActivateRequest {
    pub api_key: String,
    pub app_id: String,
    pub card_code: String,
    pub device_id: String,
    pub device_name: Option<String>,
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub api_key: String,
    pub app_id: String,
    pub card_code: String,
    pub device_id: String,
}

#[derive(Deserialize)]
pub struct UnbindRequest {
    pub api_key: String,
    pub app_id: String,
    pub card_code: String,
    pub device_id: String,
}

#[derive(Deserialize)]
pub struct PayloadRequest {
    pub api_key: String,
    pub app_id: String,
    pub card_code: String,
    pub device_id: String,
    pub device_name: Option<String>,
    pub auto_activate: Option<bool>,
    pub encrypted: Option<bool>,
    pub client_pub: Option<String>,
    pub challenge: Option<String>,
}

#[derive(Deserialize)]
pub struct HeartbeatRequest {
    pub app_id: String,
    pub session_token: String,
    pub device_id: String,
    pub challenge: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/v1/activate", post(activate))
        .route("/v1/verify", post(verify))
        .route("/v1/unbind", post(unbind))
        .route("/v1/payload/meta", post(payload_meta))
        .route("/v1/payload/stream", post(payload_stream))
        .route("/v1/heartbeat", post(heartbeat))
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    let db_ok = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();
    Json(json!({
        "ok": db_ok,
        "db": if db_ok { "ok" } else { "error" },
        "uptime_seconds": state.started_at.elapsed().as_secs(),
    }))
}

fn err_json(message: &str) -> Json<Value> {
    Json(json!({ "success": false, "message": message }))
}

fn err_resp(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "success": false, "message": message }))).into_response()
}

fn validate_client_inputs(
    card_code: &str,
    device_id: &str,
    device_name: &str,
) -> Result<(), &'static str> {
    if device_id.is_empty() || card_code.is_empty() {
        return Err("License key and device ID are required");
    }
    if card_code.len() > 128 {
        return Err("License key is too long");
    }
    if device_id.len() > 256 {
        return Err("Device ID is too long");
    }
    if device_name.len() > 128 {
        return Err("Device name is too long");
    }
    Ok(())
}

async fn check_maintenance(state: &AppState) -> Option<String> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key IN ('maintenance_mode', 'maintenance_message')",
    )
    .fetch_all(&state.pool)
    .await
    .ok()?;
    let mut active = false;
    let mut msg = "Service is under maintenance".to_string();
    for (k, v) in rows {
        if k == "maintenance_mode" && v == "true" {
            active = true;
        } else if k == "maintenance_message" && !v.trim().is_empty() {
            msg = v;
        }
    }
    if active {
        Some(msg)
    } else {
        None
    }
}

async fn is_blacklisted(state: &AppState, ip: &str, device_id: &str) -> Option<&'static str> {
    let ip_hit: Option<(String,)> =
        sqlx::query_as("SELECT id FROM ip_blacklist WHERE ip = ?1 LIMIT 1")
            .bind(ip)
            .fetch_optional(&state.pool)
            .await
            .ok()?;
    if ip_hit.is_some() {
        return Some("IP address is blacklisted");
    }

    let dev_hit: Option<(String,)> =
        sqlx::query_as("SELECT id FROM device_blacklist WHERE device_id = ?1 LIMIT 1")
            .bind(device_id)
            .fetch_optional(&state.pool)
            .await
            .ok()?;
    if dev_hit.is_some() {
        return Some("Device is blacklisted");
    }
    None
}

async fn resolve_app(
    state: &AppState,
    app_id: &str,
    api_key: &str,
) -> Result<(String, bool, String, String), &'static str> {
    let key_hash = hash_api_key(api_key.trim(), &state.config.master_key);
    let row: Option<(String, String, i64, String, String)> = sqlx::query_as(
        "SELECT id, status, allow_unbind, webhook_url, webhook_secret
         FROM apps WHERE id = ?1 AND api_key_hash = ?2",
    )
    .bind(app_id.trim())
    .bind(&key_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| "Service temporarily unavailable")?;

    let (id, status, allow_unbind, wh_url, wh_sec) =
        row.ok_or("Invalid app configuration")?;
    if status != "active" {
        return Err("Application is paused");
    }
    Ok((id, allow_unbind != 0, wh_url, wh_sec))
}

async fn freeze_card_for_anomaly(
    state: &AppState,
    app_id: &str,
    card_id: &str,
    card_code: &str,
    device_id: &str,
    ip: &str,
    reason: &str,
) {
    let now_str = to_iso(Utc::now());
    let _ = sqlx::query(
        "UPDATE cards SET status = 'frozen', frozen_at = COALESCE(frozen_at, ?1) WHERE id = ?2",
    )
    .bind(&now_str)
    .bind(card_id)
    .execute(&state.pool)
    .await;
    state.rate_limiter.revoke_card_sessions(card_code);
    record_audit(
        &state.pool,
        "security_alert",
        "system",
        Some(app_id),
        Some(card_code),
        Some(device_id),
        ip,
        reason,
    )
    .await;
}

fn apply_watermark_to_chunk(
    plain: &mut [u8],
    chunk_start: u64,
    offsets: &[u64],
    wm_block: &[u8; WATERMARK_SLOT_LEN],
) {
    let chunk_end = chunk_start + plain.len() as u64;
    for &slot_start in offsets {
        let slot_end = slot_start + WATERMARK_SLOT_LEN as u64;
        let ov_start = slot_start.max(chunk_start);
        let ov_end = slot_end.min(chunk_end);
        if ov_start < ov_end {
            let dst_from = (ov_start - chunk_start) as usize;
            let dst_to = (ov_end - chunk_start) as usize;
            let src_from = (ov_start - slot_start) as usize;
            let src_to = (ov_end - slot_start) as usize;
            plain[dst_from..dst_to].copy_from_slice(&wm_block[src_from..src_to]);
        }
    }
}

struct LicenseAccess {
    app_id: String,
    card_id: String,
    wh_url: String,
    wh_sec: String,
    expires_at: Option<String>,
    remaining_seconds: Option<i64>,
    max_devices: i64,
    bound_devices: i64,
    metadata: Value,
    activated_now: bool,
}

#[allow(clippy::too_many_arguments)]
async fn authorize_license(
    state: &AppState,
    ip: &str,
    app_id: &str,
    api_key: &str,
    card_code: &str,
    device_id: &str,
    device_name: &str,
    auto_activate: bool,
) -> Result<LicenseAccess, (StatusCode, String)> {
    if let Some(msg) = check_maintenance(state).await {
        return Err((StatusCode::SERVICE_UNAVAILABLE, msg));
    }

    if let Some(reason) = is_blacklisted(state, ip, device_id).await {
        record_audit(
            &state.pool,
            "blocked",
            "client",
            Some(app_id),
            Some(card_code),
            Some(device_id),
            ip,
            reason,
        )
        .await;
        return Err((StatusCode::FORBIDDEN, reason.to_string()));
    }

    let (app_id, _, wh_url, wh_sec) = resolve_app(state, app_id, api_key)
        .await
        .map_err(|msg| (StatusCode::UNAUTHORIZED, msg.to_string()))?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Service temporarily unavailable".into()))?;

    let card: Option<(String, String, i64, i64, String, Option<String>)> = sqlx::query_as(
        "SELECT id, status, duration_seconds, max_devices, metadata, expires_at
         FROM cards WHERE app_id = ?1 AND code = ?2",
    )
    .bind(&app_id)
    .bind(card_code)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Service temporarily unavailable".into()))?;

    let Some((card_id, status, duration_secs, max_devices, metadata_str, expires_at)) = card
    else {
        return Err((StatusCode::FORBIDDEN, "Invalid license key".into()));
    };

    match status.as_str() {
        "disabled" => return Err((StatusCode::FORBIDDEN, "License key is disabled".into())),
        "frozen" => return Err((StatusCode::FORBIDDEN, "License key is frozen".into())),
        "expired" => return Err((StatusCode::FORBIDDEN, "License key has expired".into())),
        "unused" if !auto_activate => {
            return Err((
                StatusCode::FORBIDDEN,
                "License key has not been activated".into(),
            ));
        }
        _ => {}
    }

    let now = Utc::now();
    let now_str = to_iso(now);

    if status == "active" && duration_secs > 0 {
        if let Some(exp) = expires_at.as_deref().and_then(parse_iso) {
            if exp <= now {
                let _ = sqlx::query("UPDATE cards SET status = 'expired' WHERE id = ?1")
                    .bind(&card_id)
                    .execute(&mut *tx)
                    .await;
                let _ = tx.commit().await;
                return Err((StatusCode::FORBIDDEN, "License key has expired".into()));
            }
        }
    }

    let existing_act: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM activations WHERE card_id = ?1 AND device_id = ?2",
    )
    .bind(&card_id)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Service temporarily unavailable".into()))?;

    let bound_devices: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM activations WHERE card_id = ?1")
            .bind(&card_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(0);

    let (final_bound, activated_now) = if let Some((act_id,)) = existing_act {
        sqlx::query(
            "UPDATE activations SET last_verified_at = ?1, ip_address = ?2,
             device_name = CASE WHEN ?3 = '' THEN device_name ELSE ?3 END WHERE id = ?4",
        )
        .bind(&now_str)
        .bind(ip)
        .bind(device_name)
        .bind(&act_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Service temporarily unavailable".into()))?;
        (bound_devices, false)
    } else if auto_activate {
        if bound_devices >= max_devices {
            return Err((
                StatusCode::FORBIDDEN,
                "Device limit reached for this license key".into(),
            ));
        }
        let act_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO activations (id, card_id, app_id, device_id, device_name, ip_address, activated_at, last_verified_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        )
        .bind(&act_id)
        .bind(&card_id)
        .bind(&app_id)
        .bind(device_id)
        .bind(device_name)
        .bind(ip)
        .bind(&now_str)
        .execute(&mut *tx)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Activation failed, please try again".into()))?;
        (bound_devices + 1, status == "unused")
    } else {
        return Err((
            StatusCode::FORBIDDEN,
            "Device is not bound to this license key".into(),
        ));
    };

    let final_expires_at = if status == "unused" {
        let exp = if duration_secs > 0 {
            Some(to_iso(now + Duration::seconds(duration_secs)))
        } else {
            None
        };
        sqlx::query(
            "UPDATE cards SET status = 'active', activated_at = ?1, expires_at = ?2 WHERE id = ?3",
        )
        .bind(&now_str)
        .bind(&exp)
        .bind(&card_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Activation failed, please try again".into()))?;
        exp
    } else {
        expires_at
    };

    tx.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Service temporarily unavailable".into()))?;

    // Check subnet velocity anomaly (> N distinct subnets in 1h) -> auto-freeze key
    if state.rate_limiter.record_subnet_and_check(
        card_code,
        ip,
        state.config.auto_freeze_subnets,
    ) {
        freeze_card_for_anomaly(
            state,
            &app_id,
            &card_id,
            card_code,
            device_id,
            ip,
            "Auto-frozen: excessive distinct subnets in 1h",
        )
        .await;
        return Err((
            StatusCode::FORBIDDEN,
            "License key suspended due to unusual activity".into(),
        ));
    }

    let remaining_seconds = final_expires_at
        .as_deref()
        .and_then(parse_iso)
        .map(|exp| (exp - now).num_seconds().max(0));

    let metadata: Value = serde_json::from_str(&metadata_str).unwrap_or_else(|_| json!({}));

    Ok(LicenseAccess {
        app_id,
        card_id,
        wh_url,
        wh_sec,
        expires_at: final_expires_at,
        remaining_seconds,
        max_devices,
        bound_devices: final_bound,
        metadata,
        activated_now,
    })
}

async fn activate(
    State(state): State<AppState>,
    maybe_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<ActivateRequest>,
) -> Json<Value> {
    let peer = maybe_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip = extract_client_ip(peer, &headers, &state.config.trusted_proxies);

    if !state.rate_limiter.check("activate", &ip, 20, 60) {
        return err_json("Rate limit exceeded");
    }
    let device_id = body.device_id.trim();
    let card_code = body.card_code.trim();
    let dev_name = body.device_name.as_deref().unwrap_or("").trim();
    if let Err(msg) = validate_client_inputs(card_code, device_id, dev_name) {
        return err_json(msg);
    }

    let access = match authorize_license(
        &state,
        &ip,
        body.app_id.trim(),
        &body.api_key,
        card_code,
        device_id,
        dev_name,
        true,
    )
    .await
    {
        Ok(a) => a,
        Err((_, msg)) => return err_json(&msg),
    };

    record_audit(
        &state.pool,
        "activate",
        "client",
        Some(&access.app_id),
        Some(card_code),
        Some(device_id),
        &ip,
        "License key activated",
    )
    .await;

    dispatch_webhook(
        access.wh_url,
        access.wh_sec,
        "card.activated",
        json!({
            "app_id": access.app_id,
            "card_code": card_code,
            "device_id": device_id,
            "ip_address": ip,
            "expires_at": access.expires_at,
        }),
    );

    Json(json!({
        "success": true,
        "message": "Activated",
        "data": {
            "card_code": card_code,
            "status": "active",
            "expires_at": access.expires_at,
            "remaining_seconds": access.remaining_seconds,
            "max_devices": access.max_devices,
            "bound_devices": access.bound_devices,
            "metadata": access.metadata,
        }
    }))
}

async fn verify(
    State(state): State<AppState>,
    maybe_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<VerifyRequest>,
) -> Json<Value> {
    let peer = maybe_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip = extract_client_ip(peer, &headers, &state.config.trusted_proxies);

    if !state.rate_limiter.check("verify", &ip, 60, 60) {
        return err_json("Rate limit exceeded");
    }
    let device_id = body.device_id.trim();
    let card_code = body.card_code.trim();
    if let Err(msg) = validate_client_inputs(card_code, device_id, "") {
        return err_json(msg);
    }

    let access = match authorize_license(
        &state,
        &ip,
        body.app_id.trim(),
        &body.api_key,
        card_code,
        device_id,
        "",
        false,
    )
    .await
    {
        Ok(a) => a,
        Err((_, msg)) => return err_json(&msg),
    };

    let latest_payload: Option<(String, String, i64, String)> = sqlx::query_as(
        "SELECT version, filename, size_bytes, sha256 FROM payloads WHERE app_id = ?1 AND is_active = 1 LIMIT 1",
    )
    .bind(&access.app_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    record_audit(
        &state.pool,
        "verify",
        "client",
        Some(&access.app_id),
        Some(card_code),
        Some(device_id),
        &ip,
        "License verified",
    )
    .await;

    Json(json!({
        "success": true,
        "message": "Valid",
        "data": {
            "expires_at": access.expires_at,
            "remaining_seconds": access.remaining_seconds,
            "max_devices": access.max_devices,
            "metadata": access.metadata,
            "latest_payload": latest_payload.map(|(version, filename, size_bytes, sha256)| json!({
                "version": version,
                "filename": filename,
                "size_bytes": size_bytes,
                "sha256": sha256,
            })),
        }
    }))
}

async fn unbind(
    State(state): State<AppState>,
    maybe_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<UnbindRequest>,
) -> Json<Value> {
    let peer = maybe_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip = extract_client_ip(peer, &headers, &state.config.trusted_proxies);

    if !state.rate_limiter.check("unbind", &ip, 20, 60) {
        return err_json("Rate limit exceeded");
    }
    let device_id = body.device_id.trim();
    let card_code = body.card_code.trim();
    if let Err(msg) = validate_client_inputs(card_code, device_id, "") {
        return err_json(msg);
    }

    if let Some(msg) = check_maintenance(&state).await {
        return err_json(&msg);
    }

    let (app_id, allow_unbind, wh_url, wh_sec) =
        match resolve_app(&state, &body.app_id, &body.api_key).await {
            Ok(v) => v,
            Err(msg) => return err_json(msg),
        };

    if !allow_unbind {
        return err_json("Self-service unbinding is disabled for this app");
    }

    let card: Option<(String,)> =
        sqlx::query_as("SELECT id FROM cards WHERE app_id = ?1 AND code = ?2")
            .bind(&app_id)
            .bind(card_code)
            .fetch_optional(&state.pool)
            .await
            .unwrap_or(None);

    let Some((card_id,)) = card else {
        return err_json("Invalid license key");
    };

    let res = sqlx::query("DELETE FROM activations WHERE card_id = ?1 AND device_id = ?2")
        .bind(&card_id)
        .bind(device_id)
        .execute(&state.pool)
        .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => {
            state.rate_limiter.revoke_card_sessions(card_code);
            record_audit(
                &state.pool,
                "unbind",
                "client",
                Some(&app_id),
                Some(card_code),
                Some(device_id),
                &ip,
                "Client unbound device",
            )
            .await;

            dispatch_webhook(
                wh_url,
                wh_sec,
                "device.unbound",
                json!({
                    "app_id": app_id,
                    "card_code": card_code,
                    "device_id": device_id,
                    "ip_address": ip,
                }),
            );

            Json(json!({ "success": true, "message": "Device unbound" }))
        }
        Ok(_) => err_json("Device is not bound to this license key"),
        Err(_) => err_json("Service temporarily unavailable"),
    }
}

async fn payload_meta(
    State(state): State<AppState>,
    maybe_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<PayloadRequest>,
) -> Response {
    let peer = maybe_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip = extract_client_ip(peer, &headers, &state.config.trusted_proxies);

    if !state.rate_limiter.check("payload_meta", &ip, 30, 60) {
        return err_resp(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    let device_id = body.device_id.trim();
    let card_code = body.card_code.trim();
    let dev_name = body.device_name.as_deref().unwrap_or("").trim();
    if let Err(msg) = validate_client_inputs(card_code, device_id, dev_name) {
        return err_resp(StatusCode::BAD_REQUEST, msg);
    }

    let access = match authorize_license(
        &state,
        &ip,
        body.app_id.trim(),
        &body.api_key,
        card_code,
        device_id,
        dev_name,
        body.auto_activate.unwrap_or(false),
    )
    .await
    {
        Ok(a) => a,
        Err((status, msg)) => return err_resp(status, &msg),
    };

    let row: Option<(String, String, i64, String)> = sqlx::query_as(
        "SELECT version, filename, size_bytes, sha256 FROM payloads WHERE app_id = ?1 AND is_active = 1 LIMIT 1",
    )
    .bind(&access.app_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some((version, filename, size_bytes, sha256)) = row else {
        return err_resp(StatusCode::NOT_FOUND, "No release available for this app");
    };

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "data": {
                "version": version,
                "filename": filename,
                "size_bytes": size_bytes,
                "sha256": sha256,
                "expires_at": access.expires_at,
                "remaining_seconds": access.remaining_seconds,
            }
        })),
    )
        .into_response()
}

async fn payload_stream(
    State(state): State<AppState>,
    maybe_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<PayloadRequest>,
) -> Response {
    let peer = maybe_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip = extract_client_ip(peer, &headers, &state.config.trusted_proxies);

    if !state.rate_limiter.check("payload_stream", &ip, 10, 60) {
        return err_resp(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    let device_id = body.device_id.trim();
    let card_code = body.card_code.trim();
    let dev_name = body.device_name.as_deref().unwrap_or("").trim();
    if let Err(msg) = validate_client_inputs(card_code, device_id, dev_name) {
        return err_resp(StatusCode::BAD_REQUEST, msg);
    }

    let access = match authorize_license(
        &state,
        &ip,
        body.app_id.trim(),
        &body.api_key,
        card_code,
        device_id,
        dev_name,
        body.auto_activate.unwrap_or(false),
    )
    .await
    {
        Ok(a) => a,
        Err((status, msg)) => return err_resp(status, &msg),
    };

    // Velocity check: stream count per key in 1h
    if state
        .rate_limiter
        .record_stream_and_check(card_code, state.config.auto_freeze_streams)
    {
        freeze_card_for_anomaly(
            &state,
            &access.app_id,
            &access.card_id,
            card_code,
            device_id,
            &ip,
            "Auto-frozen: excessive payload stream rate in 1h",
        )
        .await;
        return err_resp(
            StatusCode::FORBIDDEN,
            "License key suspended due to unusual activity",
        );
    }

    // Check optional v2 X25519 handshake inputs BEFORE opening payload
    let client_pub_opt = body
        .client_pub
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let challenge_opt = body
        .challenge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let v2_handshake = match (&client_pub_opt, &challenge_opt) {
        (Some(cpub), Some(chal)) => {
            if !(16..=64).contains(&chal.len()) || !chal.chars().all(|c| c.is_ascii_hexdigit()) {
                return err_resp(StatusCode::BAD_REQUEST, "Invalid challenge format");
            }
            match x25519_handshake(cpub) {
                Ok((spub, shared)) => Some((spub, shared, chal.to_ascii_lowercase())),
                Err(_) => return err_resp(StatusCode::BAD_REQUEST, "Invalid client_pub"),
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "client_pub and challenge must both be provided",
            );
        }
        (None, None) => None,
    };

    let row: Option<(String, String, String, String, i64, String, String)> = sqlx::query_as(
        "SELECT id, version, filename, storage_path, size_bytes, sha256, watermark_offsets
         FROM payloads WHERE app_id = ?1 AND is_active = 1 LIMIT 1",
    )
    .bind(&access.app_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some((
        payload_id,
        version,
        filename,
        storage_path,
        size_bytes,
        orig_sha256,
        wm_offsets_json,
    )) = row
    else {
        return err_resp(StatusCode::NOT_FOUND, "No release available for this app");
    };

    let wm_offsets: Vec<u64> = serde_json::from_str(&wm_offsets_json).unwrap_or_default();

    let full_path = FsPath::new(&state.config.payload_dir).join(&storage_path);
    let mut file = match tokio::fs::File::open(&full_path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed opening encrypted payload {:?}: {}", full_path, e);
            return err_resp(
                StatusCode::NOT_FOUND,
                "Update package is temporarily unavailable",
            );
        }
    };

    let mut disk_nonce = [0u8; 12];
    if file.read_exact(&mut disk_nonce).await.is_err() {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Update package is temporarily unavailable",
        );
    }

    let master_key = state.config.master_key;

    // Generate dynamic per-stream watermark if canary slots exist in this binary
    let wm_block_opt: Option<[u8; WATERMARK_SLOT_LEN]> = if !wm_offsets.is_empty() {
        let mut wm_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut wm_id);
        let wm_hex = hex::encode(wm_id);
        let block = build_watermark_block(&master_key, &wm_id, card_code, device_id);

        let rec_id = Uuid::new_v4().to_string();
        let now_str = to_iso(Utc::now());
        if let Err(e) = sqlx::query(
            "INSERT INTO payload_watermarks (id, watermark_hex, app_id, card_id, card_code, device_id, ip_address, payload_version, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&rec_id)
        .bind(&wm_hex)
        .bind(&access.app_id)
        .bind(&access.card_id)
        .bind(card_code)
        .bind(device_id)
        .bind(&ip)
        .bind(&version)
        .bind(&now_str)
        .execute(&state.pool)
        .await
        {
            tracing::error!("Failed recording watermark: {}", e);
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Service temporarily unavailable",
            );
        }
        Some(block)
    } else {
        None
    };

    // If watermarked, compute watermarked plaintext SHA-256 via O(1)-RAM streaming pre-pass
    let final_sha256 = if let Some(wm_block) = wm_block_opt.as_ref() {
        let mut hasher = Sha256::new();
        let mut chunk_idx: u32 = 0;
        let mut plain_offset: u64 = 0;
        let mut len_buf = [0u8; 4];

        loop {
            match file.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Update package is temporarily unavailable",
                    );
                }
            }
            let cipher_len = u32::from_be_bytes(len_buf) as usize;
            if cipher_len == 0 || cipher_len > 128 * 1024 {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Update package is temporarily unavailable",
                );
            }
            let mut disk_cipher = vec![0u8; cipher_len];
            if file.read_exact(&mut disk_cipher).await.is_err() {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Update package is temporarily unavailable",
                );
            }
            let mut plain =
                match decrypt_chunk(&master_key, &disk_nonce, chunk_idx, &disk_cipher) {
                    Ok(p) => p,
                    Err(_) => {
                        return err_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Update package is temporarily unavailable",
                        );
                    }
                };
            apply_watermark_to_chunk(&mut plain, plain_offset, &wm_offsets, wm_block);
            hasher.update(&plain);
            plain_offset += plain.len() as u64;
            chunk_idx = chunk_idx.saturating_add(1);
        }

        if file.seek(SeekFrom::Start(12)).await.is_err() {
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Update package is temporarily unavailable",
            );
        }
        hex::encode(hasher.finalize())
    } else {
        orig_sha256
    };

    let _ = sqlx::query("UPDATE payloads SET download_count = download_count + 1 WHERE id = ?1")
        .bind(&payload_id)
        .execute(&state.pool)
        .await;

    let session_token = format!("kms_{}", Uuid::new_v4().simple());
    state.rate_limiter.create_session(
        session_token.clone(),
        access.app_id.clone(),
        access.card_id.clone(),
        card_code.to_string(),
        device_id.to_string(),
    );

    record_audit(
        &state.pool,
        "payload_stream",
        "client",
        Some(&access.app_id),
        Some(card_code),
        Some(device_id),
        &ip,
        &format!(
            "Streamed {} v{} ({} bytes){}{}",
            filename,
            version,
            size_bytes,
            if access.activated_now { " [auto-activated]" } else { "" },
            if v2_handshake.is_some() { " [x25519+ed25519]" } else { "" }
        ),
    )
    .await;

    dispatch_webhook(
        access.wh_url,
        access.wh_sec,
        "payload.streamed",
        json!({
            "app_id": access.app_id,
            "card_code": card_code,
            "device_id": device_id,
            "ip_address": ip,
            "version": version,
            "sha256": final_sha256,
        }),
    );

    let use_enc = v2_handshake.is_some() || body.encrypted.unwrap_or(false);
    let mut wire_nonce = [0u8; 12];
    let wire_nonce_hex = if use_enc {
        rand::thread_rng().fill_bytes(&mut wire_nonce);
        hex::encode(wire_nonce)
    } else {
        String::new()
    };

    let (transport_key, server_pub_hex, challenge_str) =
        if let Some((spub, shared, chal)) = v2_handshake {
            let tkey = derive_x25519_transport_key(&shared, &chal, &wire_nonce_hex);
            (Some(tkey), Some(spub), Some(chal))
        } else if use_enc {
            let tkey = derive_transport_key(
                body.api_key.trim(),
                card_code,
                device_id,
                &wire_nonce_hex,
            );
            (Some(tkey), None, None)
        } else {
            (None, None, None)
        };

    let exp_val = access.expires_at.as_deref().unwrap_or("lifetime");
    let sig_msg = if let (Some(spub), Some(chal)) = (&server_pub_hex, &challenge_str) {
        format!(
            "KAMISM-V2|{}|{}|{}|{}|{}|{}|{}|{}",
            access.app_id,
            card_code,
            device_id,
            chal,
            spub,
            wire_nonce_hex,
            final_sha256,
            exp_val
        )
    } else {
        format!(
            "KAMISM-V1|{}|{}|{}|{}|{}|{}",
            access.app_id, card_code, device_id, wire_nonce_hex, final_sha256, exp_val
        )
    };
    let sig_hex = ed25519_sign_hex(&state.config.signing_key_bytes, sig_msg.as_bytes());

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);

    tokio::spawn(async move {
        let mut chunk_idx: u32 = 0;
        let mut plain_offset: u64 = 0;
        let mut len_buf = [0u8; 4];

        loop {
            match file.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }

            let cipher_len = u32::from_be_bytes(len_buf) as usize;
            if cipher_len == 0 || cipher_len > 128 * 1024 {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Invalid encrypted frame length",
                    )))
                    .await;
                break;
            }

            let mut disk_cipher = vec![0u8; cipher_len];
            if let Err(e) = file.read_exact(&mut disk_cipher).await {
                let _ = tx.send(Err(e)).await;
                break;
            }

            let mut plain =
                match decrypt_chunk(&master_key, &disk_nonce, chunk_idx, &disk_cipher) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                e.to_string(),
                            )))
                            .await;
                        break;
                    }
                };

            if let Some(wm_block) = wm_block_opt.as_ref() {
                apply_watermark_to_chunk(&mut plain, plain_offset, &wm_offsets, wm_block);
            }
            plain_offset += plain.len() as u64;

            let out_bytes = if let Some(tkey) = transport_key.as_ref() {
                let wire_cipher = match encrypt_chunk(tkey, &wire_nonce, chunk_idx, &plain) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = tx
                            .send(Err(std::io::Error::other(e.to_string())))
                            .await;
                        break;
                    }
                };
                let mut frame = Vec::with_capacity(4 + wire_cipher.len());
                frame.extend_from_slice(&(wire_cipher.len() as u32).to_be_bytes());
                frame.extend_from_slice(&wire_cipher);
                Bytes::from(frame)
            } else {
                Bytes::from(plain)
            };

            chunk_idx = chunk_idx.saturating_add(1);
            if tx.send(Ok(out_bytes)).await.is_err() {
                break;
            }
        }
    });

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-transform, no-store, no-cache, must-revalidate, max-age=0"),
    );
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    h.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&version) {
        h.insert("X-Payload-Version", v);
    }
    if let Ok(v) = HeaderValue::from_str(&final_sha256) {
        h.insert("X-Payload-SHA256", v);
    }
    if let Ok(v) = HeaderValue::from_str(&filename) {
        h.insert("X-Payload-Filename", v);
    }
    if let Ok(v) = HeaderValue::from_str(&size_bytes.to_string()) {
        h.insert("X-Payload-Plaintext-Size", v);
    }
    if let Ok(v) = HeaderValue::from_str(exp_val) {
        h.insert("X-License-Expires", v);
    }
    let rem_val = access
        .remaining_seconds
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-1".to_string());
    if let Ok(v) = HeaderValue::from_str(&rem_val) {
        h.insert("X-License-Remaining", v);
    }
    if let Ok(v) = HeaderValue::from_str(&sig_hex) {
        h.insert("X-License-Signature", v);
    }
    if let Ok(v) = HeaderValue::from_str(&session_token) {
        h.insert("X-Session-Token", v);
    }

    if let Some(spub) = server_pub_hex {
        h.insert(
            "X-Payload-Enc",
            HeaderValue::from_static("x25519-aes-256-gcm-chunked"),
        );
        h.insert("X-Payload-Chunk-Size", HeaderValue::from_static("65536"));
        if let Ok(v) = HeaderValue::from_str(&wire_nonce_hex) {
            h.insert("X-Payload-Nonce", v);
        }
        if let Ok(v) = HeaderValue::from_str(&spub) {
            h.insert("X-Server-Pub", v);
        }
    } else if use_enc {
        h.insert(
            "X-Payload-Enc",
            HeaderValue::from_static("aes-256-gcm-chunked"),
        );
        h.insert("X-Payload-Chunk-Size", HeaderValue::from_static("65536"));
        if let Ok(v) = HeaderValue::from_str(&wire_nonce_hex) {
            h.insert("X-Payload-Nonce", v);
        }
    } else {
        h.insert("X-Payload-Enc", HeaderValue::from_static("none"));
        if let Ok(v) = HeaderValue::from_str(&size_bytes.to_string()) {
            h.insert(header::CONTENT_LENGTH, v);
        }
    }

    resp
}

async fn heartbeat(
    State(state): State<AppState>,
    maybe_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<HeartbeatRequest>,
) -> Response {
    let peer = maybe_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip = extract_client_ip(peer, &headers, &state.config.trusted_proxies);

    if !state.rate_limiter.check("heartbeat", &ip, 30, 60) {
        return err_resp(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    let app_id = body.app_id.trim();
    let session_token = body.session_token.trim();
    let device_id = body.device_id.trim();
    let challenge = body.challenge.trim();

    if session_token.is_empty() || device_id.is_empty() || challenge.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "Invalid heartbeat request");
    }
    if !(16..=64).contains(&challenge.len()) || !challenge.chars().all(|c| c.is_ascii_hexdigit()) {
        return err_resp(StatusCode::BAD_REQUEST, "Invalid challenge");
    }

    if let Some(msg) = check_maintenance(&state).await {
        return err_resp(StatusCode::SERVICE_UNAVAILABLE, &msg);
    }

    if let Some(reason) = is_blacklisted(&state, &ip, device_id).await {
        return err_resp(StatusCode::FORBIDDEN, reason);
    }

    let Some(sess) = state
        .rate_limiter
        .touch_session(session_token, app_id, device_id)
    else {
        return err_resp(StatusCode::UNAUTHORIZED, "Session expired");
    };

    let card: Option<(String, i64, String, Option<String>)> = sqlx::query_as(
        "SELECT status, duration_seconds, metadata, expires_at FROM cards WHERE id = ?1",
    )
    .bind(&sess.card_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some((status, duration_secs, metadata_str, expires_at)) = card else {
        return err_resp(StatusCode::FORBIDDEN, "License key revoked");
    };
    if status != "active" {
        return err_resp(StatusCode::FORBIDDEN, "License key is not active");
    }

    let now = Utc::now();
    let remaining_seconds = if duration_secs > 0 {
        if let Some(exp) = expires_at.as_deref().and_then(parse_iso) {
            if exp <= now {
                let _ = sqlx::query("UPDATE cards SET status = 'expired' WHERE id = ?1")
                    .bind(&sess.card_id)
                    .execute(&state.pool)
                    .await;
                return err_resp(StatusCode::FORBIDDEN, "License key has expired");
            }
            (exp - now).num_seconds().max(0)
        } else {
            -1
        }
    } else {
        -1
    };

    let mut mask_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut mask_bytes);
    let rolling_mask = hex::encode(mask_bytes);
    let chal_lower = challenge.to_ascii_lowercase();
    let sig_msg = format!(
        "KAMISM-HB|{}|{}|{}|{}|{}",
        session_token, device_id, chal_lower, remaining_seconds, rolling_mask
    );
    let signature = ed25519_sign_hex(&state.config.signing_key_bytes, sig_msg.as_bytes());
    let metadata: Value = serde_json::from_str(&metadata_str).unwrap_or_else(|_| json!({}));

    (
        StatusCode::OK,
        Json(json!({
            "success": true,
            "remaining_seconds": remaining_seconds,
            "rolling_mask": rolling_mask,
            "metadata": metadata,
            "signature": signature,
        })),
    )
        .into_response()
}

use crate::{
    crypto::{decrypt_chunk, derive_transport_key, encrypt_chunk, hash_api_key},
    rate_limit::extract_client_ip,
    routes::{logs::record_audit, now_iso, parse_iso, to_iso},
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
use std::net::SocketAddr;
use std::path::Path as FsPath;
use tokio::io::AsyncReadExt;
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
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/v1/activate", post(activate))
        .route("/v1/verify", post(verify))
        .route("/v1/unbind", post(unbind))
        .route("/v1/payload/meta", post(payload_meta))
        .route("/v1/payload/stream", post(payload_stream))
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

struct LicenseAccess {
    app_id: String,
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

    let remaining_seconds = final_expires_at
        .as_deref()
        .and_then(parse_iso)
        .map(|exp| (exp - now).num_seconds().max(0));

    let metadata: Value = serde_json::from_str(&metadata_str).unwrap_or_else(|_| json!({}));

    Ok(LicenseAccess {
        app_id,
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

    let row: Option<(String, String, String, String, i64, String)> = sqlx::query_as(
        "SELECT id, version, filename, storage_path, size_bytes, sha256
         FROM payloads WHERE app_id = ?1 AND is_active = 1 LIMIT 1",
    )
    .bind(&access.app_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some((payload_id, version, filename, storage_path, size_bytes, sha256)) = row else {
        return err_resp(StatusCode::NOT_FOUND, "No release available for this app");
    };

    let full_path = FsPath::new(&state.config.payload_dir).join(&storage_path);
    let mut file = match tokio::fs::File::open(&full_path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed opening encrypted payload {:?}: {}", full_path, e);
            return err_resp(StatusCode::NOT_FOUND, "Update package is temporarily unavailable");
        }
    };

    let mut disk_nonce = [0u8; 12];
    if file.read_exact(&mut disk_nonce).await.is_err() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "Update package is temporarily unavailable");
    }

    let _ = sqlx::query("UPDATE payloads SET download_count = download_count + 1 WHERE id = ?1")
        .bind(&payload_id)
        .execute(&state.pool)
        .await;

    record_audit(
        &state.pool,
        "payload_stream",
        "client",
        Some(&access.app_id),
        Some(card_code),
        Some(device_id),
        &ip,
        &format!(
            "Streamed {} v{} ({} bytes){}",
            filename,
            version,
            size_bytes,
            if access.activated_now { " [auto-activated]" } else { "" }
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
            "sha256": sha256,
        }),
    );

    let use_enc = body.encrypted.unwrap_or(false);
    let mut wire_nonce = [0u8; 12];
    let wire_nonce_hex = if use_enc {
        rand::thread_rng().fill_bytes(&mut wire_nonce);
        hex::encode(wire_nonce)
    } else {
        String::new()
    };
    let transport_key = if use_enc {
        Some(derive_transport_key(
            body.api_key.trim(),
            card_code,
            device_id,
            &wire_nonce_hex,
        ))
    } else {
        None
    };

    let master_key = state.config.master_key;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);

    tokio::spawn(async move {
        let mut chunk_idx: u32 = 0;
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

            let plain = match decrypt_chunk(&master_key, &disk_nonce, chunk_idx, &disk_cipher) {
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
    h.insert(
        "X-Accel-Buffering",
        HeaderValue::from_static("no"),
    );
    h.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&version) {
        h.insert("X-Payload-Version", v);
    }
    if let Ok(v) = HeaderValue::from_str(&sha256) {
        h.insert("X-Payload-SHA256", v);
    }
    if let Ok(v) = HeaderValue::from_str(&filename) {
        h.insert("X-Payload-Filename", v);
    }
    if let Ok(v) = HeaderValue::from_str(&size_bytes.to_string()) {
        h.insert("X-Payload-Plaintext-Size", v);
    }
    let exp_val = access.expires_at.as_deref().unwrap_or("lifetime");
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

    if use_enc {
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

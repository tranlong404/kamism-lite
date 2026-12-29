use crate::{
    crypto::hash_api_key,
    rate_limit::extract_client_ip,
    routes::{logs::record_audit, now_iso, parse_iso, to_iso},
    state::AppState,
    webhook::dispatch_webhook,
};
use axum::{
    extract::{ConnectInfo, Extension, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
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

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/v1/activate", post(activate))
        .route("/v1/verify", post(verify))
        .route("/v1/unbind", post(unbind))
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
    .map_err(|_| "Internal error")?;

    let (id, status, allow_unbind, wh_url, wh_sec) =
        row.ok_or("Invalid app_id or api_key")?;
    if status != "active" {
        return Err("Application is paused");
    }
    Ok((id, allow_unbind != 0, wh_url, wh_sec))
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
    if device_id.is_empty() || card_code.is_empty() {
        return err_json("card_code and device_id are required");
    }

    if let Some(msg) = check_maintenance(&state).await {
        return err_json(&msg);
    }

    if let Some(reason) = is_blacklisted(&state, &ip, device_id).await {
        record_audit(
            &state.pool,
            "blocked",
            "client",
            Some(body.app_id.trim()),
            Some(card_code),
            Some(device_id),
            &ip,
            reason,
        )
        .await;
        return err_json(reason);
    }

    let (app_id, _, wh_url, wh_sec) =
        match resolve_app(&state, &body.app_id, &body.api_key).await {
            Ok(v) => v,
            Err(msg) => return err_json(msg),
        };

    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(_) => return err_json("Internal error"),
    };

    let card: Option<(String, String, i64, i64, String, Option<String>)> = sqlx::query_as(
        "SELECT id, status, duration_seconds, max_devices, metadata, expires_at
         FROM cards WHERE app_id = ?1 AND code = ?2",
    )
    .bind(&app_id)
    .bind(card_code)
    .fetch_optional(&mut *tx)
    .await
    .unwrap_or(None);

    let Some((card_id, status, duration_secs, max_devices, metadata_str, expires_at)) = card
    else {
        return err_json("Invalid license key");
    };

    if status == "disabled" {
        return err_json("License key is disabled");
    }
    if status == "frozen" {
        return err_json("License key is frozen");
    }
    if status == "expired" {
        return err_json("License key has expired");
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
                return err_json("License key has expired");
            }
        }
    }

    // Check if device already bound
    let existing_act: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM activations WHERE card_id = ?1 AND device_id = ?2",
    )
    .bind(&card_id)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await
    .unwrap_or(None);

    let dev_name = body.device_name.unwrap_or_default().trim().to_string();
    let bound_devices: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM activations WHERE card_id = ?1")
            .bind(&card_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(0);

    let final_bound = if let Some((act_id,)) = existing_act {
        let _ = sqlx::query(
            "UPDATE activations SET last_verified_at = ?1, ip_address = ?2, device_name = CASE WHEN ?3 = '' THEN device_name ELSE ?3 END WHERE id = ?4",
        )
        .bind(&now_str)
        .bind(&ip)
        .bind(&dev_name)
        .bind(&act_id)
        .execute(&mut *tx)
        .await;
        bound_devices
    } else {
        if bound_devices >= max_devices {
            return err_json("Device limit reached for this license key");
        }
        let act_id = Uuid::new_v4().to_string();
        if sqlx::query(
            "INSERT INTO activations (id, card_id, app_id, device_id, device_name, ip_address, activated_at, last_verified_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        )
        .bind(&act_id)
        .bind(&card_id)
        .bind(&app_id)
        .bind(device_id)
        .bind(&dev_name)
        .bind(&ip)
        .bind(&now_str)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            return err_json("Failed to bind device");
        }
        bound_devices + 1
    };

    let final_expires_at = if status == "unused" {
        let exp = if duration_secs > 0 {
            Some(to_iso(now + Duration::seconds(duration_secs)))
        } else {
            None
        };
        if sqlx::query(
            "UPDATE cards SET status = 'active', activated_at = ?1, expires_at = ?2 WHERE id = ?3",
        )
        .bind(&now_str)
        .bind(&exp)
        .bind(&card_id)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            return err_json("Failed to activate key");
        }
        exp
    } else {
        expires_at
    };

    if tx.commit().await.is_err() {
        return err_json("Internal error");
    }

    let remaining_seconds = final_expires_at
        .as_deref()
        .and_then(parse_iso)
        .map(|exp| (exp - now).num_seconds().max(0));

    record_audit(
        &state.pool,
        "activate",
        "client",
        Some(&app_id),
        Some(card_code),
        Some(device_id),
        &ip,
        "License key activated",
    )
    .await;

    dispatch_webhook(
        wh_url,
        wh_sec,
        "card.activated",
        json!({
            "app_id": app_id,
            "card_code": card_code,
            "device_id": device_id,
            "ip_address": ip,
            "expires_at": final_expires_at,
        }),
    );

    let meta_val: Value = serde_json::from_str(&metadata_str).unwrap_or_else(|_| json!({}));

    Json(json!({
        "success": true,
        "message": "Activated",
        "data": {
            "card_code": card_code,
            "status": "active",
            "expires_at": final_expires_at,
            "remaining_seconds": remaining_seconds,
            "max_devices": max_devices,
            "bound_devices": final_bound,
            "metadata": meta_val,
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
    if device_id.is_empty() || card_code.is_empty() {
        return err_json("card_code and device_id are required");
    }

    if let Some(msg) = check_maintenance(&state).await {
        return err_json(&msg);
    }

    if let Some(reason) = is_blacklisted(&state, &ip, device_id).await {
        record_audit(
            &state.pool,
            "blocked",
            "client",
            Some(body.app_id.trim()),
            Some(card_code),
            Some(device_id),
            &ip,
            reason,
        )
        .await;
        return err_json(reason);
    }

    let (app_id, _, _, _) = match resolve_app(&state, &body.app_id, &body.api_key).await {
        Ok(v) => v,
        Err(msg) => return err_json(msg),
    };

    let card: Option<(String, String, i64, i64, String, Option<String>)> = sqlx::query_as(
        "SELECT id, status, duration_seconds, max_devices, metadata, expires_at
         FROM cards WHERE app_id = ?1 AND code = ?2",
    )
    .bind(&app_id)
    .bind(card_code)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some((card_id, status, duration_secs, max_devices, metadata_str, expires_at)) = card
    else {
        return err_json("Invalid license key");
    };

    match status.as_str() {
        "unused" => return err_json("License key has not been activated"),
        "disabled" => return err_json("License key is disabled"),
        "frozen" => return err_json("License key is frozen"),
        "expired" => return err_json("License key has expired"),
        _ => {}
    }

    let now = Utc::now();
    let remaining_seconds = if duration_secs > 0 {
        if let Some(exp) = expires_at.as_deref().and_then(parse_iso) {
            if exp <= now {
                let _ = sqlx::query("UPDATE cards SET status = 'expired' WHERE id = ?1")
                    .bind(&card_id)
                    .execute(&state.pool)
                    .await;
                return err_json("License key has expired");
            }
            Some((exp - now).num_seconds().max(0))
        } else {
            None
        }
    } else {
        None
    };

    let act: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM activations WHERE card_id = ?1 AND device_id = ?2",
    )
    .bind(&card_id)
    .bind(device_id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some((act_id,)) = act else {
        return err_json("Device is not bound to this license key");
    };

    let now_str = now_iso();
    let _ = sqlx::query(
        "UPDATE activations SET last_verified_at = ?1, ip_address = ?2 WHERE id = ?3",
    )
    .bind(&now_str)
    .bind(&ip)
    .bind(&act_id)
    .execute(&state.pool)
    .await;

    record_audit(
        &state.pool,
        "verify",
        "client",
        Some(&app_id),
        Some(card_code),
        Some(device_id),
        &ip,
        "License verified",
    )
    .await;

    let meta_val: Value = serde_json::from_str(&metadata_str).unwrap_or_else(|_| json!({}));

    Json(json!({
        "success": true,
        "message": "Valid",
        "data": {
            "expires_at": expires_at,
            "remaining_seconds": remaining_seconds,
            "max_devices": max_devices,
            "metadata": meta_val,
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
    if device_id.is_empty() || card_code.is_empty() {
        return err_json("card_code and device_id are required");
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
        Err(_) => err_json("Internal error"),
    }
}

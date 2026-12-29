use crate::{error::AppError, routes::now_iso, state::AppState};
use axum::{
    extract::{Path, State},
    routing::{delete, get},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Serialize, sqlx::FromRow)]
pub struct IpBlacklistRow {
    pub id: String,
    pub ip: String,
    pub reason: String,
    pub created_at: String,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct DeviceBlacklistRow {
    pub id: String,
    pub device_id: String,
    pub reason: String,
    pub created_at: String,
}

#[derive(Deserialize)]
pub struct AddIpRequest {
    pub ip: String,
    pub reason: Option<String>,
}

#[derive(Deserialize)]
pub struct AddDeviceRequest {
    pub device_id: String,
    pub reason: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/blacklist/ips", get(list_ips).post(add_ip))
        .route("/blacklist/ips/:id", delete(remove_ip))
        .route("/blacklist/devices", get(list_devices).post(add_device))
        .route("/blacklist/devices/:id", delete(remove_device))
}

async fn list_ips(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let items: Vec<IpBlacklistRow> =
        sqlx::query_as("SELECT id, ip, reason, created_at FROM ip_blacklist ORDER BY created_at DESC")
            .fetch_all(&state.pool)
            .await?;
    Ok(Json(json!({ "success": true, "items": items })))
}

async fn add_ip(
    State(state): State<AppState>,
    Json(body): Json<AddIpRequest>,
) -> Result<Json<Value>, AppError> {
    let ip = body.ip.trim().to_string();
    if ip.parse::<IpAddr>().is_err() {
        return Err(AppError::BadRequest("Invalid IP address".into()));
    }
    let reason = body.reason.unwrap_or_default().trim().to_string();
    let id = Uuid::new_v4().to_string();
    let now = now_iso();

    let res = sqlx::query(
        "INSERT OR IGNORE INTO ip_blacklist (id, ip, reason, created_at) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&id)
    .bind(&ip)
    .bind(&reason)
    .bind(&now)
    .execute(&state.pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::Conflict("IP is already blacklisted".into()));
    }

    Ok(Json(json!({
        "success": true,
        "item": IpBlacklistRow { id, ip, reason, created_at: now }
    })))
}

async fn remove_ip(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let res = sqlx::query("DELETE FROM ip_blacklist WHERE id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Entry not found".into()));
    }
    Ok(Json(json!({ "success": true })))
}

async fn list_devices(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let items: Vec<DeviceBlacklistRow> = sqlx::query_as(
        "SELECT id, device_id, reason, created_at FROM device_blacklist ORDER BY created_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({ "success": true, "items": items })))
}

async fn add_device(
    State(state): State<AppState>,
    Json(body): Json<AddDeviceRequest>,
) -> Result<Json<Value>, AppError> {
    let device_id = body.device_id.trim().to_string();
    if device_id.is_empty() {
        return Err(AppError::BadRequest("device_id cannot be empty".into()));
    }
    let reason = body.reason.unwrap_or_default().trim().to_string();
    let id = Uuid::new_v4().to_string();
    let now = now_iso();

    let res = sqlx::query(
        "INSERT OR IGNORE INTO device_blacklist (id, device_id, reason, created_at) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&id)
    .bind(&device_id)
    .bind(&reason)
    .bind(&now)
    .execute(&state.pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::Conflict("Device is already blacklisted".into()));
    }

    Ok(Json(json!({
        "success": true,
        "item": DeviceBlacklistRow { id, device_id, reason, created_at: now }
    })))
}

async fn remove_device(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let res = sqlx::query("DELETE FROM device_blacklist WHERE id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Entry not found".into()));
    }
    Ok(Json(json!({ "success": true })))
}

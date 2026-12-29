use crate::{
    crypto::{decrypt_text, encrypt_text, generate_api_key, hash_api_key},
    error::AppError,
    routes::{logs::record_audit, now_iso},
    state::AppState,
    webhook::validate_webhook_url,
};
use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct AppRow {
    id: String,
    name: String,
    version: String,
    api_key_enc: String,
    status: String,
    allow_unbind: i64,
    webhook_url: String,
    webhook_secret: String,
    created_at: String,
    updated_at: String,
    card_count: i64,
    device_count: i64,
}

#[derive(Serialize)]
pub struct AppDto {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_key: String,
    pub status: String,
    pub allow_unbind: bool,
    pub webhook_url: String,
    pub webhook_secret: String,
    pub card_count: i64,
    pub device_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Deserialize)]
pub struct CreateAppRequest {
    pub name: String,
    pub version: Option<String>,
    pub allow_unbind: Option<bool>,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateAppRequest {
    pub name: Option<String>,
    pub version: Option<String>,
    pub status: Option<String>,
    pub allow_unbind: Option<bool>,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/apps", get(list_apps).post(create_app))
        .route("/apps/:id", axum::routing::patch(update_app).delete(delete_app))
        .route("/apps/:id/rotate-key", post(rotate_key))
}

async fn list_apps(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let rows: Vec<AppRow> = sqlx::query_as(
        "SELECT a.id, a.name, a.version, a.api_key_enc, a.status, a.allow_unbind,
                a.webhook_url, a.webhook_secret, a.created_at, a.updated_at,
                (SELECT COUNT(*) FROM cards c WHERE c.app_id = a.id) AS card_count,
                (SELECT COUNT(*) FROM activations act WHERE act.app_id = a.id) AS device_count
         FROM apps a
         ORDER BY a.created_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;

    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        let api_key = decrypt_text(&r.api_key_enc, &state.config.master_key)
            .unwrap_or_else(|_| "<decrypt-error-rotate-key>".to_string());
        items.push(AppDto {
            id: r.id,
            name: r.name,
            version: r.version,
            api_key,
            status: r.status,
            allow_unbind: r.allow_unbind != 0,
            webhook_url: r.webhook_url,
            webhook_secret: r.webhook_secret,
            card_count: r.card_count,
            device_count: r.device_count,
            created_at: r.created_at,
            updated_at: r.updated_at,
        });
    }

    Ok(Json(json!({ "success": true, "items": items })))
}

async fn create_app(
    State(state): State<AppState>,
    Json(body): Json<CreateAppRequest>,
) -> Result<Json<Value>, AppError> {
    let name = body.name.trim().to_string();
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::BadRequest(
            "App name must be 1..80 characters".into(),
        ));
    }

    let version = body
        .version
        .unwrap_or_else(|| "1.0.0".to_string())
        .trim()
        .to_string();
    let allow_unbind = body.allow_unbind.unwrap_or(true);
    let webhook_url = body.webhook_url.unwrap_or_default().trim().to_string();
    validate_webhook_url(&webhook_url).map_err(AppError::BadRequest)?;
    let webhook_secret = body.webhook_secret.unwrap_or_default().trim().to_string();

    let id = Uuid::new_v4().to_string();
    let api_key = generate_api_key();
    let api_key_hash = hash_api_key(&api_key, &state.config.master_key);
    let api_key_enc = encrypt_text(&api_key, &state.config.master_key)?;
    let now = now_iso();

    sqlx::query(
        "INSERT INTO apps (id, name, version, api_key_hash, api_key_enc, status, allow_unbind, webhook_url, webhook_secret, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?7, ?8, ?9, ?9)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&version)
    .bind(&api_key_hash)
    .bind(&api_key_enc)
    .bind(if allow_unbind { 1 } else { 0 })
    .bind(&webhook_url)
    .bind(&webhook_secret)
    .bind(&now)
    .execute(&state.pool)
    .await?;

    record_audit(
        &state.pool,
        "app_created",
        &state.config.admin_username,
        Some(&id),
        None,
        None,
        "admin",
        &format!("Created app '{}'", name),
    )
    .await;

    Ok(Json(json!({
        "success": true,
        "item": AppDto {
            id,
            name,
            version,
            api_key,
            status: "active".into(),
            allow_unbind,
            webhook_url,
            webhook_secret,
            card_count: 0,
            device_count: 0,
            created_at: now.clone(),
            updated_at: now,
        }
    })))
}

async fn update_app(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateAppRequest>,
) -> Result<Json<Value>, AppError> {
    let existing: Option<(String, String, String, i64, String, String)> = sqlx::query_as(
        "SELECT name, version, status, allow_unbind, webhook_url, webhook_secret FROM apps WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;

    let (cur_name, cur_ver, cur_status, cur_unbind, cur_wh_url, cur_wh_sec) =
        existing.ok_or_else(|| AppError::NotFound("App not found".into()))?;

    let name = body
        .name
        .map(|s| s.trim().to_string())
        .unwrap_or(cur_name);
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::BadRequest(
            "App name must be 1..80 characters".into(),
        ));
    }

    let version = body
        .version
        .map(|s| s.trim().to_string())
        .unwrap_or(cur_ver);
    let status = body.status.unwrap_or(cur_status);
    if status != "active" && status != "paused" {
        return Err(AppError::BadRequest(
            "Status must be 'active' or 'paused'".into(),
        ));
    }
    let allow_unbind = body.allow_unbind.unwrap_or(cur_unbind != 0);
    let webhook_url = body
        .webhook_url
        .map(|s| s.trim().to_string())
        .unwrap_or(cur_wh_url);
    validate_webhook_url(&webhook_url).map_err(AppError::BadRequest)?;
    let webhook_secret = body
        .webhook_secret
        .map(|s| s.trim().to_string())
        .unwrap_or(cur_wh_sec);

    let now = now_iso();
    sqlx::query(
        "UPDATE apps SET name = ?1, version = ?2, status = ?3, allow_unbind = ?4, webhook_url = ?5, webhook_secret = ?6, updated_at = ?7
         WHERE id = ?8",
    )
    .bind(&name)
    .bind(&version)
    .bind(&status)
    .bind(if allow_unbind { 1 } else { 0 })
    .bind(&webhook_url)
    .bind(&webhook_secret)
    .bind(&now)
    .bind(&id)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({ "success": true })))
}

async fn delete_app(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let res = sqlx::query("DELETE FROM apps WHERE id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("App not found".into()));
    }

    let app_payload_dir = std::path::Path::new(&state.config.payload_dir).join(&id);
    let _ = tokio::fs::remove_dir_all(&app_payload_dir).await;

    record_audit(
        &state.pool,
        "app_deleted",
        &state.config.admin_username,
        Some(&id),
        None,
        None,
        "admin",
        "Deleted app and associated keys",
    )
    .await;

    Ok(Json(json!({ "success": true })))
}

async fn rotate_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let new_key = generate_api_key();
    let new_hash = hash_api_key(&new_key, &state.config.master_key);
    let new_enc = encrypt_text(&new_key, &state.config.master_key)?;
    let now = now_iso();

    let res = sqlx::query(
        "UPDATE apps SET api_key_hash = ?1, api_key_enc = ?2, updated_at = ?3 WHERE id = ?4",
    )
    .bind(&new_hash)
    .bind(&new_enc)
    .bind(&now)
    .bind(&id)
    .execute(&state.pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("App not found".into()));
    }

    record_audit(
        &state.pool,
        "app_key_rotated",
        &state.config.admin_username,
        Some(&id),
        None,
        None,
        "admin",
        "Rotated app API key",
    )
    .await;

    Ok(Json(json!({ "success": true, "api_key": new_key })))
}

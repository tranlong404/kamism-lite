use crate::{error::AppError, routes::logs::record_audit, state::AppState};
use axum::{
    extract::{Path, Query, State},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct ListActivationsQuery {
    pub app_id: Option<String>,
    pub card_id: Option<String>,
    pub search: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct ActivationRow {
    pub id: String,
    pub card_id: String,
    pub card_code: String,
    pub app_id: String,
    pub app_name: String,
    pub device_id: String,
    pub device_name: String,
    pub ip_address: String,
    pub activated_at: String,
    pub last_verified_at: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/activations", get(list_activations))
        .route("/activations/:id", delete(unbind_activation))
        .route("/cards/:id/reset-devices", post(reset_card_devices))
}

async fn list_activations(
    State(state): State<AppState>,
    Query(q): Query<ListActivationsQuery>,
) -> Result<Json<Value>, AppError> {
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * page_size;
    let app_id = q.app_id.unwrap_or_default().trim().to_string();
    let card_id = q.card_id.unwrap_or_default().trim().to_string();
    let search = q.search.unwrap_or_default().trim().to_string();
    let like = format!("%{}%", search);

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM activations act
         JOIN cards c ON c.id = act.card_id
         WHERE (?1 = '' OR act.app_id = ?1)
           AND (?2 = '' OR act.card_id = ?2)
           AND (?3 = '' OR c.code LIKE ?4 OR act.device_id LIKE ?4 OR act.device_name LIKE ?4 OR act.ip_address LIKE ?4)",
    )
    .bind(&app_id)
    .bind(&card_id)
    .bind(&search)
    .bind(&like)
    .fetch_one(&state.pool)
    .await?;

    let items: Vec<ActivationRow> = sqlx::query_as(
        "SELECT act.id, act.card_id, c.code AS card_code, act.app_id, a.name AS app_name,
                act.device_id, act.device_name, act.ip_address, act.activated_at, act.last_verified_at
         FROM activations act
         JOIN cards c ON c.id = act.card_id
         JOIN apps a ON a.id = act.app_id
         WHERE (?1 = '' OR act.app_id = ?1)
           AND (?2 = '' OR act.card_id = ?2)
           AND (?3 = '' OR c.code LIKE ?4 OR act.device_id LIKE ?4 OR act.device_name LIKE ?4 OR act.ip_address LIKE ?4)
         ORDER BY act.last_verified_at DESC
         LIMIT ?5 OFFSET ?6",
    )
    .bind(&app_id)
    .bind(&card_id)
    .bind(&search)
    .bind(&like)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "success": true,
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

async fn unbind_activation(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT app_id, device_id FROM activations WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (app_id, device_id) =
        row.ok_or_else(|| AppError::NotFound("Activation record not found".into()))?;

    sqlx::query("DELETE FROM activations WHERE id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await?;

    record_audit(
        &state.pool,
        "admin_unbind",
        &state.config.admin_username,
        Some(&app_id),
        None,
        Some(&device_id),
        "admin",
        "Admin unbound device",
    )
    .await;

    Ok(Json(json!({ "success": true })))
}

async fn reset_card_devices(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let card: Option<(String, String)> =
        sqlx::query_as("SELECT app_id, code FROM cards WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (app_id, code) = card.ok_or_else(|| AppError::NotFound("Key not found".into()))?;

    let res = sqlx::query("DELETE FROM activations WHERE card_id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await?;

    record_audit(
        &state.pool,
        "admin_reset_hwid",
        &state.config.admin_username,
        Some(&app_id),
        Some(&code),
        None,
        "admin",
        &format!("Reset {} bound device(s)", res.rows_affected()),
    )
    .await;

    Ok(Json(json!({
        "success": true,
        "removed": res.rows_affected(),
    })))
}

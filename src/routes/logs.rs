use crate::{error::AppError, routes::now_iso, state::AppState};
use axum::{
    extract::{Query, State},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;

#[allow(clippy::too_many_arguments)]
pub async fn record_audit(
    pool: &SqlitePool,
    event_type: &str,
    actor: &str,
    app_id: Option<&str>,
    card_code: Option<&str>,
    device_id: Option<&str>,
    ip_address: &str,
    detail: &str,
) {
    let now = now_iso();
    if let Err(e) = sqlx::query(
        "INSERT INTO audit_logs (event_type, actor, app_id, card_code, device_id, ip_address, detail, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(event_type)
    .bind(actor)
    .bind(app_id)
    .bind(card_code)
    .bind(device_id)
    .bind(ip_address)
    .bind(detail)
    .bind(&now)
    .execute(pool)
    .await
    {
        tracing::warn!("Failed to insert audit log: {}", e);
    }
}

#[derive(Deserialize)]
pub struct LogsQuery {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub event_type: Option<String>,
    pub search: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct AuditLogRow {
    pub id: i64,
    pub event_type: String,
    pub actor: String,
    pub app_id: Option<String>,
    pub card_code: Option<String>,
    pub device_id: Option<String>,
    pub ip_address: String,
    pub detail: String,
    pub created_at: String,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/logs", get(list_logs).delete(clear_logs))
}

async fn list_logs(
    State(state): State<AppState>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<Value>, AppError> {
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * page_size;
    let event_type = q.event_type.unwrap_or_default().trim().to_string();
    let search = q.search.unwrap_or_default().trim().to_string();
    let like = format!("%{}%", search);

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE (?1 = '' OR event_type = ?1)
           AND (?2 = '' OR card_code LIKE ?3 OR device_id LIKE ?3 OR ip_address LIKE ?3 OR detail LIKE ?3)",
    )
    .bind(&event_type)
    .bind(&search)
    .bind(&like)
    .fetch_one(&state.pool)
    .await?;

    let items: Vec<AuditLogRow> = sqlx::query_as(
        "SELECT id, event_type, actor, app_id, card_code, device_id, ip_address, detail, created_at
         FROM audit_logs
         WHERE (?1 = '' OR event_type = ?1)
           AND (?2 = '' OR card_code LIKE ?3 OR device_id LIKE ?3 OR ip_address LIKE ?3 OR detail LIKE ?3)
         ORDER BY id DESC
         LIMIT ?4 OFFSET ?5",
    )
    .bind(&event_type)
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

async fn clear_logs(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    sqlx::query("DELETE FROM audit_logs").execute(&state.pool).await?;
    Ok(Json(json!({ "success": true })))
}

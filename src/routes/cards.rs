use crate::{
    crypto::generate_card_code,
    error::AppError,
    routes::{logs::record_audit, now_iso, parse_iso, to_iso},
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    routing::{get, patch, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ListCardsQuery {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub app_id: Option<String>,
    pub status: Option<String>,
    pub search: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct CardRow {
    pub id: String,
    pub app_id: String,
    pub app_name: String,
    pub code: String,
    pub status: String,
    pub duration_seconds: i64,
    pub max_devices: i64,
    pub bound_devices: i64,
    pub note: String,
    pub metadata: String,
    pub activated_at: Option<String>,
    pub expires_at: Option<String>,
    pub frozen_at: Option<String>,
    pub created_at: String,
}

#[derive(Deserialize)]
pub struct GenerateCardsRequest {
    pub app_id: String,
    pub count: i64,
    pub duration_seconds: i64,
    pub max_devices: i64,
    pub prefix: Option<String>,
    pub segment_count: Option<usize>,
    pub segment_len: Option<usize>,
    pub note: Option<String>,
    pub metadata: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateCardRequest {
    pub note: Option<String>,
    pub max_devices: Option<i64>,
    pub status: Option<String>,
    pub metadata: Option<String>,
}

#[derive(Deserialize)]
pub struct BulkExtendRequest {
    pub ids: Vec<String>,
    pub seconds: i64,
}

#[derive(Deserialize)]
pub struct BulkStatusRequest {
    pub ids: Vec<String>,
    pub status: String,
}

#[derive(Deserialize)]
pub struct BulkIdsRequest {
    pub ids: Vec<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/cards", get(list_cards))
        .route("/cards/generate", post(generate_cards))
        .route("/cards/bulk-extend", post(bulk_extend))
        .route("/cards/bulk-status", post(bulk_status))
        .route("/cards/bulk-delete", post(bulk_delete))
        .route("/cards/:id", patch(update_card).delete(delete_card))
        .route("/cards/:id/freeze", post(freeze_card))
        .route("/cards/:id/unfreeze", post(unfreeze_card))
}

async fn list_cards(
    State(state): State<AppState>,
    Query(q): Query<ListCardsQuery>,
) -> Result<Json<Value>, AppError> {
    let now_str = now_iso();
    sqlx::query(
        "UPDATE cards SET status = 'expired'
         WHERE status = 'active' AND duration_seconds > 0 AND expires_at IS NOT NULL AND expires_at <= ?1",
    )
    .bind(&now_str)
    .execute(&state.pool)
    .await?;

    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * page_size;
    let app_id = q.app_id.unwrap_or_default().trim().to_string();
    let status = q.status.unwrap_or_default().trim().to_string();
    let search = q.search.unwrap_or_default().trim().to_string();
    let like = format!("%{}%", search);

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM cards c
         WHERE (?1 = '' OR c.app_id = ?1)
           AND (?2 = '' OR c.status = ?2)
           AND (?3 = '' OR c.code LIKE ?4 OR c.note LIKE ?4)",
    )
    .bind(&app_id)
    .bind(&status)
    .bind(&search)
    .bind(&like)
    .fetch_one(&state.pool)
    .await?;

    let items: Vec<CardRow> = sqlx::query_as(
        "SELECT c.id, c.app_id, a.name AS app_name, c.code, c.status, c.duration_seconds,
                c.max_devices,
                (SELECT COUNT(*) FROM activations act WHERE act.card_id = c.id) AS bound_devices,
                c.note, c.metadata, c.activated_at, c.expires_at, c.frozen_at, c.created_at
         FROM cards c
         JOIN apps a ON a.id = c.app_id
         WHERE (?1 = '' OR c.app_id = ?1)
           AND (?2 = '' OR c.status = ?2)
           AND (?3 = '' OR c.code LIKE ?4 OR c.note LIKE ?4)
         ORDER BY c.created_at DESC
         LIMIT ?5 OFFSET ?6",
    )
    .bind(&app_id)
    .bind(&status)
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

async fn generate_cards(
    State(state): State<AppState>,
    Json(body): Json<GenerateCardsRequest>,
) -> Result<Json<Value>, AppError> {
    if !(1..=1000).contains(&body.count) {
        return Err(AppError::BadRequest("Count must be 1..1000".into()));
    }
    if body.duration_seconds < 0 {
        return Err(AppError::BadRequest(
            "duration_seconds must be >= 0 (0 = lifetime)".into(),
        ));
    }
    if !(1..=100).contains(&body.max_devices) {
        return Err(AppError::BadRequest("max_devices must be 1..100".into()));
    }

    let app_exists: Option<(String,)> = sqlx::query_as("SELECT id FROM apps WHERE id = ?1")
        .bind(&body.app_id)
        .fetch_optional(&state.pool)
        .await?;
    if app_exists.is_none() {
        return Err(AppError::NotFound("Target app not found".into()));
    }

    let prefix = body.prefix.unwrap_or_else(|| "KAMI".to_string());
    let seg_count = body.segment_count.unwrap_or(4).clamp(1, 8);
    let seg_len = body.segment_len.unwrap_or(4).clamp(2, 8);
    let note = body.note.unwrap_or_default().trim().to_string();
    let metadata = body
        .metadata
        .unwrap_or_else(|| "{}".to_string())
        .trim()
        .to_string();
    if serde_json::from_str::<Value>(&metadata).is_err() {
        return Err(AppError::BadRequest("metadata must be valid JSON".into()));
    }

    let now = now_iso();
    let mut tx = state.pool.begin().await?;
    let mut codes = Vec::with_capacity(body.count as usize);

    for _ in 0..body.count {
        let id = Uuid::new_v4().to_string();
        let mut inserted = false;
        for _attempt in 0..5 {
            let code = generate_card_code(&prefix, seg_count, seg_len);
            let res = sqlx::query(
                "INSERT OR IGNORE INTO cards (id, app_id, code, status, duration_seconds, max_devices, note, metadata, created_at)
                 VALUES (?1, ?2, ?3, 'unused', ?4, ?5, ?6, ?7, ?8)",
            )
            .bind(&id)
            .bind(&body.app_id)
            .bind(&code)
            .bind(body.duration_seconds)
            .bind(body.max_devices)
            .bind(&note)
            .bind(&metadata)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() == 1 {
                codes.push(code);
                inserted = true;
                break;
            }
        }
        if !inserted {
            return Err(AppError::Conflict(
                "Failed to generate unique card codes after retries".into(),
            ));
        }
    }

    tx.commit().await?;

    record_audit(
        &state.pool,
        "cards_generated",
        &state.config.admin_username,
        Some(&body.app_id),
        None,
        None,
        "admin",
        &format!("Generated {} key(s)", codes.len()),
    )
    .await;

    Ok(Json(json!({
        "success": true,
        "count": codes.len(),
        "codes": codes,
    })))
}

async fn update_card(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateCardRequest>,
) -> Result<Json<Value>, AppError> {
    let existing: Option<(String, i64, String, String)> =
        sqlx::query_as("SELECT note, max_devices, status, metadata FROM cards WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (cur_note, cur_max, cur_status, cur_meta) =
        existing.ok_or_else(|| AppError::NotFound("Key not found".into()))?;

    let note = body.note.map(|s| s.trim().to_string()).unwrap_or(cur_note);
    let max_devices = body.max_devices.unwrap_or(cur_max);
    if !(1..=100).contains(&max_devices) {
        return Err(AppError::BadRequest("max_devices must be 1..100".into()));
    }
    let status = body.status.unwrap_or(cur_status);
    if !matches!(
        status.as_str(),
        "unused" | "active" | "frozen" | "expired" | "disabled"
    ) {
        return Err(AppError::BadRequest("Invalid key status".into()));
    }
    let metadata = body
        .metadata
        .map(|s| s.trim().to_string())
        .unwrap_or(cur_meta);
    if serde_json::from_str::<Value>(&metadata).is_err() {
        return Err(AppError::BadRequest("metadata must be valid JSON".into()));
    }

    sqlx::query(
        "UPDATE cards SET note = ?1, max_devices = ?2, status = ?3, metadata = ?4 WHERE id = ?5",
    )
    .bind(&note)
    .bind(max_devices)
    .bind(&status)
    .bind(&metadata)
    .bind(&id)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({ "success": true })))
}

async fn delete_card(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let res = sqlx::query("DELETE FROM cards WHERE id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Key not found".into()));
    }
    Ok(Json(json!({ "success": true })))
}

async fn freeze_card(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT code, status FROM cards WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (code, status) = row.ok_or_else(|| AppError::NotFound("Key not found".into()))?;
    if status != "active" {
        return Err(AppError::BadRequest(
            "Only active keys can be frozen".into(),
        ));
    }

    let now = now_iso();
    sqlx::query("UPDATE cards SET status = 'frozen', frozen_at = ?1 WHERE id = ?2")
        .bind(&now)
        .bind(&id)
        .execute(&state.pool)
        .await?;

    record_audit(
        &state.pool,
        "card_frozen",
        &state.config.admin_username,
        None,
        Some(&code),
        None,
        "admin",
        "Key countdown frozen",
    )
    .await;

    Ok(Json(json!({ "success": true })))
}

async fn unfreeze_card(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let row: Option<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT code, status, expires_at, frozen_at FROM cards WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    let (code, status, expires_at, frozen_at) =
        row.ok_or_else(|| AppError::NotFound("Key not found".into()))?;
    if status != "frozen" {
        return Err(AppError::BadRequest("Key is not frozen".into()));
    }

    let now = Utc::now();
    let new_expires = match (expires_at.and_then(|s| parse_iso(&s)), frozen_at.and_then(|s| parse_iso(&s))) {
        (Some(exp), Some(fzn)) => {
            let paused_secs = (now - fzn).num_seconds().max(0);
            Some(to_iso(exp + Duration::seconds(paused_secs)))
        }
        (Some(exp), None) => Some(to_iso(exp)),
        _ => None,
    };

    sqlx::query(
        "UPDATE cards SET status = 'active', frozen_at = NULL, expires_at = ?1 WHERE id = ?2",
    )
    .bind(&new_expires)
    .bind(&id)
    .execute(&state.pool)
    .await?;

    record_audit(
        &state.pool,
        "card_unfrozen",
        &state.config.admin_username,
        None,
        Some(&code),
        None,
        "admin",
        "Key countdown resumed",
    )
    .await;

    Ok(Json(json!({ "success": true, "expires_at": new_expires })))
}

async fn bulk_extend(
    State(state): State<AppState>,
    Json(body): Json<BulkExtendRequest>,
) -> Result<Json<Value>, AppError> {
    if body.ids.is_empty() || body.seconds == 0 {
        return Err(AppError::BadRequest(
            "Provide non-empty ids and non-zero seconds".into(),
        ));
    }

    let now = Utc::now();
    let mut updated = 0i64;
    let mut tx = state.pool.begin().await?;

    for id in &body.ids {
        let row: Option<(String, i64, Option<String>)> = sqlx::query_as(
            "SELECT status, duration_seconds, expires_at FROM cards WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((status, duration_secs, expires_at)) = row else {
            continue;
        };

        if duration_secs == 0 {
            continue; // Lifetime keys have no expiration to shift
        }

        if let Some(exp_dt) = expires_at.and_then(|s| parse_iso(&s)) {
            let new_exp = exp_dt + Duration::seconds(body.seconds);
            let new_status = if status == "disabled" || status == "frozen" {
                status
            } else if new_exp <= now {
                "expired".to_string()
            } else {
                "active".to_string()
            };
            sqlx::query("UPDATE cards SET expires_at = ?1, status = ?2 WHERE id = ?3")
                .bind(to_iso(new_exp))
                .bind(&new_status)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            updated += 1;
        } else {
            let new_dur = (duration_secs + body.seconds).max(60);
            sqlx::query("UPDATE cards SET duration_seconds = ?1 WHERE id = ?2")
                .bind(new_dur)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            updated += 1;
        }
    }

    tx.commit().await?;
    Ok(Json(json!({ "success": true, "updated": updated })))
}

async fn bulk_status(
    State(state): State<AppState>,
    Json(body): Json<BulkStatusRequest>,
) -> Result<Json<Value>, AppError> {
    if body.ids.is_empty() {
        return Err(AppError::BadRequest("Provide non-empty ids".into()));
    }
    if body.status != "disabled" && body.status != "enable" {
        return Err(AppError::BadRequest(
            "status must be 'disabled' or 'enable'".into(),
        ));
    }

    let now = Utc::now();
    let mut updated = 0i64;
    let mut tx = state.pool.begin().await?;

    for id in &body.ids {
        if body.status == "disabled" {
            let res = sqlx::query("UPDATE cards SET status = 'disabled' WHERE id = ?1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            updated += res.rows_affected() as i64;
        } else {
            let row: Option<(Option<String>, Option<String>, i64)> = sqlx::query_as(
                "SELECT activated_at, expires_at, duration_seconds FROM cards WHERE id = ?1 AND status = 'disabled'",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((activated_at, expires_at, dur)) = row else {
                continue;
            };
            let restored = if activated_at.is_none() {
                "unused"
            } else if dur > 0 {
                match expires_at.and_then(|s| parse_iso(&s)) {
                    Some(exp) if exp <= now => "expired",
                    _ => "active",
                }
            } else {
                "active"
            };
            sqlx::query("UPDATE cards SET status = ?1 WHERE id = ?2")
                .bind(restored)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            updated += 1;
        }
    }

    tx.commit().await?;
    Ok(Json(json!({ "success": true, "updated": updated })))
}

async fn bulk_delete(
    State(state): State<AppState>,
    Json(body): Json<BulkIdsRequest>,
) -> Result<Json<Value>, AppError> {
    if body.ids.is_empty() {
        return Err(AppError::BadRequest("Provide non-empty ids".into()));
    }
    let mut deleted = 0i64;
    let mut tx = state.pool.begin().await?;
    for id in &body.ids {
        let res = sqlx::query("DELETE FROM cards WHERE id = ?1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        deleted += res.rows_affected() as i64;
    }
    tx.commit().await?;
    Ok(Json(json!({ "success": true, "deleted": deleted })))
}

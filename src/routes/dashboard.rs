use crate::{
    error::AppError,
    routes::{logs::AuditLogRow, now_iso, to_iso},
    state::AppState,
};
use axum::{extract::State, routing::get, Json, Router};
use chrono::{Duration, Utc};
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new().route("/dashboard/stats", get(stats))
}

async fn stats(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let now_str = now_iso();
    // Keep expired status accurate before aggregating
    sqlx::query(
        "UPDATE cards SET status = 'expired'
         WHERE status = 'active' AND duration_seconds > 0 AND expires_at IS NOT NULL AND expires_at <= ?1",
    )
    .bind(&now_str)
    .execute(&state.pool)
    .await?;

    let apps_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps")
        .fetch_one(&state.pool)
        .await?;

    let total_cards: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cards")
        .fetch_one(&state.pool)
        .await?;
    let unused_cards: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cards WHERE status = 'unused'")
        .fetch_one(&state.pool)
        .await?;
    let active_cards: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cards WHERE status = 'active'")
        .fetch_one(&state.pool)
        .await?;
    let frozen_cards: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cards WHERE status = 'frozen'")
        .fetch_one(&state.pool)
        .await?;
    let expired_cards: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cards WHERE status = 'expired'")
        .fetch_one(&state.pool)
        .await?;
    let disabled_cards: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM cards WHERE status = 'disabled'")
            .fetch_one(&state.pool)
            .await?;

    let active_devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM activations")
        .fetch_one(&state.pool)
        .await?;

    let blocked_ips: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ip_blacklist")
        .fetch_one(&state.pool)
        .await?;
    let blocked_devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_blacklist")
        .fetch_one(&state.pool)
        .await?;

    let since_24h = to_iso(Utc::now() - Duration::hours(24));
    let activations_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'activate' AND created_at >= ?1",
    )
    .bind(&since_24h)
    .fetch_one(&state.pool)
    .await?;
    let verifications_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'verify' AND created_at >= ?1",
    )
    .bind(&since_24h)
    .fetch_one(&state.pool)
    .await?;
    let blocked_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'blocked' AND created_at >= ?1",
    )
    .bind(&since_24h)
    .fetch_one(&state.pool)
    .await?;

    // 7-day daily activity breakdown
    let since_7d = to_iso(Utc::now() - Duration::days(6));
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT substr(created_at, 1, 10) AS day,
                SUM(CASE WHEN event_type = 'activate' THEN 1 ELSE 0 END),
                SUM(CASE WHEN event_type = 'verify' THEN 1 ELSE 0 END)
         FROM audit_logs
         WHERE created_at >= ?1
         GROUP BY day
         ORDER BY day ASC",
    )
    .bind(&since_7d)
    .fetch_all(&state.pool)
    .await?;

    let mut daily = Vec::with_capacity(7);
    for offset in (0..7).rev() {
        let day_str = (Utc::now() - Duration::days(offset))
            .format("%Y-%m-%d")
            .to_string();
        let found = rows.iter().find(|(d, _, _)| d == &day_str);
        daily.push(json!({
            "date": day_str,
            "activations": found.map(|x| x.1).unwrap_or(0),
            "verifications": found.map(|x| x.2).unwrap_or(0),
        }));
    }

    let recent_logs: Vec<AuditLogRow> = sqlx::query_as(
        "SELECT id, event_type, actor, app_id, card_code, device_id, ip_address, detail, created_at
         FROM audit_logs ORDER BY id DESC LIMIT 12",
    )
    .fetch_all(&state.pool)
    .await?;

    let db_size_bytes = std::fs::metadata(&state.config.db_path)
        .map(|m| m.len())
        .unwrap_or(0);

    Ok(Json(json!({
        "success": true,
        "apps_count": apps_count,
        "cards": {
            "total": total_cards,
            "unused": unused_cards,
            "active": active_cards,
            "frozen": frozen_cards,
            "expired": expired_cards,
            "disabled": disabled_cards,
        },
        "active_devices": active_devices,
        "blacklist_total": blocked_ips + blocked_devices,
        "last_24h": {
            "activations": activations_24h,
            "verifications": verifications_24h,
            "blocked": blocked_24h,
        },
        "daily_activity": daily,
        "recent_logs": recent_logs,
        "system": {
            "uptime_seconds": state.started_at.elapsed().as_secs(),
            "db_size_bytes": db_size_bytes,
        }
    })))
}

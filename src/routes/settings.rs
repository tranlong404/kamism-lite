use crate::{error::AppError, state::AppState};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct UpdateSettingsRequest {
    pub maintenance_mode: Option<bool>,
    pub maintenance_message: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings", get(get_settings).patch(update_settings))
        .route("/settings/backup", get(download_backup))
}

async fn get_settings(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM settings")
        .fetch_all(&state.pool)
        .await?;

    let mut maintenance_mode = false;
    let mut maintenance_message = String::new();
    for (k, v) in rows {
        match k.as_str() {
            "maintenance_mode" => maintenance_mode = v == "true",
            "maintenance_message" => maintenance_message = v,
            _ => {}
        }
    }

    let db_size_bytes = std::fs::metadata(&state.config.db_path)
        .map(|m| m.len())
        .unwrap_or(0);

    Ok(Json(json!({
        "success": true,
        "maintenance_mode": maintenance_mode,
        "maintenance_message": maintenance_message,
        "uptime_seconds": state.started_at.elapsed().as_secs(),
        "db_path": state.config.db_path,
        "db_size_bytes": db_size_bytes,
        "signing_public_key": state.config.signing_public_key_hex,
        "auto_freeze_subnets": state.config.auto_freeze_subnets,
        "auto_freeze_streams": state.config.auto_freeze_streams,
    })))
}

async fn update_settings(
    State(state): State<AppState>,
    Json(body): Json<UpdateSettingsRequest>,
) -> Result<Json<Value>, AppError> {
    if let Some(mode) = body.maintenance_mode {
        let val = if mode { "true" } else { "false" };
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('maintenance_mode', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(val)
        .execute(&state.pool)
        .await?;
    }

    if let Some(msg) = body.maintenance_message {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('maintenance_message', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(msg.trim())
        .execute(&state.pool)
        .await?;
    }

    Ok(Json(json!({ "success": true })))
}

async fn download_backup(State(state): State<AppState>) -> Result<Response, AppError> {
    let backup_dir = std::path::Path::new(&state.config.db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(std::env::temp_dir);
    let tmp_path = backup_dir.join(format!(".kamism-backup-{}.db", Uuid::new_v4()));
    let tmp_str = tmp_path.to_string_lossy().to_string();

    sqlx::query("VACUUM INTO ?1")
        .bind(&tmp_str)
        .execute(&state.pool)
        .await?;

    let bytes = tokio::fs::read(&tmp_path).await.map_err(anyhow::Error::from)?;
    let _ = tokio::fs::remove_file(&tmp_path).await;

    let filename = format!(
        "kamism-backup-{}.db",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    );
    let disposition = format!("attachment; filename=\"{}\"", filename);

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    )
        .into_response())
}

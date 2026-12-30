use crate::{
    crypto::{
        encrypt_chunk, find_all_subslice, verify_watermark_block, PAYLOAD_CHUNK_SIZE,
        WATERMARK_MAGIC, WATERMARK_PATCH_PREFIX, WATERMARK_SLOT_LEN,
    },
    error::AppError,
    routes::{logs::record_audit, now_iso},
    state::AppState,
};
use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, State},
    routing::{delete, get, post},
    Json, Router,
};
use rand::RngCore;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path as FsPath;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

#[derive(Serialize, sqlx::FromRow)]
pub struct PayloadRow {
    pub id: String,
    pub app_id: String,
    pub version: String,
    pub filename: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub notes: String,
    pub is_active: i64,
    pub download_count: i64,
    pub watermark_offsets: String,
    pub created_at: String,
}

pub fn router(max_payload_bytes: usize) -> Router<AppState> {
    let upload_route = Router::new()
        .route("/apps/:id/payloads", post(upload_payload))
        .route("/payloads/trace-leak", post(trace_leak))
        .layer(DefaultBodyLimit::max(max_payload_bytes + 1024 * 1024));

    Router::new()
        .route("/apps/:id/payloads", get(list_payloads))
        .merge(upload_route)
        .route("/payloads/:id/activate", post(activate_payload))
        .route("/payloads/:id", delete(delete_payload))
}

fn scan_chunk_watermarks(
    tail: &mut Vec<u8>,
    plain: &[u8],
    plain_offset: u64,
    found: &mut Vec<u64>,
) {
    let mut scan_buf = Vec::with_capacity(tail.len() + plain.len());
    scan_buf.extend_from_slice(tail);
    scan_buf.extend_from_slice(plain);
    let base_offset = plain_offset.saturating_sub(tail.len() as u64);

    for rel in find_all_subslice(&scan_buf, WATERMARK_MAGIC) {
        let abs = base_offset + rel as u64;
        if found.last().copied() != Some(abs) && !found.contains(&abs) {
            found.push(abs);
        }
    }

    let keep = scan_buf.len().min(WATERMARK_MAGIC.len() - 1);
    tail.clear();
    tail.extend_from_slice(&scan_buf[scan_buf.len() - keep..]);
}

async fn list_payloads(
    State(state): State<AppState>,
    Path(app_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let items: Vec<PayloadRow> = sqlx::query_as(
        "SELECT id, app_id, version, filename, size_bytes, sha256, notes, is_active, download_count, watermark_offsets, created_at
         FROM payloads WHERE app_id = ?1 ORDER BY created_at DESC",
    )
    .bind(&app_id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({ "success": true, "items": items })))
}

async fn upload_payload(
    State(state): State<AppState>,
    Path(app_id): Path<String>,
    mut multipart: Multipart,
) -> Result<Json<Value>, AppError> {
    let app_exists: Option<(String,)> = sqlx::query_as("SELECT id FROM apps WHERE id = ?1")
        .bind(&app_id)
        .fetch_optional(&state.pool)
        .await?;
    if app_exists.is_none() {
        return Err(AppError::NotFound("App not found".into()));
    }

    let mut version = "1.0.0".to_string();
    let mut notes = String::new();
    let mut activate = true;
    let mut uploaded: Option<(String, String, String, i64, String, String)> = None;

    let payload_id = Uuid::new_v4().to_string();
    let rel_path = format!("{}/{}.enc", app_id, payload_id);
    let full_path = FsPath::new(&state.config.payload_dir).join(&rel_path);

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid multipart payload: {}", e)))?
    {
        let field_name = field.name().unwrap_or("").to_string();
        match field_name.as_str() {
            "version" => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Invalid version field: {}", e)))?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    version = trimmed.chars().take(64).collect();
                }
            }
            "notes" => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Invalid notes field: {}", e)))?;
                notes = text.trim().chars().take(500).collect();
            }
            "activate" => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Invalid activate field: {}", e)))?;
                let lower = text.trim().to_ascii_lowercase();
                activate = lower != "false" && lower != "0";
            }
            "file" => {
                if uploaded.is_some() {
                    let _ = tokio::fs::remove_file(&full_path).await;
                    return Err(AppError::BadRequest(
                        "Only one file may be uploaded per request".into(),
                    ));
                }

                let raw_name = field.file_name().unwrap_or("payload.bin").to_string();
                let safe_filename = FsPath::new(&raw_name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("payload.bin")
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    .take(128)
                    .collect::<String>();
                let filename = if safe_filename.is_empty() {
                    "payload.bin".to_string()
                } else {
                    safe_filename
                };

                if let Some(parent) = full_path.parent() {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(anyhow::Error::from)?;
                }

                let mut file = tokio::fs::File::create(&full_path)
                    .await
                    .map_err(anyhow::Error::from)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file
                        .set_permissions(std::fs::Permissions::from_mode(0o600))
                        .await;
                }

                let mut base_nonce = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut base_nonce);
                if let Err(e) = file.write_all(&base_nonce).await {
                    let _ = tokio::fs::remove_file(&full_path).await;
                    return Err(AppError::Internal(e.into()));
                }

                let mut hasher = Sha256::new();
                let mut buf = Vec::with_capacity(PAYLOAD_CHUNK_SIZE);
                let mut total_bytes: usize = 0;
                let mut plain_offset: u64 = 0;
                let mut chunk_idx: u32 = 0;
                let mut wm_tail: Vec<u8> = Vec::new();
                let mut wm_offsets: Vec<u64> = Vec::new();

                loop {
                    let next = match field.chunk().await {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = tokio::fs::remove_file(&full_path).await;
                            return Err(AppError::BadRequest(format!(
                                "Failed reading upload stream: {}",
                                e
                            )));
                        }
                    };

                    let Some(bytes) = next else {
                        break;
                    };

                    total_bytes = total_bytes.saturating_add(bytes.len());
                    if total_bytes > state.config.max_payload_bytes {
                        let _ = tokio::fs::remove_file(&full_path).await;
                        return Err(AppError::BadRequest(format!(
                            "Payload exceeds limit of {} MB",
                            state.config.max_payload_bytes / (1024 * 1024)
                        )));
                    }

                    buf.extend_from_slice(&bytes);
                    while buf.len() >= PAYLOAD_CHUNK_SIZE {
                        let plain: Vec<u8> = buf.drain(..PAYLOAD_CHUNK_SIZE).collect();
                        scan_chunk_watermarks(&mut wm_tail, &plain, plain_offset, &mut wm_offsets);
                        plain_offset += plain.len() as u64;
                        hasher.update(&plain);
                        let cipher = match encrypt_chunk(
                            &state.config.master_key,
                            &base_nonce,
                            chunk_idx,
                            &plain,
                        ) {
                            Ok(c) => c,
                            Err(e) => {
                                let _ = tokio::fs::remove_file(&full_path).await;
                                return Err(AppError::Internal(e));
                            }
                        };
                        chunk_idx = chunk_idx.saturating_add(1);
                        let len_bytes = (cipher.len() as u32).to_be_bytes();
                        if file.write_all(&len_bytes).await.is_err()
                            || file.write_all(&cipher).await.is_err()
                        {
                            let _ = tokio::fs::remove_file(&full_path).await;
                            return Err(AppError::Internal(anyhow::anyhow!(
                                "Failed writing encrypted payload"
                            )));
                        }
                    }
                }

                if total_bytes == 0 {
                    let _ = tokio::fs::remove_file(&full_path).await;
                    return Err(AppError::BadRequest("Uploaded file is empty".into()));
                }

                if !buf.is_empty() {
                    scan_chunk_watermarks(&mut wm_tail, &buf, plain_offset, &mut wm_offsets);
                    hasher.update(&buf);
                    let cipher = match encrypt_chunk(
                        &state.config.master_key,
                        &base_nonce,
                        chunk_idx,
                        &buf,
                    ) {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = tokio::fs::remove_file(&full_path).await;
                            return Err(AppError::Internal(e));
                        }
                    };
                    let len_bytes = (cipher.len() as u32).to_be_bytes();
                    if file.write_all(&len_bytes).await.is_err()
                        || file.write_all(&cipher).await.is_err()
                    {
                        let _ = tokio::fs::remove_file(&full_path).await;
                        return Err(AppError::Internal(anyhow::anyhow!(
                            "Failed writing final encrypted chunk"
                        )));
                    }
                }

                if let Err(e) = file.flush().await {
                    let _ = tokio::fs::remove_file(&full_path).await;
                    return Err(AppError::Internal(e.into()));
                }

                let sha256 = hex::encode(hasher.finalize());
                let wm_json = serde_json::to_string(&wm_offsets).unwrap_or_else(|_| "[]".into());
                uploaded = Some((
                    payload_id.clone(),
                    filename,
                    rel_path.clone(),
                    total_bytes as i64,
                    sha256,
                    wm_json,
                ));
            }
            _ => {}
        }
    }

    let Some((id, filename, storage_path, size_bytes, sha256, watermark_offsets)) = uploaded else {
        return Err(AppError::BadRequest("Missing 'file' multipart field".into()));
    };

    let now = now_iso();
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            let _ = tokio::fs::remove_file(&full_path).await;
            return Err(e.into());
        }
    };

    if activate {
        sqlx::query("UPDATE payloads SET is_active = 0 WHERE app_id = ?1")
            .bind(&app_id)
            .execute(&mut *tx)
            .await?;
    }

    let is_active = if activate { 1 } else { 0 };
    if let Err(e) = sqlx::query(
        "INSERT INTO payloads (id, app_id, version, filename, storage_path, size_bytes, sha256, notes, is_active, download_count, watermark_offsets, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11)",
    )
    .bind(&id)
    .bind(&app_id)
    .bind(&version)
    .bind(&filename)
    .bind(&storage_path)
    .bind(size_bytes)
    .bind(&sha256)
    .bind(&notes)
    .bind(is_active)
    .bind(&watermark_offsets)
    .bind(&now)
    .execute(&mut *tx)
    .await
    {
        let _ = tokio::fs::remove_file(&full_path).await;
        return Err(e.into());
    }

    tx.commit().await?;

    record_audit(
        &state.pool,
        "payload_uploaded",
        &state.config.admin_username,
        Some(&app_id),
        None,
        None,
        "admin",
        &format!(
            "Uploaded payload {} v{} ({} bytes)",
            filename, version, size_bytes
        ),
    )
    .await;

    Ok(Json(json!({
        "success": true,
        "item": PayloadRow {
            id,
            app_id,
            version,
            filename,
            size_bytes,
            sha256,
            notes,
            is_active,
            download_count: 0,
            watermark_offsets,
            created_at: now,
        }
    })))
}

async fn trace_leak(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<Value>, AppError> {
    let mut found_blocks: Vec<[u8; WATERMARK_SLOT_LEN]> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut total_bytes = 0usize;
    let mut tail: Vec<u8> = Vec::new();
    let mut saw_file = false;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid multipart payload: {}", e)))?
    {
        if field.name().unwrap_or("") != "file" {
            continue;
        }
        saw_file = true;
        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|e| AppError::BadRequest(format!("Failed reading file: {}", e)))?
        {
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > state.config.max_payload_bytes {
                return Err(AppError::BadRequest(format!(
                    "File exceeds max scan size ({} MB)",
                    state.config.max_payload_bytes / (1024 * 1024)
                )));
            }

            let mut scan_buf = Vec::with_capacity(tail.len() + chunk.len());
            scan_buf.extend_from_slice(&tail);
            scan_buf.extend_from_slice(&chunk);

            for pos in find_all_subslice(&scan_buf, WATERMARK_PATCH_PREFIX) {
                if pos + WATERMARK_SLOT_LEN <= scan_buf.len() {
                    let mut block = [0u8; WATERMARK_SLOT_LEN];
                    block.copy_from_slice(&scan_buf[pos..pos + WATERMARK_SLOT_LEN]);
                    let wm_hex = hex::encode(&block[8..24]);
                    if seen_ids.insert(wm_hex) {
                        found_blocks.push(block);
                    }
                }
            }

            let keep = scan_buf.len().min(WATERMARK_SLOT_LEN - 1);
            tail.clear();
            tail.extend_from_slice(&scan_buf[scan_buf.len() - keep..]);
        }
        break;
    }

    if !saw_file {
        return Err(AppError::BadRequest("Missing 'file' multipart field".into()));
    }

    let mut matches = Vec::new();
    for block in found_blocks {
        let wm_hex = hex::encode(&block[8..24]);
        let row: Option<(String, String, String, String, String, String)> = sqlx::query_as(
            "SELECT app_id, card_code, device_id, ip_address, payload_version, created_at
             FROM payload_watermarks WHERE watermark_hex = ?1",
        )
        .bind(&wm_hex)
        .fetch_optional(&state.pool)
        .await?;

        if let Some((app_id, card_code, device_id, ip_address, payload_version, created_at)) = row {
            let verified = verify_watermark_block(
                &state.config.master_key,
                &block,
                &card_code,
                &device_id,
            );
            matches.push(json!({
                "watermark_id": wm_hex,
                "app_id": app_id,
                "card_code": card_code,
                "device_id": device_id,
                "ip_address": ip_address,
                "payload_version": payload_version,
                "created_at": created_at,
                "verified": verified,
            }));
        }
    }

    Ok(Json(json!({
        "success": true,
        "scanned_bytes": total_bytes,
        "matches": matches,
    })))
}

async fn activate_payload(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT app_id, version FROM payloads WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (app_id, version) =
        row.ok_or_else(|| AppError::NotFound("Payload not found".into()))?;

    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE payloads SET is_active = 0 WHERE app_id = ?1")
        .bind(&app_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE payloads SET is_active = 1 WHERE id = ?1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    record_audit(
        &state.pool,
        "payload_activated",
        &state.config.admin_username,
        Some(&app_id),
        None,
        None,
        "admin",
        &format!("Switched active payload to v{}", version),
    )
    .await;

    Ok(Json(json!({ "success": true })))
}

async fn delete_payload(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT app_id, storage_path FROM payloads WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    let (app_id, storage_path) =
        row.ok_or_else(|| AppError::NotFound("Payload not found".into()))?;

    sqlx::query("DELETE FROM payloads WHERE id = ?1")
        .bind(&id)
        .execute(&state.pool)
        .await?;

    let full_path = FsPath::new(&state.config.payload_dir).join(&storage_path);
    let _ = tokio::fs::remove_file(&full_path).await;

    record_audit(
        &state.pool,
        "payload_deleted",
        &state.config.admin_username,
        Some(&app_id),
        None,
        None,
        "admin",
        "Deleted payload",
    )
    .await;

    Ok(Json(json!({ "success": true })))
}

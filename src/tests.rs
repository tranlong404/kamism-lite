use crate::{
    build_app,
    config::Config,
    crypto::{decrypt_text, encrypt_text, generate_card_code},
    rate_limit::RateLimiter,
    state::AppState,
};
use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::sqlite::SqlitePoolOptions;
use std::sync::Arc;
use std::time::Instant;
use tower::ServiceExt;

async fn test_app() -> axum::Router {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query("PRAGMA foreign_keys = ON;")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();

    let config = Arc::new(Config {
        port: 3000,
        db_path: ":memory:".into(),
        admin_username: "admin".into(),
        admin_password: "super-strong-test-password-123".into(),
        jwt_secret: "0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        master_key: [7u8; 32],
        trusted_proxies: vec![],
    });

    let state = AppState {
        pool,
        config,
        rate_limiter: Arc::new(RateLimiter::new()),
        started_at: Instant::now(),
    };
    build_app(state)
}

async fn json_req(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {}", t));
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json)
}

#[test]
fn crypto_and_card_gen_roundtrip() {
    let key = [42u8; 32];
    let enc = encrypt_text("km_live_secret123", &key).unwrap();
    let dec = decrypt_text(&enc, &key).unwrap();
    assert_eq!(dec, "km_live_secret123");

    let code = generate_card_code("TEST", 3, 4);
    let parts: Vec<&str> = code.split('-').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0], "TEST");
    assert_eq!(parts[1].len(), 4);
}

#[tokio::test]
async fn full_license_lifecycle_flow() {
    let app = test_app().await;

    // 1. Health
    let (st, health) = json_req(&app, "GET", "/api/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["ok"], true);

    // 2. Login
    let (st, login) = json_req(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "super-strong-test-password-123" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = login["token"].as_str().unwrap().to_string();

    // 3. Create app
    let (st, created_app) = json_req(
        &app,
        "POST",
        "/api/apps",
        Some(&token),
        Some(json!({ "name": "MyTool", "version": "1.2.0" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let app_id = created_app["item"]["id"].as_str().unwrap().to_string();
    let api_key = created_app["item"]["api_key"].as_str().unwrap().to_string();

    // 4. Generate 2 keys (1 day, max 1 device)
    let (st, gen_res) = json_req(
        &app,
        "POST",
        "/api/cards/generate",
        Some(&token),
        Some(json!({
            "app_id": app_id,
            "count": 2,
            "duration_seconds": 86400,
            "max_devices": 1,
            "prefix": "MY",
            "note": "batch-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gen_res["count"], 2);
    let code = gen_res["codes"][0].as_str().unwrap().to_string();

    // 5. Activate on dev-1
    let (_, act1) = json_req(
        &app,
        "POST",
        "/api/v1/activate",
        None,
        Some(json!({
            "api_key": api_key,
            "app_id": app_id,
            "card_code": code,
            "device_id": "dev-1",
            "device_name": "PC-Alpha"
        })),
    )
    .await;
    assert_eq!(act1["success"], true);

    // 6. Second device rejected (max_devices = 1)
    let (_, act2) = json_req(
        &app,
        "POST",
        "/api/v1/activate",
        None,
        Some(json!({
            "api_key": api_key,
            "app_id": app_id,
            "card_code": code,
            "device_id": "dev-2"
        })),
    )
    .await;
    assert_eq!(act2["success"], false);

    // 7. Verify dev-1 succeeds
    let (_, ver) = json_req(
        &app,
        "POST",
        "/api/v1/verify",
        None,
        Some(json!({
            "api_key": api_key,
            "app_id": app_id,
            "card_code": code,
            "device_id": "dev-1"
        })),
    )
    .await;
    assert_eq!(ver["success"], true);

    // 8. Unbind dev-1, then dev-2 can activate
    let (_, unb) = json_req(
        &app,
        "POST",
        "/api/v1/unbind",
        None,
        Some(json!({
            "api_key": api_key,
            "app_id": app_id,
            "card_code": code,
            "device_id": "dev-1"
        })),
    )
    .await;
    assert_eq!(unb["success"], true);

    let (_, act2_ok) = json_req(
        &app,
        "POST",
        "/api/v1/activate",
        None,
        Some(json!({
            "api_key": api_key,
            "app_id": app_id,
            "card_code": code,
            "device_id": "dev-2"
        })),
    )
    .await;
    assert_eq!(act2_ok["success"], true);

    // 9. Blacklist dev-2 -> verify fails
    let (st, _) = json_req(
        &app,
        "POST",
        "/api/blacklist/devices",
        Some(&token),
        Some(json!({ "device_id": "dev-2", "reason": "chargeback" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, ver_blocked) = json_req(
        &app,
        "POST",
        "/api/v1/verify",
        None,
        Some(json!({
            "api_key": api_key,
            "app_id": app_id,
            "card_code": code,
            "device_id": "dev-2"
        })),
    )
    .await;
    assert_eq!(ver_blocked["success"], false);
}

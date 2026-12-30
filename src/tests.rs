use crate::{
    build_app,
    config::{CidrBlock, Config},
    crypto::{
        decrypt_chunk, decrypt_text, derive_transport_key, derive_x25519_transport_key,
        ed25519_public_hex, encrypt_text, generate_card_code, WATERMARK_MAGIC,
        WATERMARK_PATCH_PREFIX,
    },
    rate_limit::{extract_client_ip, RateLimiter},
    state::AppState,
};
use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqlitePoolOptions;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tower::ServiceExt;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

async fn test_app_with_proxies(trusted_proxies: Vec<CidrBlock>) -> (axum::Router, PathBuf) {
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

    let payload_dir =
        std::env::temp_dir().join(format!("kamism-test-payloads-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&payload_dir).unwrap();

    let signing_key_bytes = [9u8; 32];
    let signing_public_key_hex = ed25519_public_hex(&signing_key_bytes);

    let config = Arc::new(Config {
        bind_addr: "127.0.0.1".into(),
        port: 3000,
        db_path: ":memory:".into(),
        payload_dir: payload_dir.to_string_lossy().to_string(),
        max_payload_bytes: 32 * 1024 * 1024,
        admin_username: "admin".into(),
        admin_password: "super-strong-test-password-123".into(),
        jwt_secret: "0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        master_key: [7u8; 32],
        signing_key_bytes,
        signing_public_key_hex,
        auto_freeze_subnets: 3,
        auto_freeze_streams: 15,
        trusted_proxies,
        allowed_origins: vec![],
    });

    let state = AppState {
        pool,
        config,
        rate_limiter: Arc::new(RateLimiter::new()),
        started_at: Instant::now(),
    };
    (build_app(state), payload_dir)
}

async fn test_app() -> (axum::Router, PathBuf) {
    test_app_with_proxies(vec![]).await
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
    let (app, payload_dir) = test_app().await;

    let (st, health) = json_req(&app, "GET", "/api/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["ok"], true);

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

    let _ = std::fs::remove_dir_all(&payload_dir);
}

#[tokio::test]
async fn payload_upload_and_stream_flow() {
    let (app, payload_dir) = test_app().await;

    let (_, login) = json_req(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "super-strong-test-password-123" })),
    )
    .await;
    let token = login["token"].as_str().unwrap().to_string();

    let (_, created_app) = json_req(
        &app,
        "POST",
        "/api/apps",
        Some(&token),
        Some(json!({ "name": "ModApp", "version": "2.0.0" })),
    )
    .await;
    let app_id = created_app["item"]["id"].as_str().unwrap().to_string();
    let api_key = created_app["item"]["api_key"].as_str().unwrap().to_string();

    let (_, gen_res) = json_req(
        &app,
        "POST",
        "/api/cards/generate",
        Some(&token),
        Some(json!({
            "app_id": app_id,
            "count": 1,
            "duration_seconds": 3600,
            "max_devices": 1
        })),
    )
    .await;
    let code = gen_res["codes"][0].as_str().unwrap().to_string();

    // 150 KB synthetic payload (> 2 chunks of 64 KiB)
    let raw_payload: Vec<u8> = (0..153_600).map(|i| (i % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&raw_payload));

    let boundary = "----kamismboundary7e3a";
    let mut mp_body = Vec::new();
    mp_body.extend_from_slice(
        format!(
            "--{0}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n2.1.0\r\n\
             --{0}\r\nContent-Disposition: form-data; name=\"notes\"\r\n\r\narm64 runtime payload\r\n\
             --{0}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"arm64-v8a.so\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n",
            boundary
        )
        .as_bytes(),
    );
    mp_body.extend_from_slice(&raw_payload);
    mp_body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

    let upload_req = Request::builder()
        .method("POST")
        .uri(format!("/api/apps/{}/payloads", app_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={}", boundary),
        )
        .body(Body::from(mp_body))
        .unwrap();

    let upload_resp = app.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_bytes = upload_resp.into_body().collect().await.unwrap().to_bytes();
    let upload_json: Value = serde_json::from_slice(&upload_bytes).unwrap();
    assert_eq!(upload_json["item"]["sha256"], expected_sha);

    // 1. Raw stream with auto_activate = true
    let stream_req = Request::builder()
        .method("POST")
        .uri("/api/v1/payload/stream")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "api_key": api_key,
                "app_id": app_id,
                "card_code": code,
                "device_id": "android-hwid-1",
                "auto_activate": true,
                "encrypted": false
            })
            .to_string(),
        ))
        .unwrap();

    let stream_resp = app.clone().oneshot(stream_req).await.unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let cache_hdr = stream_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cache_hdr.contains("no-store"));
    assert_eq!(
        stream_resp
            .headers()
            .get("X-Payload-SHA256")
            .unwrap()
            .to_str()
            .unwrap(),
        expected_sha
    );
    let streamed_bytes = stream_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(streamed_bytes.as_ref(), raw_payload.as_slice());

    // 2. Encrypted stream (chunked AES-256-GCM)
    let enc_req = Request::builder()
        .method("POST")
        .uri("/api/v1/payload/stream")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "api_key": api_key,
                "app_id": app_id,
                "card_code": code,
                "device_id": "android-hwid-1",
                "encrypted": true
            })
            .to_string(),
        ))
        .unwrap();

    let enc_resp = app.clone().oneshot(enc_req).await.unwrap();
    assert_eq!(enc_resp.status(), StatusCode::OK);
    assert_eq!(
        enc_resp
            .headers()
            .get("X-Payload-Enc")
            .unwrap()
            .to_str()
            .unwrap(),
        "aes-256-gcm-chunked"
    );
    let nonce_hex = enc_resp
        .headers()
        .get("X-Payload-Nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let nonce_bytes: [u8; 12] = hex::decode(&nonce_hex).unwrap().try_into().unwrap();
    let transport_key = derive_transport_key(&api_key, &code, "android-hwid-1", &nonce_hex);

    let enc_bytes = enc_resp.into_body().collect().await.unwrap().to_bytes();
    let mut cursor = 0usize;
    let mut chunk_idx = 0u32;
    let mut reconstructed = Vec::new();
    while cursor < enc_bytes.len() {
        let len = u32::from_be_bytes(enc_bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        let plain = decrypt_chunk(
            &transport_key,
            &nonce_bytes,
            chunk_idx,
            &enc_bytes[cursor..cursor + len],
        )
        .unwrap();
        cursor += len;
        chunk_idx += 1;
        reconstructed.extend_from_slice(&plain);
    }
    assert_eq!(reconstructed, raw_payload);

    // 3. Unauthorized second device rejected
    let (bad_st, bad_json) = json_req(
        &app,
        "POST",
        "/api/v1/payload/stream",
        None,
        Some(json!({
            "api_key": api_key,
            "app_id": app_id,
            "card_code": code,
            "device_id": "android-hwid-2",
            "auto_activate": true
        })),
    )
    .await;
    assert_eq!(bad_st, StatusCode::FORBIDDEN);
    assert_eq!(bad_json["success"], false);

    let _ = std::fs::remove_dir_all(&payload_dir);
}

#[test]
fn trusted_proxy_cf_connecting_ip() {
    let mut headers = HeaderMap::new();
    headers.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.42"));
    let trusted = vec![CidrBlock::parse("127.0.0.1").unwrap()];
    let local_peer: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let remote_peer: SocketAddr = "198.51.100.7:5000".parse().unwrap();

    assert_eq!(
        extract_client_ip(Some(local_peer), &headers, &trusted),
        "203.0.113.42"
    );
    assert_eq!(
        extract_client_ip(Some(remote_peer), &headers, &trusted),
        "198.51.100.7"
    );
}

#[tokio::test]
async fn security_headers_lockout_and_input_bounds() {
    let (app, payload_dir) = test_app().await;

    // 1. Security headers + no wildcard CORS
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    assert_eq!(
        health_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        health_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert!(health_resp
        .headers()
        .get("content-security-policy")
        .is_some());
    assert!(health_resp
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // 2. Oversized device_id rejected with 400
    let long_dev = "x".repeat(300);
    let (st, _) = json_req(
        &app,
        "POST",
        "/api/v1/payload/stream",
        None,
        Some(json!({
            "app_id": "a",
            "api_key": "k",
            "card_code": "C-1",
            "device_id": long_dev
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. Adaptive login lockout after 5 failed attempts
    for _ in 0..5 {
        let (lst, _) = json_req(
            &app,
            "POST",
            "/api/auth/login",
            None,
            Some(json!({ "username": "admin", "password": "wrong-password-123" })),
        )
        .await;
        assert_eq!(lst, StatusCode::UNAUTHORIZED);
    }
    let (locked_st, _) = json_req(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "super-strong-test-password-123" })),
    )
    .await;
    assert_eq!(locked_st, StatusCode::TOO_MANY_REQUESTS);

    let _ = std::fs::remove_dir_all(&payload_dir);
}

#[tokio::test]
async fn x25519_ed25519_watermark_and_leak_trace_flow() {
    let (app, payload_dir) = test_app().await;

    let (_, login) = json_req(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "super-strong-test-password-123" })),
    )
    .await;
    let token = login["token"].as_str().unwrap().to_string();

    let (_, settings) = json_req(&app, "GET", "/api/settings", Some(&token), None).await;
    let pub_hex = settings["signing_public_key"].as_str().unwrap();
    let pub_bytes: [u8; 32] = hex::decode(pub_hex).unwrap().try_into().unwrap();
    let verify_key = VerifyingKey::from_bytes(&pub_bytes).unwrap();

    let (_, created_app) = json_req(
        &app,
        "POST",
        "/api/apps",
        Some(&token),
        Some(json!({ "name": "ProtectedMod", "version": "3.0.0" })),
    )
    .await;
    let app_id = created_app["item"]["id"].as_str().unwrap().to_string();
    let api_key = created_app["item"]["api_key"].as_str().unwrap().to_string();

    let (_, gen_res) = json_req(
        &app,
        "POST",
        "/api/cards/generate",
        Some(&token),
        Some(json!({
            "app_id": app_id,
            "count": 1,
            "duration_seconds": 3600,
            "max_devices": 1
        })),
    )
    .await;
    let code = gen_res["codes"][0].as_str().unwrap().to_string();

    // 140 KB payload with a 64-byte watermark canary placed right across the 64 KiB boundary
    let mut raw_payload: Vec<u8> = (0..143_360).map(|i| (i % 241) as u8).collect();
    let wm_offset = 65_520usize;
    raw_payload[wm_offset..wm_offset + 16].copy_from_slice(WATERMARK_MAGIC);
    raw_payload[wm_offset + 16..wm_offset + 64].fill(0);

    let boundary = "----kamismwmtest123";
    let mut mp_body = Vec::new();
    mp_body.extend_from_slice(
        format!(
            "--{0}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n3.0.0\r\n\
             --{0}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"arm64-v8a.so\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n",
            boundary
        )
        .as_bytes(),
    );
    mp_body.extend_from_slice(&raw_payload);
    mp_body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

    let upload_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/apps/{}/payloads", app_id))
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_json: Value = serde_json::from_slice(
        &upload_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    let offsets_json = upload_json["item"]["watermark_offsets"].as_str().unwrap();
    assert!(offsets_json.contains(&wm_offset.to_string()));

    // Client X25519 ephemeral keypair + challenge
    let c_priv = X25519StaticSecret::from([17u8; 32]);
    let c_pub_hex = hex::encode(X25519PublicKey::from(&c_priv).as_bytes());
    let challenge = "00112233445566778899aabbccddeeff";

    let stream_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/payload/stream")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "api_key": api_key,
                        "app_id": app_id,
                        "card_code": code,
                        "device_id": "widevine-hwid-99",
                        "auto_activate": true,
                        "client_pub": c_pub_hex,
                        "challenge": challenge
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);
    assert_eq!(
        stream_resp.headers().get("X-Payload-Enc").unwrap(),
        "x25519-aes-256-gcm-chunked"
    );
    let spub_hex = stream_resp
        .headers()
        .get("X-Server-Pub")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let nonce_hex = stream_resp
        .headers()
        .get("X-Payload-Nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let sha_hdr = stream_resp
        .headers()
        .get("X-Payload-SHA256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let exp_hdr = stream_resp
        .headers()
        .get("X-License-Expires")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let sig_hdr = stream_resp
        .headers()
        .get("X-License-Signature")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let session_tok = stream_resp
        .headers()
        .get("X-Session-Token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Verify Ed25519 signature over KAMISM-V2 message
    let sig_msg = format!(
        "KAMISM-V2|{}|{}|{}|{}|{}|{}|{}|{}",
        app_id, code, "widevine-hwid-99", challenge, spub_hex, nonce_hex, sha_hdr, exp_hdr
    );
    let sig_bytes: [u8; 64] = hex::decode(&sig_hdr).unwrap().try_into().unwrap();
    verify_key
        .verify(sig_msg.as_bytes(), &Signature::from_bytes(&sig_bytes))
        .unwrap();

    // Derive transport key & decrypt chunks
    let spub_bytes: [u8; 32] = hex::decode(&spub_hex).unwrap().try_into().unwrap();
    let shared = c_priv.diffie_hellman(&X25519PublicKey::from(spub_bytes));
    let tkey = derive_x25519_transport_key(shared.as_bytes(), challenge, &nonce_hex);
    let nonce_bytes: [u8; 12] = hex::decode(&nonce_hex).unwrap().try_into().unwrap();

    let enc_bytes = stream_resp.into_body().collect().await.unwrap().to_bytes();
    let mut cursor = 0usize;
    let mut chunk_idx = 0u32;
    let mut leaked_binary = Vec::new();
    while cursor < enc_bytes.len() {
        let len = u32::from_be_bytes(enc_bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        let plain = decrypt_chunk(&tkey, &nonce_bytes, chunk_idx, &enc_bytes[cursor..cursor + len])
            .unwrap();
        cursor += len;
        chunk_idx += 1;
        leaked_binary.extend_from_slice(&plain);
    }
    assert_eq!(hex::encode(Sha256::digest(&leaked_binary)), sha_hdr);
    assert_eq!(
        &leaked_binary[wm_offset..wm_offset + 8],
        WATERMARK_PATCH_PREFIX
    );

    // Trace leaked binary back to key & device
    let mut trace_body = Vec::new();
    trace_body.extend_from_slice(
        format!(
            "--{0}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"dump.so\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n",
            boundary
        )
        .as_bytes(),
    );
    trace_body.extend_from_slice(&leaked_binary);
    trace_body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

    let trace_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/payloads/trace-leak")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(trace_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trace_resp.status(), StatusCode::OK);
    let trace_json: Value = serde_json::from_slice(
        &trace_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(trace_json["matches"][0]["card_code"], code);
    assert_eq!(trace_json["matches"][0]["device_id"], "widevine-hwid-99");
    assert_eq!(trace_json["matches"][0]["verified"], true);

    // Heartbeat check + Ed25519 signature verification
    let hb_chal = "ffeeddccbbaa99887766554433221100";
    let (hb_st, hb_json) = json_req(
        &app,
        "POST",
        "/api/v1/heartbeat",
        None,
        Some(json!({
            "app_id": app_id,
            "session_token": session_tok,
            "device_id": "widevine-hwid-99",
            "challenge": hb_chal
        })),
    )
    .await;
    assert_eq!(hb_st, StatusCode::OK);
    let hb_rem = hb_json["remaining_seconds"].as_i64().unwrap();
    let hb_mask = hb_json["rolling_mask"].as_str().unwrap();
    let hb_sig: [u8; 64] = hex::decode(hb_json["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let hb_msg = format!(
        "KAMISM-HB|{}|{}|{}|{}|{}",
        session_tok, "widevine-hwid-99", hb_chal, hb_rem, hb_mask
    );
    verify_key
        .verify(hb_msg.as_bytes(), &Signature::from_bytes(&hb_sig))
        .unwrap();

    let _ = std::fs::remove_dir_all(&payload_dir);
}

#[tokio::test]
async fn velocity_auto_freeze_test() {
    let trusted = vec![CidrBlock::parse("127.0.0.1").unwrap()];
    let (app, payload_dir) = test_app_with_proxies(trusted).await;

    let (_, login) = json_req(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": "admin", "password": "super-strong-test-password-123" })),
    )
    .await;
    let token = login["token"].as_str().unwrap().to_string();

    let (_, created_app) = json_req(
        &app,
        "POST",
        "/api/apps",
        Some(&token),
        Some(json!({ "name": "VelApp" })),
    )
    .await;
    let app_id = created_app["item"]["id"].as_str().unwrap().to_string();
    let api_key = created_app["item"]["api_key"].as_str().unwrap().to_string();

    let (_, gen_res) = json_req(
        &app,
        "POST",
        "/api/cards/generate",
        Some(&token),
        Some(json!({
            "app_id": app_id,
            "count": 1,
            "duration_seconds": 3600,
            "max_devices": 1
        })),
    )
    .await;
    let code = gen_res["codes"][0].as_str().unwrap().to_string();

    // Activate from subnet 1, verify from subnets 2, 3 -> allowed; subnet 4 (>3) -> auto-freezes
    for (idx, ip) in ["198.51.1.10", "198.51.2.10", "198.51.3.10", "198.51.4.10"]
        .iter()
        .enumerate()
    {
        let uri = if idx == 0 { "/api/v1/activate" } else { "/api/v1/verify" };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("cf-connecting-ip", *ip)
                    .body(Body::from(
                        json!({
                            "api_key": api_key,
                            "app_id": app_id,
                            "card_code": code,
                            "device_id": "shared-spoofed-hwid"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        if idx < 3 {
            assert_eq!(body["success"], true);
        } else {
            assert_eq!(body["success"], false);
        }
    }

    let _ = std::fs::remove_dir_all(&payload_dir);
}

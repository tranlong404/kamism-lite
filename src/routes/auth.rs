use crate::{
    crypto::{constant_time_eq, issue_jwt, Claims},
    error::AppError,
    rate_limit::extract_client_ip,
    routes::logs::record_audit,
    state::AppState,
};
use axum::{
    extract::{ConnectInfo, Extension, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

pub fn public_router() -> Router<AppState> {
    Router::new().route("/auth/login", post(login))
}

pub fn protected_router() -> Router<AppState> {
    Router::new().route("/auth/me", get(me))
}

async fn login(
    State(state): State<AppState>,
    maybe_addr: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<Json<Value>, AppError> {
    let peer = maybe_addr.map(|Extension(ConnectInfo(addr))| addr);
    let ip = extract_client_ip(peer, &headers, &state.config.trusted_proxies);

    if !state.rate_limiter.check("login", &ip, 10, 60) {
        return Err(AppError::TooManyRequests(
            "Too many login attempts. Try again in 1 minute.".into(),
        ));
    }

    let user_ok = constant_time_eq(
        body.username.trim().as_bytes(),
        state.config.admin_username.as_bytes(),
    );
    let pass_ok = constant_time_eq(
        body.password.as_bytes(),
        state.config.admin_password.as_bytes(),
    );

    if !user_ok || !pass_ok {
        record_audit(
            &state.pool,
            "login_failed",
            body.username.trim(),
            None,
            None,
            None,
            &ip,
            "Invalid admin credentials",
        )
        .await;
        return Err(AppError::Unauthorized("Invalid username or password".into()));
    }

    let token = issue_jwt(&state.config.admin_username, &state.config.jwt_secret)?;
    record_audit(
        &state.pool,
        "login_success",
        &state.config.admin_username,
        None,
        None,
        None,
        &ip,
        "Admin signed in",
    )
    .await;

    Ok(Json(json!({
        "success": true,
        "token": token,
        "username": state.config.admin_username,
    })))
}

async fn me(Extension(claims): Extension<Claims>) -> Json<Value> {
    Json(json!({
        "success": true,
        "username": claims.sub,
        "exp": claims.exp,
    }))
}

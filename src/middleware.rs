use crate::{crypto::verify_jwt, error::AppError, state::AppState};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderValue},
    middleware::Next,
    response::Response,
};

pub async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        "Permissions-Policy",
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    h.insert(
        "Content-Security-Policy",
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        ),
    );
    resp
}

pub async fn require_admin(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, AppError> {
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string());

    let token = match bearer {
        Some(t) if !t.is_empty() => t,
        _ => {
            // Allow ?token= only on GET /api/settings/backup for direct browser downloads
            let path = req.uri().path();
            let is_backup = path == "/settings/backup" || path == "/api/settings/backup";
            if is_backup {
                req.uri()
                    .query()
                    .and_then(|q| {
                        q.split('&')
                            .find_map(|pair| pair.strip_prefix("token=").map(|v| v.to_string()))
                    })
                    .ok_or_else(|| AppError::Unauthorized("Missing authentication token".into()))?
            } else {
                return Err(AppError::Unauthorized("Missing authentication token".into()));
            }
        }
    };

    let claims = verify_jwt(&token, &state.config.jwt_secret)
        .map_err(|_| AppError::Unauthorized("Invalid or expired token".into()))?;

    req.extensions_mut().insert(claims);
    Ok(next.run(req).await)
}

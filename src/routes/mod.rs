pub mod activations;
pub mod apps;
pub mod auth;
pub mod blacklist;
pub mod cards;
pub mod dashboard;
pub mod logs;
pub mod payloads;
pub mod public_api;
pub mod settings;

use crate::{middleware::require_admin, state::AppState};
use axum::{middleware, Router};
use chrono::{DateTime, SecondsFormat, Utc};

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn to_iso(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn parse_iso(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

pub fn api_router(state: AppState) -> Router<AppState> {
    let protected = Router::new()
        .merge(auth::protected_router())
        .merge(dashboard::router())
        .merge(apps::router())
        .merge(cards::router())
        .merge(activations::router())
        .merge(blacklist::router())
        .merge(logs::router())
        .merge(payloads::router(state.config.max_payload_bytes))
        .merge(settings::router())
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));

    Router::new()
        .merge(public_api::router())
        .merge(auth::public_router())
        .merge(protected)
}

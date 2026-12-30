mod config;
mod crypto;
mod error;
mod middleware;
mod rate_limit;
mod routes;
mod state;
mod static_files;
mod webhook;

#[cfg(test)]
mod tests;

use crate::{config::Config, rate_limit::RateLimiter, state::AppState};
use axum::{middleware as axum_mw, Router};
use chrono::{Duration, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

pub fn build_app(state: AppState) -> Router {
    let mut cors = CorsLayer::new()
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers(Any);

    if !state.config.allowed_origins.is_empty() {
        let origins: Vec<axum::http::HeaderValue> = state
            .config
            .allowed_origins
            .iter()
            .filter_map(|o| axum::http::HeaderValue::from_str(o).ok())
            .collect();
        if !origins.is_empty() {
            cors = cors.allow_origin(AllowOrigin::list(origins));
        }
    }

    Router::new()
        .nest("/api", routes::api_router(state.clone()))
        .fallback(static_files::serve_spa)
        .layer(CatchPanicLayer::new())
        .layer(cors)
        .layer(axum_mw::from_fn(middleware::security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Arc::new(Config::from_env()?);

    if let Some(parent) = Path::new(&config.db_path).parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    tokio::fs::create_dir_all(&config.payload_dir).await?;

    let connect_opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", config.db_path))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(connect_opts)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    // Background audit log retention task (every 6h: keep <= 30 days and <= 10,000 rows)
    let prune_pool = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
        loop {
            interval.tick().await;
            let cutoff = routes::to_iso(Utc::now() - Duration::days(30));
            let _ = sqlx::query("DELETE FROM audit_logs WHERE created_at < ?1")
                .bind(&cutoff)
                .execute(&prune_pool)
                .await;
            let _ = sqlx::query(
                "DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 10000)",
            )
            .execute(&prune_pool)
            .await;
        }
    });

    let state = AppState {
        pool,
        config: config.clone(),
        rate_limiter: Arc::new(RateLimiter::new()),
        started_at: Instant::now(),
    };

    let app = build_app(state);
    let bind_ip: IpAddr = config.bind_addr.parse()?;
    let addr = SocketAddr::new(bind_ip, config.port);
    tracing::info!("KamiSM Lite listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("Shutdown signal received, exiting.");
}

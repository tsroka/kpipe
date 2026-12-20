//! HTTP API for exposing VIP manager state.
//!
//! This module provides a REST API and Server-Sent Events (SSE) endpoint
//! for querying and monitoring VIP allocations in real-time.

mod dashboard;
mod handlers;
mod types;

use axum::{routing::get, Router};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::info;

use crate::vip::VipManager;

/// Starts the HTTP API server.
///
/// Binds to localhost only and shuts down gracefully when `shutdown` is notified.
///
/// # Arguments
/// * `port` - The port to listen on
/// * `vip_manager` - The VIP manager handle to query
/// * `shutdown` - Notified on shutdown; the server stops accepting new connections
///
/// # Returns
/// A future that runs the server until shutdown.
pub async fn start_server(
    port: u16,
    vip_manager: VipManager,
    shutdown: Arc<Notify>,
) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/", get(dashboard::dashboard))
        .route("/vips", get(handlers::get_vips))
        .route("/events", get(handlers::events))
        .with_state(vip_manager);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr).await?;

    info!("API server listening on http://{}", addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.notified().await;
        })
        .await?;

    Ok(())
}

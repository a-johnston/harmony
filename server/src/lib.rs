//! Harmony server: a single-binary WebSocket chat server.
//!
//! The wire contract lives in `harmony-protocol`; this crate owns the SQLite
//! data layer (`db`), the per-connection protocol handling (`connection`), and
//! the accept loop (`serve`). The shared state is an `AppState` (DB handle plus
//! the event broadcast channel used to push new messages to connected clients).

pub mod connection;
pub mod db;

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use harmony_protocol::Event;

/// State shared across all connections.
#[derive(Clone)]
pub struct AppState {
    pub db: db::Db,
    /// Broadcast channel for event-stream pushes (new/edited/deleted messages).
    /// Each connection subscribes; `send` fans out to every subscriber.
    pub events: broadcast::Sender<Event>,
}

impl AppState {
    pub fn new(db: db::Db, event_capacity: usize) -> Self {
        let (events, _) = broadcast::channel(event_capacity);
        Self { db, events }
    }
}

/// Accept WebSocket connections until the listener errors or the process ends.
/// Each connection is handled on its own task.
pub async fn serve(listener: TcpListener, state: AppState) -> Result<()> {
    loop {
        let (tcp, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            match tokio_tungstenite::accept_async(tcp).await {
                Ok(socket) => {
                    if let Err(e) = connection::handle_socket(socket, state).await {
                        tracing::debug!(%peer, error = %e, "connection error");
                    }
                }
                Err(e) => tracing::debug!(%peer, error = %e, "websocket handshake failed"),
            }
        });
    }
}

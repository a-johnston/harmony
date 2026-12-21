//! Harmony server: a single-binary WebSocket chat server.
//!
//! The wire contract lives in `harmony-protocol`; this crate owns the SQLite
//! data layer (`db`), the per-connection protocol handling (`connection`), and
//! the accept loop (`serve`). The shared state is an `AppState` (DB handle, the
//! event broadcast channel that pushes messages to connected clients, and the
//! [`Signals`] registry that relays targeted WebRTC signaling between peers).

pub mod connection;
pub mod db;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};

use harmony_protocol::{Event, Frame, UserId};

/// Capacity of each connection's signaling channel. Signaling is bursty (an SDP
/// plus a trickle of ICE candidates); the bound is generous and, if ever hit,
/// signals are dropped rather than blocking the sender — the WebRTC layer's own
/// timeouts and retries recover a lost signal.
const SIGNAL_CHANNEL_CAPACITY: usize = 256;

/// A registered connection: a unique id plus the channel that delivers frames
/// addressed to this user to their connection task.
struct Slot {
    /// Unique per registration, so an old connection shutting down cannot remove
    /// a newer connection's slot for the same user.
    id: u64,
    tx: mpsc::Sender<Frame>,
}

/// Registry of live connections, used to relay targeted WebRTC signaling.
///
/// Each authenticated socket registers a one-way channel here; signaling for a
/// user is pushed down that channel to their connection task, which forwards it
/// to the WebSocket. This is deliberately targeted rather than the global event
/// broadcast: SDP/ICE reveal peers' network topology, so they travel only to the
/// peer they are addressed to.
#[derive(Clone, Default)]
pub struct Signals {
    inner: Arc<Mutex<HashMap<UserId, Slot>>>,
    next_id: Arc<AtomicU64>,
}

impl Signals {
    /// Register a connection for `user_id`, returning its slot id and the
    /// receiver that will deliver frames addressed to this user. Replaces any
    /// prior connection for the same user (a reconnect).
    pub fn register(&self, user_id: UserId) -> (u64, mpsc::Receiver<Frame>) {
        let (tx, rx) = mpsc::channel(SIGNAL_CHANNEL_CAPACITY);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.lock();
        inner.insert(user_id, Slot { id, tx });
        (id, rx)
    }

    /// Drop `user_id`'s connection, but only if it is still the slot with this
    /// id — a newer connection for the same user must not be removed by an older
    /// one shutting down.
    pub fn unregister(&self, user_id: UserId, id: u64) {
        let mut inner = self.lock();
        if inner.get(&user_id).is_some_and(|slot| slot.id == id) {
            inner.remove(&user_id);
        }
    }

    /// Deliver `frame` to `user_id`'s current connection. Returns false if the
    /// user has no live connection or the channel is full (the signal is then
    /// dropped; see [`SIGNAL_CHANNEL_CAPACITY`]).
    pub fn send(&self, user_id: UserId, frame: Frame) -> bool {
        // Clone the sender out and drop the lock before sending, so a slow
        // receiver can't hold the registry.
        let tx = {
            let inner = self.lock();
            match inner.get(&user_id) {
                Some(slot) => slot.tx.clone(),
                None => return false,
            }
        };
        tx.try_send(frame).is_ok()
    }

    /// Lock the registry, recovering from a poisoned lock: a panic elsewhere
    /// must not take signaling down for everyone.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<UserId, Slot>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// State shared across all connections.
#[derive(Clone)]
pub struct AppState {
    pub db: db::Db,
    /// Broadcast channel for event-stream pushes (new/edited/deleted messages).
    /// Each connection subscribes; `send` fans out to every subscriber.
    pub events: broadcast::Sender<Event>,
    /// Registry of live connections for targeted WebRTC signaling relay.
    pub signals: Signals,
}

impl AppState {
    pub fn new(db: db::Db, event_capacity: usize) -> Self {
        let (events, _) = broadcast::channel(event_capacity);
        Self {
            db,
            events,
            signals: Signals::default(),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ack(request_id: u64) -> Frame {
        Frame::Ack { request_id }
    }

    #[test]
    fn send_reaches_the_registered_connection() {
        let signals = Signals::default();
        let (_id, mut rx) = signals.register(7);

        assert!(signals.send(7, ack(42)));
        match rx.try_recv() {
            Ok(Frame::Ack { request_id }) => assert_eq!(request_id, 42),
            other => panic!("expected the sent frame, got {other:?}"),
        }
    }

    #[test]
    fn send_to_an_unregistered_user_fails() {
        let signals = Signals::default();
        assert!(!signals.send(7, ack(1)));
    }

    #[test]
    fn a_stale_unregister_does_not_drop_a_newer_connection() {
        let signals = Signals::default();
        // A connection for user 7, then a reconnect that replaces it.
        let (old_id, _old_rx) = signals.register(7);
        let (new_id, mut new_rx) = signals.register(7);
        assert_ne!(old_id, new_id, "each registration gets a unique id");

        // The old connection shutting down must not remove the new slot.
        signals.unregister(7, old_id);
        assert!(signals.send(7, ack(1)), "newer slot must survive");
        assert!(matches!(new_rx.try_recv(), Ok(Frame::Ack { .. })));

        // Unregistering with the current id does remove it.
        signals.unregister(7, new_id);
        assert!(!signals.send(7, ack(2)));
    }
}

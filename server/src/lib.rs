//! Harmony server: a single-binary WebSocket chat server.
//!
//! The wire contract lives in `harmony-protocol`; this crate owns the SQLite
//! data layer (`db`), the key-server silo (`keyserver`), the per-connection
//! protocol handling (`connection`), and the accept loop (`serve`). The shared
//! state is an `AppState` (DB handle, the event broadcast channel that pushes
//! messages to connected clients, the [`Signals`] registry that relays targeted
//! WebRTC signaling, the [`DmRouter`] registry that delivers dm events and dm
//! discovery only to their participants, and the [`VoiceChannels`] registry).

pub mod connection;
pub mod db;
pub mod keyserver;
pub mod turn;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};

use harmony_protocol::{ChannelId, DevicePublicKey, Event, Frame, UserId};

/// Capacity of each connection's signaling channel. Signaling is bursty (an SDP
/// plus a trickle of ICE candidates); the bound is generous and, if ever hit,
/// signals are dropped rather than blocking the sender — the WebRTC layer's own
/// timeouts and retries recover a lost signal.
const SIGNAL_CHANNEL_CAPACITY: usize = 256;

/// Capacity of each connection's dm-delivery channel. Dm events are low-volume
/// (a message or two per send); the bound is generous and, if ever hit, the
/// frame is dropped rather than blocking the sender — the client gap-fills a
/// missed dm on reconnect.
const DM_CHANNEL_CAPACITY: usize = 256;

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
///
/// A user may have several live connections at once — their devices — so each
/// user maps to a *list* of slots (mirroring [`DmRouter`]) and a signal goes to
/// all of them, so every connected device can take part in a call. Registering
/// adds a slot rather than superseding the others; slots are removed when their
/// connection ends or the user is kicked.
#[derive(Clone, Default)]
pub struct Signals {
    inner: Arc<Mutex<HashMap<UserId, Vec<Slot>>>>,
    next_id: Arc<AtomicU64>,
}

impl Signals {
    /// Register a connection for `user_id`, returning its slot id and the
    /// receiver that will deliver frames addressed to this user. Adds a slot
    /// alongside any the user already has live (a second device, or a reconnect),
    /// so existing connections are not superseded.
    pub fn register(&self, user_id: UserId) -> (u64, mpsc::Receiver<Frame>) {
        let (tx, rx) = mpsc::channel(SIGNAL_CHANNEL_CAPACITY);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.lock();
        inner.entry(user_id).or_default().push(Slot { id, tx });
        (id, rx)
    }

    /// Drop this connection's slot — but only the one with this id, so a newer
    /// connection for the same user is not removed by an older one shutting down.
    pub fn unregister(&self, user_id: UserId, id: u64) {
        let mut inner = self.lock();
        if let Some(slots) = inner.get_mut(&user_id) {
            slots.retain(|slot| slot.id != id);
            if slots.is_empty() {
                inner.remove(&user_id);
            }
        }
    }

    /// Deliver `frame` to every live connection of `user_id`. Returns true if at
    /// least one connection took it. A full per-connection channel drops the
    /// frame for that connection rather than blocking the sender (the signal is
    /// then lost for it; see [`SIGNAL_CHANNEL_CAPACITY`]).
    pub fn send(&self, user_id: UserId, frame: Frame) -> bool {
        // Clone the senders out and drop the lock before sending, so a slow
        // receiver can't hold the registry.
        let txs = {
            let inner = self.lock();
            match inner.get(&user_id) {
                Some(slots) => slots.iter().map(|slot| slot.tx.clone()).collect::<Vec<_>>(),
                None => return false,
            }
        };
        let mut delivered = false;
        for tx in txs {
            if tx.try_send(frame.clone()).is_ok() {
                delivered = true;
            }
        }
        delivered
    }

    /// Drop every live connection slot for `user_id` whatever its id — used to
    /// kick a user: the connection loop treats a dropped slot as "exit" (the
    /// `signal_rx` branch in `connection::handle_socket`), so the socket closes
    /// and voice membership cleans up via its registration's `Drop`. A no-op if
    /// the user is not connected.
    pub fn disconnect(&self, user_id: UserId) {
        let mut inner = self.lock();
        inner.remove(&user_id);
    }

    /// Lock the registry, recovering from a poisoned lock: a panic elsewhere
    /// must not take signaling down for everyone.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<UserId, Vec<Slot>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A registered connection's slot for targeted dm delivery.
#[derive(Clone)]
struct DmSlot {
    /// Unique per registration, so an old connection shutting down cannot
    /// remove a newer connection's slot.
    id: u64,
    /// The device this connection belongs to, so an un-pair can revoke exactly
    /// that device's connections without touching the user's other devices.
    device: DevicePublicKey,
    tx: mpsc::Sender<Frame>,
}

/// Registry of live connections for targeted dm delivery.
///
/// Dm message events and dm discovery must reach only the two participants of
/// a dm channel: the global event broadcast fans out to every subscriber,
/// which would leak dm metadata to everyone. Each authenticated connection
/// registers a one-way channel here. As with [`Signals`], a user may have
/// several live connections (their devices), so each user maps to a *list* of
/// slots and dm frames go to all of them: every device should see the dm. A dm
/// slot is additionally tagged with its device, so an un-pair can revoke
/// exactly that device's connections without touching the user's others.
#[derive(Clone, Default)]
pub struct DmRouter {
    inner: Arc<Mutex<HashMap<UserId, Vec<DmSlot>>>>,
    next_id: Arc<AtomicU64>,
}

impl DmRouter {
    /// Register a connection for `user_id`'s `device`, returning its slot id
    /// and the receiver that delivers dm frames addressed to this user.
    pub fn register(
        &self,
        user_id: UserId,
        device: DevicePublicKey,
    ) -> (u64, mpsc::Receiver<Frame>) {
        let (tx, rx) = mpsc::channel(DM_CHANNEL_CAPACITY);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.lock();
        inner
            .entry(user_id)
            .or_default()
            .push(DmSlot { id, device, tx });
        (id, rx)
    }

    /// Drop this connection's slot — but only the one with this id, so a newer
    /// connection for the same user is not removed by an older one shutting
    /// down.
    pub fn unregister(&self, user_id: UserId, id: u64) {
        let mut inner = self.lock();
        if let Some(slots) = inner.get_mut(&user_id) {
            slots.retain(|slot| slot.id != id);
            if slots.is_empty() {
                inner.remove(&user_id);
            }
        }
    }

    /// Drop every live connection belonging to `device`, returning how many
    /// were removed. An un-pair revokes the unpaired device this way: dropping
    /// the slots closes their `dm_rx`, which breaks the connection loop (see
    /// `connection::handle_socket`), so the device is disconnected and its
    /// signaling/voice registrations clean up via their `Drop`s. The user's
    /// other devices are untouched.
    pub fn remove_device(&self, user_id: UserId, device: &DevicePublicKey) -> usize {
        let mut inner = self.lock();
        let mut removed = 0;
        if let Some(slots) = inner.get_mut(&user_id) {
            let before = slots.len();
            slots.retain(|slot| &slot.device != device);
            removed = before - slots.len();
            if slots.is_empty() {
                inner.remove(&user_id);
            }
        }
        removed
    }

    /// Deliver `frame` to every live connection of `user_id`. Returns how many
    /// connections it reached (0 if the user has none). A full per-connection
    /// channel drops the frame rather than blocking the sender — the client
    /// gap-fills a missed dm on reconnect.
    pub fn send(&self, user_id: UserId, frame: Frame) -> usize {
        // Clone the senders out and drop the lock before sending, so a slow
        // receiver can't hold the registry.
        let slots = {
            let inner = self.lock();
            match inner.get(&user_id) {
                Some(slots) => slots.clone(),
                None => return 0,
            }
        };
        let mut reached = 0;
        for slot in slots {
            if slot.tx.try_send(frame.clone()).is_ok() {
                reached += 1;
            }
        }
        reached
    }

    /// Lock the registry, recovering from a poisoned lock: a panic elsewhere
    /// must not take dm delivery down for everyone.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<UserId, Vec<DmSlot>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Registry of live voice-channel memberships.
///
/// Voice presence is ephemeral — a user is "in" a voice channel only while
/// connected — so this lives in memory like [`Signals`] rather than in the
/// database. It answers "who is here" for `Frame::VoiceMembers` and lets a
/// disconnect clean up so no ghost members remain.
#[derive(Clone, Default)]
pub struct VoiceChannels {
    inner: Arc<Mutex<HashMap<ChannelId, HashSet<UserId>>>>,
}

impl VoiceChannels {
    /// Add `user_id` to `channel_id`. Returns true if this was a new membership
    /// (false if the user was already present), so the caller can skip a
    /// duplicate join broadcast.
    pub fn join(&self, channel_id: ChannelId, user_id: UserId) -> bool {
        self.lock().entry(channel_id).or_default().insert(user_id)
    }

    /// Remove `user_id` from `channel_id`. Returns true if they were present.
    pub fn leave(&self, channel_id: ChannelId, user_id: UserId) -> bool {
        let mut inner = self.lock();
        let removed = match inner.get_mut(&channel_id) {
            Some(members) => members.remove(&user_id),
            None => false,
        };
        if let Some(members) = inner.get(&channel_id) {
            if members.is_empty() {
                inner.remove(&channel_id);
            }
        }
        removed
    }

    /// The current members of `channel_id`, sorted so the wire order is stable.
    pub fn members(&self, channel_id: ChannelId) -> Vec<UserId> {
        let mut members: Vec<UserId> = self
            .lock()
            .get(&channel_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        members.sort_unstable();
        members
    }

    /// Remove `user_id` from every channel, returning the channels they were in so
    /// the caller can broadcast a leave for each. Used when a connection drops.
    pub fn remove_user(&self, user_id: UserId) -> Vec<ChannelId> {
        let mut removed = Vec::new();
        self.lock().retain(|&channel_id, members| {
            let was_member = members.remove(&user_id);
            if was_member {
                removed.push(channel_id);
            }
            !members.is_empty()
        });
        removed
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ChannelId, HashSet<UserId>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// State shared across all connections.
#[derive(Clone)]
pub struct AppState {
    pub db: db::Db,
    /// Broadcast channel for event-stream pushes (new/edited/deleted messages and
    /// voice membership). Each connection subscribes; `send` fans out to every
    /// subscriber.
    pub events: broadcast::Sender<Event>,
    /// Registry of live connections for targeted WebRTC signaling relay.
    pub signals: Signals,
    /// Registry of live connections for targeted dm delivery: dm message events
    /// and dm discovery reach only the participants, not every subscriber.
    pub dm_router: DmRouter,
    /// Registry of live voice-channel memberships.
    pub voice: VoiceChannels,
    /// The deployment's TURN relay, pushed to clients on connect so hard-NAT
    /// peers can relay media. `None` when the deployment has no TURN. The
    /// provider mints short-lived per-session credentials.
    pub turn_provider: Option<Arc<dyn turn::TurnProvider>>,
}

impl AppState {
    pub fn new(db: db::Db, event_capacity: usize) -> Self {
        let (events, _) = broadcast::channel(event_capacity);
        Self {
            db,
            events,
            signals: Signals::default(),
            dm_router: DmRouter::default(),
            voice: VoiceChannels::default(),
            turn_provider: None,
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
    fn disconnect_drops_the_current_slot() {
        let signals = Signals::default();
        let (_id, _rx) = signals.register(7);
        signals.disconnect(7);
        assert!(
            !signals.send(7, ack(1)),
            "the slot is gone, so delivery fails"
        );
    }

    #[test]
    fn a_stale_unregister_does_not_drop_a_newer_connection() {
        let signals = Signals::default();
        // Two connections for user 7 (a second device, or a reconnect).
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

    #[test]
    fn voice_join_is_idempotent_and_leave_reports_presence() {
        let voice = VoiceChannels::default();
        assert!(voice.join(1, 7), "first join is new");
        assert!(!voice.join(1, 7), "re-join is not new");
        assert_eq!(voice.members(1), vec![7]);
        assert!(voice.leave(1, 7), "leave reports the member");
        assert!(!voice.leave(1, 7), "leaving again reports absent");
        assert!(voice.members(1).is_empty());
    }

    #[test]
    fn voice_members_are_sorted_and_per_channel() {
        let voice = VoiceChannels::default();
        voice.join(2, 9);
        voice.join(1, 5);
        voice.join(1, 3);
        assert_eq!(voice.members(1), vec![3, 5], "sorted within a channel");
        assert_eq!(voice.members(2), vec![9]);
        assert!(voice.members(99).is_empty(), "unknown channel is empty");
    }

    #[test]
    fn remove_user_clears_every_channel_and_reports_them() {
        let voice = VoiceChannels::default();
        voice.join(1, 7);
        voice.join(2, 7);
        voice.join(1, 8);
        let mut removed = voice.remove_user(7);
        removed.sort_unstable();
        assert_eq!(removed, vec![1, 2], "reports every channel user 7 was in");
        assert_eq!(voice.members(1), vec![8], "other members remain");
        assert!(voice.members(2).is_empty(), "emptied channel is dropped");
    }
}

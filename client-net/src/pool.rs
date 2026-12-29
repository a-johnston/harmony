//! A multi-server connection pool.
//!
//! Harmony has no global directory: a user joins many independent servers, and
//! the same device is an unrelated user on each (DESIGN.md). [`ServerPool`]
//! connects that device to every server in a [`ServerRegistry`] at once and
//! keeps those connections always-on, so a front end can show a server list and
//! switch between deployments without ever touching a socket itself.
//!
//! Each server's connection is an ordinary [`DesktopConnection`] /
//! [`WebConnection`]. The pool lifts each connection's server-push event stream
//! into one merged channel tagged with the server's [`ServerEntryId`], so
//! [`ServerPool::next_event`] yields `(server, event)` pairs from any server.
//! Correlated RPC replies never travel that path — they are answered to the RPC
//! that issued them — so a connection stays usable for RPCs while its push
//! stream is being forwarded; reach a connection with [`ServerPool::conn`].
//!
//! As everywhere else in this crate the two targets differ only in socket
//! plumbing: desktop merges over a tokio channel and forwards with
//! `tokio::spawn`, web over a futures channel and `spawn_local`.

#[cfg(feature = "desktop")]
mod desktop {
    use crate::registry::{JoinedServer, ServerEntryId, ServerRegistry};
    use crate::voice::{DesktopVoiceBackend, VoiceSession};
    use anyhow::{anyhow, Context, Result};
    use harmony_client_lib::{ConnectionEvent, Device};
    use harmony_protocol::{ChannelId, SignalPayload, TurnServer, UserId};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use tokio::sync::mpsc;

    use crate::DesktopConnection;

    /// A client connected to every server in a [`ServerRegistry`], always-on.
    pub struct ServerPool {
        conns: HashMap<ServerEntryId, DesktopConnection>,
        event_rx: mpsc::Receiver<(ServerEntryId, ConnectionEvent)>,
        event_tx: mpsc::Sender<(ServerEntryId, ConnectionEvent)>,
        /// One webrtc-rs voice session per server (see
        /// [`start_voice`](Self::start_voice)).
        voice: HashMap<ServerEntryId, VoiceSession>,
        /// The deployment's TURN relay servers per server, from the on-connect
        /// `TurnServers` push; used for that server's voice ICE.
        turn: HashMap<ServerEntryId, Vec<TurnServer>>,
    }

    impl ServerPool {
        /// Connect `device` to every server in `registry`.
        ///
        /// Each server gets its own connection — the same device is an
        /// unrelated user on each — and their server pushes are merged into one
        /// stream tagged by [`ServerEntryId`]. Fails if any server cannot be
        /// reached or its address is malformed.
        pub async fn connect_all(registry: &ServerRegistry, device: Device) -> Result<Self> {
            let (event_tx, event_rx) = mpsc::channel(256);
            let mut pool = Self {
                conns: HashMap::new(),
                event_rx,
                event_tx,
                voice: HashMap::new(),
                turn: HashMap::new(),
            };
            for srv in registry.list() {
                pool.connect_one(srv, &device).await?;
            }
            Ok(pool)
        }

        /// Connect `device` to one more server and start forwarding its server
        /// pushes into the pool's merged stream — the "join a server" path used
        /// after the pool is already running.
        pub async fn connect_one(&mut self, srv: &JoinedServer, device: &Device) -> Result<()> {
            let addr: SocketAddr = srv.address.parse().with_context(|| {
                format!("server {} has an invalid address {:?}", srv.id, srv.address)
            })?;
            let mut conn = DesktopConnection::connect(addr, device.clone())
                .await
                .with_context(|| format!("connect to server {} at {}", srv.id, srv.address))?;
            // Publish the device's DM key so peers can encrypt DMs to this
            // user; best-effort — a DM send surfaces it if it stuck. Skipped
            // while the identity is unknown (there is no user to bind the key
            // to yet); the join prompt's registration is what publishes it.
            if !conn.is_identity_unknown() {
                let _ = conn.publish_dm_key().await;
            }
            let id = srv.id;
            if let Some(mut events) = conn.take_event_stream() {
                let tx = self.event_tx.clone();
                tokio::spawn(async move {
                    while let Some(event) = events.recv().await {
                        // A send fails only once the pool's receiver is gone;
                        // the connection is then useless, so stop.
                        if tx.send((id, event)).await.is_err() {
                            break;
                        }
                    }
                });
            }
            self.conns.insert(id, conn);
            Ok(())
        }

        /// The next server push from any connected server, tagged with which
        /// server it came from.
        pub async fn next_event(&mut self) -> Result<(ServerEntryId, ConnectionEvent)> {
            self.event_rx
                .recv()
                .await
                .ok_or_else(|| anyhow!("the pool's event stream closed"))
        }

        /// The connection for server `id`, for issuing RPCs against it.
        pub fn conn(&self, id: ServerEntryId) -> Option<&DesktopConnection> {
            self.conns.get(&id)
        }

        /// As [`conn`](Self::conn), mutably.
        pub fn conn_mut(&mut self, id: ServerEntryId) -> Option<&mut DesktopConnection> {
            self.conns.get_mut(&id)
        }

        /// Drop a server's connection and its TURN state, ending the
        /// connection's event-forwarding task. Used when a join is abandoned.
        pub fn remove_server(&mut self, id: ServerEntryId) {
            self.conns.remove(&id);
            self.turn.remove(&id);
        }

        /// The user id server `id` assigned this device, if connected.
        pub fn user_id(&self, id: ServerEntryId) -> Option<UserId> {
            self.conns.get(&id).and_then(|c| c.user_id())
        }

        /// The ids of the connected servers.
        pub fn server_ids(&self) -> impl Iterator<Item = ServerEntryId> + '_ {
            self.conns.keys().copied()
        }

        /// Start a voice session on server `sid`: capture the microphone and
        /// connect to every member of `channel_id`. Signaling routes back
        /// through the connection's signal relay via a cloneable handle, so
        /// the session can live beside the connection in the pool.
        pub async fn start_voice(
            &mut self,
            sid: ServerEntryId,
            channel_id: ChannelId,
        ) -> Result<()> {
            let self_id = self
                .conns
                .get(&sid)
                .and_then(|c| c.user_id())
                .ok_or_else(|| anyhow!("no connection for server {sid}"))?;
            let handle = self
                .conns
                .get(&sid)
                .map(|c| c.voice_signal_handle(channel_id))
                .ok_or_else(|| anyhow!("no connection for server {sid}"))?;
            // A failed member fetch leaves an empty mesh; later joins still
            // arrive as broadcasts and connect.
            let members = self
                .conns
                .get(&sid)
                .ok_or_else(|| anyhow!("no connection for server {sid}"))?
                .voice_members(channel_id)
                .await
                .unwrap_or_default();
            let turn = self.turn.get(&sid).cloned().unwrap_or_default();
            let backend = DesktopVoiceBackend::new(handle, turn)?;
            let mut session = VoiceSession::new(self_id, Box::new(backend));
            for peer in members {
                let _ = session.add_peer(peer).await;
            }
            // Offers for the initial mesh: the lower user id offers (the
            // glare rule in `VoiceSession`), and each side's webrtc-rs
            // negotiation runs on its own connection.
            session.start_offers().await;
            self.voice.insert(sid, session);
            Ok(())
        }

        /// Leave the voice channel on `sid`: the session shuts down (closing
        /// every peer connection and stopping the audio devices) and is
        /// removed.
        pub async fn stop_voice(&mut self, sid: ServerEntryId) {
            if let Some(mut session) = self.voice.remove(&sid) {
                session.shutdown().await;
            }
        }

        /// Record the deployment's TURN relay servers for `sid`, from the
        /// on-connect `TurnServers` push. Voice started later for this server
        /// relays through them when STUN alone finds no path.
        pub fn set_turn_servers(&mut self, sid: ServerEntryId, servers: Vec<TurnServer>) {
            self.turn.insert(sid, servers);
        }

        /// Fold a voice membership change into `sid`'s session (a no-op when
        /// the server has no session running). A newly joined peer that this
        /// side owns the offer for gets one immediately.
        pub async fn voice_member_joined(&mut self, sid: ServerEntryId, peer: UserId) {
            if let Some(session) = self.voice.get_mut(&sid) {
                if session.add_peer(peer).await.is_ok() {
                    session.offer_for(peer).await;
                }
            }
        }

        /// As [`voice_member_joined`](Self::voice_member_joined), for departures.
        pub async fn voice_member_left(&mut self, sid: ServerEntryId, peer: UserId) {
            if let Some(session) = self.voice.get_mut(&sid) {
                session.remove_peer(peer).await;
            }
        }

        /// Route a relayed signal into `sid`'s session.
        pub async fn route_voice_signal(
            &mut self,
            sid: ServerEntryId,
            from: UserId,
            payload: &SignalPayload,
        ) {
            if let Some(session) = self.voice.get_mut(&sid) {
                let _ = session.handle_signal(from, payload).await;
            }
        }

        /// Toggle the local camera for `sid`'s session (a no-op: desktop voice
        /// is audio-only for now, so there is no camera to toggle).
        pub fn set_video_enabled(&mut self, sid: ServerEntryId, on: bool) {
            if let Some(session) = self.voice.get(&sid) {
                session.set_video_enabled(on);
            }
        }
    }
}

#[cfg(feature = "wasm")]
mod wasm {
    use crate::registry::{JoinedServer, ServerEntryId, ServerRegistry};
    use crate::voice::{VoiceSession, WebVoiceBackend};
    use crate::WebConnection;
    use anyhow::{anyhow, Context, Result};
    use futures_channel::mpsc;
    use futures_util::StreamExt;
    use harmony_client_lib::{ConnectionEvent, Device};
    use harmony_protocol::{ChannelId, SignalPayload, TurnServer, UserId};
    use std::collections::HashMap;
    use std::rc::Rc;
    use wasm_bindgen_futures::spawn_local;

    /// A client connected to every server in a [`ServerRegistry`], always-on.
    pub struct ServerPool {
        conns: HashMap<ServerEntryId, WebConnection>,
        event_rx: mpsc::UnboundedReceiver<(ServerEntryId, ConnectionEvent)>,
        event_tx: mpsc::UnboundedSender<(ServerEntryId, ConnectionEvent)>,
        /// One browser-native WebRTC voice session per server (see
        /// [`start_voice`](Self::start_voice)).
        voice: HashMap<ServerEntryId, VoiceSession>,
        /// The deployment's TURN relay servers per server, from the on-connect
        /// `TurnServers` push; used for that server's voice/video ICE.
        turn: HashMap<ServerEntryId, Vec<TurnServer>>,
    }

    impl ServerPool {
        /// Connect `device` to every server in `registry`.
        ///
        /// The web twin of the desktop pool's [`connect_all`][Self::connect_all]
        /// — identical apart from the socket plumbing (a `ws://` URL rather than
        /// a `host:port`, futures channels, `spawn_local`).
        pub async fn connect_all(registry: &ServerRegistry, device: Device) -> Result<Self> {
            let (event_tx, event_rx) = mpsc::unbounded();
            let mut pool = Self {
                conns: HashMap::new(),
                event_rx,
                event_tx,
                voice: HashMap::new(),
                turn: HashMap::new(),
            };
            for srv in registry.list() {
                pool.connect_one(srv, &device).await?;
            }
            Ok(pool)
        }

        /// Connect `device` to one more server and start forwarding its server
        /// pushes into the pool's merged stream — the web twin of
        /// [`connect_one`][Self::connect_one].
        pub async fn connect_one(&mut self, srv: &JoinedServer, device: &Device) -> Result<()> {
            let mut conn = WebConnection::connect(&srv.address, device.clone())
                .await
                .with_context(|| format!("connect to server {} at {}", srv.id, srv.address))?;
            // Publish the device's DM key so peers can encrypt DMs to this
            // user; best-effort — a DM send surfaces it if it stuck. Skipped
            // while the identity is unknown (there is no user to bind the key
            // to yet); the join prompt's registration is what publishes it.
            if !conn.is_identity_unknown() {
                let _ = conn.publish_dm_key().await;
            }
            let id = srv.id;
            if let Some(mut events) = conn.take_event_stream() {
                let tx = self.event_tx.clone();
                spawn_local(async move {
                    while let Some(event) = events.next().await {
                        if tx.unbounded_send((id, event)).is_err() {
                            break;
                        }
                    }
                });
            }
            self.conns.insert(id, conn);
            Ok(())
        }

        /// The next server push from any connected server, tagged with which
        /// server it came from.
        pub async fn next_event(&mut self) -> Result<(ServerEntryId, ConnectionEvent)> {
            self.event_rx
                .next()
                .await
                .ok_or_else(|| anyhow!("the pool's event stream closed"))
        }

        /// The connection for server `id`, for issuing RPCs against it.
        pub fn conn(&self, id: ServerEntryId) -> Option<&WebConnection> {
            self.conns.get(&id)
        }

        /// As [`conn`](Self::conn), mutably.
        pub fn conn_mut(&mut self, id: ServerEntryId) -> Option<&mut WebConnection> {
            self.conns.get_mut(&id)
        }

        /// Drop a server's connection and its TURN state, ending the
        /// connection's event-forwarding task. Used when a join is abandoned.
        pub fn remove_server(&mut self, id: ServerEntryId) {
            self.conns.remove(&id);
            self.turn.remove(&id);
        }

        /// The user id server `id` assigned this device, if connected.
        pub fn user_id(&self, id: ServerEntryId) -> Option<UserId> {
            self.conns.get(&id).and_then(|c| c.user_id())
        }

        /// The ids of the connected servers.
        pub fn server_ids(&self) -> impl Iterator<Item = ServerEntryId> + '_ {
            self.conns.keys().copied()
        }

        /// Start a voice session on server `sid`: capture the microphone and
        /// connect to every member of `channel_id`. Signaling routes back
        /// through the connection's signal relay via a cloneable handle, so the
        /// session can live beside the connection in the pool.
        pub async fn start_voice(
            &mut self,
            sid: ServerEntryId,
            channel_id: ChannelId,
        ) -> Result<()> {
            let self_id = self
                .conns
                .get(&sid)
                .and_then(|c| c.user_id())
                .ok_or_else(|| anyhow!("no connection for server {sid}"))?;
            let handle = self
                .conns
                .get(&sid)
                .map(|c| c.signal_handle())
                .ok_or_else(|| anyhow!("no connection for server {sid}"))?;
            // A failed member fetch leaves an empty mesh; later joins still
            // arrive as broadcasts and connect.
            let members = self
                .conns
                .get(&sid)
                .ok_or_else(|| anyhow!("no connection for server {sid}"))?
                .voice_members(channel_id)
                .await
                .unwrap_or_default();
            let turn = self.turn.get(&sid).cloned().unwrap_or_default();
            let backend = WebVoiceBackend::new(
                Rc::new(move |peer, payload| {
                    let _ = handle.signal_now(channel_id, peer, payload);
                }),
                turn,
            )
            .await?;
            let mut session = VoiceSession::new(self_id, Box::new(backend));
            for peer in members {
                let _ = session.add_peer(peer).await;
            }
            // Offers for the initial mesh. The web backend's SDP flow runs in
            // JS-land callbacks (see voice/web.rs); the desktop backend awaits
            // webrtc-rs directly.
            session.start_offers().await;
            self.voice.insert(sid, session);
            Ok(())
        }

        /// Leave the voice channel on `sid`: the session shuts down (closing
        /// every peer connection and playback element) and is removed.
        pub async fn stop_voice(&mut self, sid: ServerEntryId) {
            if let Some(mut session) = self.voice.remove(&sid) {
                session.shutdown().await;
            }
        }

        /// Record the deployment's TURN relay servers for `sid`, from the
        /// on-connect `TurnServers` push. Voice/video started later for this
        /// server relay through them when STUN alone finds no path.
        pub fn set_turn_servers(&mut self, sid: ServerEntryId, servers: Vec<TurnServer>) {
            self.turn.insert(sid, servers);
        }

        /// Fold a voice membership change into `sid`'s session (a no-op when
        /// the server has no session running). A newly joined peer that this
        /// side owns the offer for gets one immediately.
        pub async fn voice_member_joined(&mut self, sid: ServerEntryId, peer: UserId) {
            if let Some(session) = self.voice.get_mut(&sid) {
                if session.add_peer(peer).await.is_ok() {
                    session.offer_for(peer).await;
                }
            }
        }

        /// As [`voice_member_joined`](Self::voice_member_joined), for departures.
        pub async fn voice_member_left(&mut self, sid: ServerEntryId, peer: UserId) {
            if let Some(session) = self.voice.get_mut(&sid) {
                session.remove_peer(peer).await;
            }
        }

        /// Route a relayed signal into `sid`'s session.
        pub async fn route_voice_signal(
            &mut self,
            sid: ServerEntryId,
            from: UserId,
            payload: &SignalPayload,
        ) {
            if let Some(session) = self.voice.get_mut(&sid) {
                let _ = session.handle_signal(from, payload).await;
            }
        }

        /// Toggle the local camera for `sid`'s session (a no-op when there is
        /// no session or no camera). The video track stays negotiated; disabling
        /// it stops frames flowing without renegotiation.
        pub fn set_video_enabled(&mut self, sid: ServerEntryId, on: bool) {
            if let Some(session) = self.voice.get(&sid) {
                session.set_video_enabled(on);
            }
        }
    }
}

#[cfg(feature = "desktop")]
pub use desktop::ServerPool;
#[cfg(feature = "wasm")]
pub use wasm::ServerPool;

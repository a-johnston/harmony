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
    use anyhow::{anyhow, Context, Result};
    use harmony_client_lib::{ConnectionEvent, Device};
    use harmony_protocol::UserId;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use tokio::sync::mpsc;

    use crate::DesktopConnection;

    /// A client connected to every server in a [`ServerRegistry`], always-on.
    pub struct ServerPool {
        conns: HashMap<ServerEntryId, DesktopConnection>,
        event_rx: mpsc::Receiver<(ServerEntryId, ConnectionEvent)>,
        event_tx: mpsc::Sender<(ServerEntryId, ConnectionEvent)>,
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
            // user; best-effort — a DM send surfaces it if it stuck.
            let _ = conn.publish_dm_key().await;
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

        /// The user id server `id` assigned this device, if connected.
        pub fn user_id(&self, id: ServerEntryId) -> Option<UserId> {
            self.conns.get(&id).map(|c| c.user_id())
        }

        /// The ids of the connected servers.
        pub fn server_ids(&self) -> impl Iterator<Item = ServerEntryId> + '_ {
            self.conns.keys().copied()
        }
    }
}

#[cfg(feature = "wasm")]
mod wasm {
    use crate::registry::{JoinedServer, ServerEntryId, ServerRegistry};
    use anyhow::{anyhow, Context, Result};
    use futures_channel::mpsc;
    use futures_util::StreamExt;
    use harmony_client_lib::{ConnectionEvent, Device};
    use harmony_protocol::UserId;
    use std::collections::HashMap;
    use wasm_bindgen_futures::spawn_local;

    use crate::WebConnection;

    /// A client connected to every server in a [`ServerRegistry`], always-on.
    pub struct ServerPool {
        conns: HashMap<ServerEntryId, WebConnection>,
        event_rx: mpsc::UnboundedReceiver<(ServerEntryId, ConnectionEvent)>,
        event_tx: mpsc::UnboundedSender<(ServerEntryId, ConnectionEvent)>,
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
            // user; best-effort — a DM send surfaces it if it stuck.
            let _ = conn.publish_dm_key().await;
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

        /// The user id server `id` assigned this device, if connected.
        pub fn user_id(&self, id: ServerEntryId) -> Option<UserId> {
            self.conns.get(&id).map(|c| c.user_id())
        }

        /// The ids of the connected servers.
        pub fn server_ids(&self) -> impl Iterator<Item = ServerEntryId> + '_ {
            self.conns.keys().copied()
        }
    }
}

#[cfg(feature = "desktop")]
pub use desktop::ServerPool;
#[cfg(feature = "wasm")]
pub use wasm::ServerPool;

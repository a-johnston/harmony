//! Desktop (tokio + tokio-tungstenite) transport for the Harmony client.
//!
//! [`DesktopConnection`] owns a WebSocket to the server and the pure
//! [`Connection`] state machine from `harmony-client-lib`, driven by a single
//! background task. The front end issues RPCs (each returns the server's
//! correlated response) and reads server-pushed events; it never touches a
//! frame or a socket directly.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use futures_util::{SinkExt, StreamExt};
use harmony_client_lib::{Connection, ConnectionEvent, Device, IdentityInfo};
use harmony_protocol::{
    decode, encode, Change, ChannelId, ChannelInfo, DevicePublicKey, IdentityEvent, Message,
    PositionSeq, RequestId, RevisionSeq, SignalPayload, UserId,
};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};

use crate::{correlated_request_id, frame_request_id, SendReceipt};

/// How long the I/O loop waits on a socket read before re-polling it. A rare
/// dependency-level race can lose the websocket read's wakeup — the frame is
/// buffered but the task is never woken — and the wake chain is verified
/// correct on paper, so it cannot be fixed from outside. Re-polling with a
/// fresh `stream.next()` self-heals it: any bytes already buffered are seen
/// directly. This mirrors the mitigation in `testing/src/ws.rs` `next_frame`.
/// 3s bounds the stall on an idle connection; the idle churn (one Pending poll
/// per interval) is negligible.
const READ_RETRY: Duration = Duration::from_secs(3);

/// A correlated RPC the front end wants to make. Each maps to a `Connection`
/// RPC method; the I/O task turns it into a frame and sends it, and the
/// server's response (correlated by request id) is delivered back to the call.
enum Rpc {
    ListChannels,
    CreateChannel {
        kind: String,
        name: String,
    },
    SendMessage {
        channel_id: ChannelId,
        content: String,
    },
    FetchHistory {
        channel_id: ChannelId,
        before_position: PositionSeq,
        limit: u32,
    },
    GapFill {
        channel_id: ChannelId,
        after_revision: RevisionSeq,
    },
    ReportRead {
        channel_id: ChannelId,
        position_seq: PositionSeq,
    },
    VoiceMembers {
        channel_id: ChannelId,
    },
    PublishDmKey,
    FetchDmKey {
        user_id: UserId,
    },
    OpenDm {
        peer: UserId,
    },
    SendDm {
        channel_id: ChannelId,
        peer_public: Vec<u8>,
        plaintext: String,
    },
    SetHandle {
        handle: String,
    },
    /// Push a signed identity event (an un-pair) for the live revocation. The
    /// event is already signed and recorded by the caller; this only puts it on
    /// the wire and waits for the server's ack.
    PushIdentityEvent {
        event: IdentityEvent,
    },
}

/// A command from the front end to the connection's I/O task.
enum Command {
    /// A correlated RPC; the response event goes back through `reply`.
    Rpc {
        rpc: Rpc,
        reply: oneshot::Sender<ConnectionEvent>,
    },
    /// Fire-and-forget sends with no correlated response. Voice membership is
    /// confirmed by the `VoiceMemberJoined`/`Left` broadcast, and signaling is
    /// relayed without acknowledgement, so these only need to put the frame on
    /// the wire — waiting for a response that never comes would hang.
    Signal {
        channel_id: ChannelId,
        target: UserId,
        payload: SignalPayload,
    },
    VoiceJoin {
        channel_id: ChannelId,
    },
    VoiceLeave {
        channel_id: ChannelId,
    },
    /// An identity-negotiation step (register / discover / present); the
    /// handshake outcome event goes back through `reply`.
    Negotiate {
        action: NegotiateAction,
        reply: oneshot::Sender<ConnectionEvent>,
    },
}

/// An identity-negotiation step, in answer to the server's `IdentityUnknown`.
enum NegotiateAction {
    /// Register the presented identity (the user's consent to join).
    Register,
    /// Claim the device's other identities for discovery.
    Discover(Vec<Vec<IdentityEvent>>),
    /// Re-present a different identity chain (switch).
    Present(Vec<IdentityEvent>),
}

/// A cheap, cloneable handle for firing voice signals from the voice
/// backend's webrtc callbacks, which run on webrtc's own tasks and outlive
/// the connection's borrow. The command channel is unbounded and firing is
/// synchronous, so signals reach the wire in the order they are signalled —
/// an ICE candidate can never overtake the SDP it belongs to — and none is
/// dropped to backpressure. The web twin is `wasm::SignalHandle`.
#[derive(Clone)]
pub struct VoiceSignalHandle {
    cmd_tx: mpsc::UnboundedSender<Command>,
    channel_id: ChannelId,
}

impl VoiceSignalHandle {
    /// Fire a signal at `target` on the voice channel. Best-effort: once the
    /// connection's I/O task is gone the signal is dropped.
    pub fn signal(&self, target: UserId, payload: SignalPayload) {
        let _ = self.cmd_tx.send(Command::Signal {
            channel_id: self.channel_id,
            target,
            payload,
        });
    }
}

/// A client connected to a Harmony server over a WebSocket.
///
/// Build one with [`DesktopConnection::connect`], which completes the
/// device-key auth handshake. Issue RPCs afterwards (each returns the server's
/// correlated response) and read server-pushed events with [`next_event`].
/// The identity state of a connection: confirmed by the server, or reported
/// unknown and still negotiating.
#[derive(Debug, Clone)]
pub enum IdentityState {
    /// The server confirmed the identity during the handshake.
    Connected {
        user_id: UserId,
        identity: IdentityInfo,
    },
    /// The server reported the presented identity unknown; the connection is
    /// negotiating (register / discover / present). The user's confirmation
    /// drives the resolution.
    Unknown,
}

pub struct DesktopConnection {
    cmd_tx: mpsc::UnboundedSender<Command>,
    event_rx: Option<mpsc::Receiver<ConnectionEvent>>,
    /// The identity state: confirmed, or unknown and negotiating.
    identity: IdentityState,
    /// Peer DM public keys fetched for `send_dm`, by user id. Caching keeps the
    /// key out of the front end's hands and avoids a refetch on every message.
    dm_keys: Mutex<HashMap<UserId, Vec<u8>>>,
}

impl DesktopConnection {
    /// Connect to the server at `addr` and run the handshake for `device`.
    ///
    /// Returns once the handshake resolves: the identity is either confirmed
    /// (`AuthOk` + `IdentityState`, the client ready for RPCs) or reported
    /// unknown (`is_identity_unknown` — the caller drives the negotiation via
    /// [`register_identity`](Self::register_identity) and friends). `device` is
    /// moved into the connection's I/O task.
    pub async fn connect(addr: SocketAddr, device: Device) -> Result<Self> {
        let (ws, _) = connect_async(format!("ws://{addr}"))
            .await
            .context("connect websocket")?;
        let (mut sink, mut stream) = ws.split();

        // Unbounded, mirroring the web connection: the I/O task must never
        // block on backpressure, and the voice backend fires signals from
        // webrtc callbacks that cannot await — an unbounded channel keeps
        // firing synchronous, ordered and lossless (see `VoiceSignalHandle`).
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, mut event_rx) = mpsc::channel::<ConnectionEvent>(256);

        // Correlated responses awaiting delivery: request id -> reply channel.
        let mut pending: HashMap<RequestId, oneshot::Sender<ConnectionEvent>> = HashMap::new();
        // A negotiation outcome awaiting delivery (armed by Command::Negotiate).
        let mut pending_negotiation: Option<oneshot::Sender<ConnectionEvent>> = None;

        tokio::spawn(async move {
            // The Connection borrows the device, so both live in this task.
            let mut connection = Connection::new(&device);
            'io: loop {
                tokio::select! {
                    incoming = tokio::time::timeout(READ_RETRY, stream.next()) => {
                        let bytes = match incoming {
                            Ok(Some(Ok(WsMessage::Binary(bytes)))) => bytes,
                            Ok(Some(Ok(_))) => continue 'io, // ignore ping/pong/text
                            Ok(Some(Err(_))) | Ok(None) => break 'io,
                            // Lost-wake mitigation: the read parked and may have
                            // missed a wakeup; re-poll with a fresh `stream.next()`
                            // and any buffered bytes are seen directly.
                            Err(_elapsed) => continue 'io,
                        };
                        let Ok(frame) = decode(&bytes) else {
                            break 'io;
                        };
                        let update = connection.handle(frame);
                        for outgoing in &update.outgoing {
                            if sink
                                .send(WsMessage::Binary(encode(outgoing).into()))
                                .await
                                .is_err()
                            {
                                break 'io;
                            }
                        }
                        for event in update.events {
                            // A negotiation outcome goes back to the pending
                            // negotiation, if one is armed.
                            if pending_negotiation.is_some()
                                && matches!(
                                    event,
                                    ConnectionEvent::Connected { .. }
                                        | ConnectionEvent::IdentityUnknown
                                        | ConnectionEvent::DiscoveryResult { .. }
                                        | ConnectionEvent::Failed { .. }
                                )
                            {
                                if let Some(reply) = pending_negotiation.take() {
                                    let _ = reply.send(event);
                                    continue;
                                }
                            }
                            // A correlated response goes back to the RPC that
                            // issued it; anything else is a server push.
                            if let Some(request_id) = correlated_request_id(&event) {
                                if let Some(reply) = pending.remove(&request_id) {
                                    let _ = reply.send(event);
                                    continue;
                                }
                            }
                            if event_tx.send(event).await.is_err() {
                                break 'io;
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else {
                            break 'io; // the front end dropped the client
                        };
                        // Each command produces the frame(s) to put on the wire.
                        // Most rpcs are a single correlated frame; `SendDm` emits
                        // a one-time key agreement plus the sealed message on the
                        // first send, so the reply binds to the last frame.
                        let (frames, reply) = match cmd {
                            Command::Rpc { rpc, reply } => {
                                let result = match rpc {
                                    Rpc::ListChannels => Ok(vec![connection.list_channels()]),
                                    Rpc::CreateChannel { kind, name } => {
                                        Ok(vec![connection.create_channel(&kind, &name)])
                                    }
                                    Rpc::SendMessage { channel_id, content } => {
                                        Ok(vec![connection.send_message(channel_id, &content)])
                                    }
                                    Rpc::FetchHistory {
                                        channel_id,
                                        before_position,
                                        limit,
                                    } => {
                                        Ok(vec![connection.fetch_history(
                                            channel_id,
                                            before_position,
                                            limit,
                                        )])
                                    }
                                    Rpc::GapFill {
                                        channel_id,
                                        after_revision,
                                    } => Ok(vec![connection.gap_fill(channel_id, after_revision)]),
                                    Rpc::ReportRead {
                                        channel_id,
                                        position_seq,
                                    } => {
                                        Ok(vec![connection.report_read(channel_id, position_seq)])
                                    }
                                    Rpc::VoiceMembers { channel_id } => {
                                        Ok(vec![connection.voice_members(channel_id)])
                                    }
                                    Rpc::PublishDmKey => Ok(vec![connection.publish_dm_key()]),
                                    Rpc::FetchDmKey { user_id } => {
                                        Ok(vec![connection.fetch_dm_key(user_id)])
                                    }
                                    Rpc::OpenDm { peer } => Ok(vec![connection.open_dm(peer)]),
                                    Rpc::SendDm {
                                        channel_id,
                                        peer_public,
                                        plaintext,
                                    } => connection
                                        .send_dm(channel_id, &peer_public, plaintext.as_bytes())
                                        .map_err(|e| ConnectionEvent::Failed {
                                            message: e.to_string(),
                                        }),
                                    Rpc::SetHandle { handle } => {
                                        Ok(vec![connection.set_handle(&handle)])
                                    }
                                    Rpc::PushIdentityEvent { event } => {
                                        Ok(vec![connection.push_identity_event(event)])
                                    }
                                };
                                match result {
                                    Ok(frames) => (frames, Some(reply)),
                                    Err(event) => {
                                        let _ = reply.send(event);
                                        (vec![], None)
                                    }
                                }
                            }
                            Command::Signal {
                                channel_id,
                                target,
                                payload,
                            } => (vec![connection.signal(channel_id, target, payload)], None),
                            Command::VoiceJoin { channel_id } => {
                                (vec![connection.voice_join(channel_id)], None)
                            }
                            Command::VoiceLeave { channel_id } => {
                                (vec![connection.voice_leave(channel_id)], None)
                            }
                            Command::Negotiate { action, reply } => {
                                let update = match action {
                                    NegotiateAction::Register => connection.register_identity(),
                                    NegotiateAction::Discover(claims) => {
                                        connection.discover_identities(claims)
                                    }
                                    NegotiateAction::Present(chain) => connection.present(chain),
                                };
                                pending_negotiation = Some(reply);
                                (update.outgoing, None)
                            }
                        };
                        for frame in &frames {
                            if sink
                                .send(WsMessage::Binary(encode(frame).into()))
                                .await
                                .is_err()
                            {
                                break 'io;
                            }
                        }
                        if let Some(reply) = reply {
                            if let Some(last) = frames.last() {
                                pending.insert(frame_request_id(last), reply);
                            }
                        }
                    }
                }
            }
        });

        // Wait for the handshake to resolve before handing the client back: the
        // identity is either confirmed, or reported unknown (the caller drives
        // the negotiation — see `register_identity` and friends).
        let identity_state = loop {
            match event_rx.recv().await {
                Some(ConnectionEvent::Connected { user_id, identity }) => {
                    break IdentityState::Connected { user_id, identity }
                }
                Some(ConnectionEvent::IdentityUnknown) => break IdentityState::Unknown,
                Some(ConnectionEvent::Failed { message }) => {
                    return Err(anyhow!("handshake failed: {message}"))
                }
                Some(_) => continue,
                None => return Err(anyhow!("connection closed during handshake")),
            }
        };

        Ok(Self {
            cmd_tx,
            event_rx: Some(event_rx),
            identity: identity_state,
            dm_keys: Mutex::new(HashMap::new()),
        })
    }

    /// The user id the server assigned, once the identity is confirmed.
    pub fn user_id(&self) -> Option<UserId> {
        match &self.identity {
            IdentityState::Connected { user_id, .. } => Some(*user_id),
            IdentityState::Unknown => None,
        }
    }

    /// The identity the server confirmed, once the identity is confirmed.
    pub fn identity(&self) -> Option<&IdentityInfo> {
        match &self.identity {
            IdentityState::Connected { identity, .. } => Some(identity),
            IdentityState::Unknown => None,
        }
    }

    /// Whether the server reported the presented identity unknown and the
    /// connection is still negotiating.
    pub fn is_identity_unknown(&self) -> bool {
        matches!(self.identity, IdentityState::Unknown)
    }

    /// Read the next server-pushed event: new/edited/deleted messages, voice
    /// membership, the reconnect summary, or a relayed signal. Correlated RPC
    /// responses are delivered to the RPC call that issued them, not here.
    pub async fn next_event(&mut self) -> Result<ConnectionEvent> {
        match self.event_rx.as_mut() {
            Some(rx) => rx.recv().await.ok_or_else(|| anyhow!("connection closed")),
            None => Err(anyhow!("the event stream was taken with take_event_stream")),
        }
    }

    /// Take the server-push event stream, leaving the connection usable for
    /// RPCs. A multi-server pool lifts each connection's pushes into one merged
    /// stream this way while keeping the connection for correlated RPCs; after
    /// this, [`next_event`](Self::next_event) reports the stream as taken.
    pub fn take_event_stream(&mut self) -> Option<mpsc::Receiver<ConnectionEvent>> {
        self.event_rx.take()
    }

    /// Register the presented identity explicitly — the user's consent to join
    /// this server — and wait for the server to confirm. Resolves once the
    /// handshake completes; the identity becomes connected.
    pub async fn register_identity(&mut self) -> Result<(UserId, IdentityInfo)> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Negotiate {
                action: NegotiateAction::Register,
                reply,
            })
            .map_err(|_| anyhow!("connection closed"))?;
        match rx.await.map_err(|_| anyhow!("connection closed"))? {
            ConnectionEvent::Connected { user_id, identity } => {
                self.identity = IdentityState::Connected {
                    user_id,
                    identity: identity.clone(),
                };
                Ok((user_id, identity))
            }
            other => Err(anyhow!("unexpected negotiation response: {other:?}")),
        }
    }

    /// Claim the device's other identities for discovery and wait for the
    /// server's answer: the roots it knows and that remain validly paired.
    pub async fn discover_identities(
        &mut self,
        claims: Vec<Vec<IdentityEvent>>,
    ) -> Result<Vec<DevicePublicKey>> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Negotiate {
                action: NegotiateAction::Discover(claims),
                reply,
            })
            .map_err(|_| anyhow!("connection closed"))?;
        match rx.await.map_err(|_| anyhow!("connection closed"))? {
            ConnectionEvent::DiscoveryResult { known } => Ok(known),
            other => Err(anyhow!("unexpected negotiation response: {other:?}")),
        }
    }

    /// Re-present a different identity chain (switch to an identity the server
    /// knows) and wait for the outcome: `true` if connected, `false` if the
    /// server still reports it unknown.
    pub async fn present(&mut self, chain: Vec<IdentityEvent>) -> Result<bool> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Negotiate {
                action: NegotiateAction::Present(chain),
                reply,
            })
            .map_err(|_| anyhow!("connection closed"))?;
        match rx.await.map_err(|_| anyhow!("connection closed"))? {
            ConnectionEvent::Connected { user_id, identity } => {
                self.identity = IdentityState::Connected {
                    user_id,
                    identity: identity.clone(),
                };
                Ok(true)
            }
            ConnectionEvent::IdentityUnknown => Ok(false),
            other => Err(anyhow!("unexpected negotiation response: {other:?}")),
        }
    }

    /// Issue a correlated RPC and wait for the server's response event.
    async fn rpc(&self, rpc: Rpc) -> Result<ConnectionEvent> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Rpc { rpc, reply })
            .map_err(|_| anyhow!("connection closed"))?;
        rx.await.map_err(|_| anyhow!("connection closed"))
    }

    /// Put a fire-and-forget command on the wire; no response is expected.
    async fn fire(&self, cmd: Command) -> Result<()> {
        self.cmd_tx
            .send(cmd)
            .map_err(|_| anyhow!("connection closed"))
    }

    /// The channels the client can see.
    pub async fn list_channels(&self) -> Result<Vec<ChannelInfo>> {
        match self.rpc(Rpc::ListChannels).await? {
            ConnectionEvent::ChannelsReceived { channels, .. } => Ok(channels),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Set this user's display handle on the server. The server validates it
    /// and broadcasts the change; this waits for the ack (or the validation
    /// error).
    pub async fn set_handle(&self, handle: &str) -> Result<()> {
        match self
            .rpc(Rpc::SetHandle {
                handle: handle.to_string(),
            })
            .await?
        {
            ConnectionEvent::ReadAcknowledged { .. } => Ok(()),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Push a signed identity event (an un-pair) to the server for the live
    /// revocation. The event is already signed and recorded on the device; this
    /// waits for the server's ack (or the validation error).
    pub async fn push_identity_event(&self, event: IdentityEvent) -> Result<()> {
        match self.rpc(Rpc::PushIdentityEvent { event }).await? {
            ConnectionEvent::ReadAcknowledged { .. } => Ok(()),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Create a channel and return it.
    pub async fn create_channel(&self, kind: &str, name: &str) -> Result<ChannelInfo> {
        match self
            .rpc(Rpc::CreateChannel {
                kind: kind.to_string(),
                name: name.to_string(),
            })
            .await?
        {
            ConnectionEvent::ChannelCreated { channel, .. } => Ok(channel),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Send a message; returns the server-assigned ids/seqs once confirmed.
    pub async fn send_message(&self, channel_id: ChannelId, content: &str) -> Result<SendReceipt> {
        match self
            .rpc(Rpc::SendMessage {
                channel_id,
                content: content.to_string(),
            })
            .await?
        {
            ConnectionEvent::SendAcknowledged {
                message_id,
                position_seq,
                revision_seq,
                ..
            } => Ok(SendReceipt {
                message_id,
                position_seq,
                revision_seq,
            }),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// The peer's published DM key, fetched once per peer and cached. This is
    /// what keeps key material out of the front end: `send_dm` is given the
    /// peer's user id and resolves the key here, inside the transport, so no
    /// key ever crosses the UI boundary.
    async fn dm_key(&self, peer: UserId) -> Result<Vec<u8>> {
        {
            let cache = self.dm_keys.lock().unwrap();
            if let Some(key) = cache.get(&peer) {
                return Ok(key.clone());
            }
        }
        let key = self.fetch_dm_key(peer).await?;
        self.dm_keys.lock().unwrap().insert(peer, key.clone());
        Ok(key)
    }

    /// Send a direct message to `peer` in `channel_id`. The transport resolves
    /// the peer's published DM key (fetching and caching it), seals `plaintext`
    /// under the channel's send agreement, and returns the receipt for the
    /// message; the first send for a channel also transmits the one-time key
    /// agreement. The caller names the peer by user id and never touches a key.
    pub async fn send_dm(
        &self,
        channel_id: ChannelId,
        peer: UserId,
        plaintext: &str,
    ) -> Result<SendReceipt> {
        let peer_public = self.dm_key(peer).await?;
        match self
            .rpc(Rpc::SendDm {
                channel_id,
                peer_public,
                plaintext: plaintext.to_string(),
            })
            .await?
        {
            ConnectionEvent::SendAcknowledged {
                message_id,
                position_seq,
                revision_seq,
                ..
            } => Ok(SendReceipt {
                message_id,
                position_seq,
                revision_seq,
            }),
            ConnectionEvent::Failed { message } => Err(anyhow!(message)),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// One page of a channel's history, newest-first, up to `limit` messages
    /// strictly before `before_position` (0 means "the latest page").
    pub async fn fetch_history(
        &self,
        channel_id: ChannelId,
        before_position: PositionSeq,
        limit: u32,
    ) -> Result<Vec<Message>> {
        match self
            .rpc(Rpc::FetchHistory {
                channel_id,
                before_position,
                limit,
            })
            .await?
        {
            ConnectionEvent::HistoryReceived { messages, .. } => Ok(messages),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// The changes (upserts and deletes) since `after_revision`, for catching
    /// up after a gap, plus the channel's latest revision.
    pub async fn gap_fill(
        &self,
        channel_id: ChannelId,
        after_revision: RevisionSeq,
    ) -> Result<(Vec<Change>, RevisionSeq)> {
        match self
            .rpc(Rpc::GapFill {
                channel_id,
                after_revision,
            })
            .await?
        {
            ConnectionEvent::GapFillReceived {
                changes,
                latest_revision,
                ..
            } => Ok((changes, latest_revision)),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Report the highest `position_seq` read in a channel.
    pub async fn report_read(
        &self,
        channel_id: ChannelId,
        position_seq: PositionSeq,
    ) -> Result<()> {
        match self
            .rpc(Rpc::ReportRead {
                channel_id,
                position_seq,
            })
            .await?
        {
            ConnectionEvent::ReadAcknowledged { .. } => Ok(()),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// The current members of a voice channel.
    pub async fn voice_members(&self, channel_id: ChannelId) -> Result<Vec<UserId>> {
        match self.rpc(Rpc::VoiceMembers { channel_id }).await? {
            ConnectionEvent::VoiceMembersReceived { members, .. } => Ok(members),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Ask to join a voice channel. Membership is confirmed by the
    /// `VoiceMemberJoined` push (see [`next_event`]), not by this call.
    pub async fn voice_join(&self, channel_id: ChannelId) -> Result<()> {
        self.fire(Command::VoiceJoin { channel_id }).await
    }

    /// Ask to leave a voice channel. Confirmed by the `VoiceMemberLeft` push.
    pub async fn voice_leave(&self, channel_id: ChannelId) -> Result<()> {
        self.fire(Command::VoiceLeave { channel_id }).await
    }

    /// Relay a WebRTC signal to another participant (fire-and-forget).
    pub async fn signal(
        &self,
        channel_id: ChannelId,
        target: UserId,
        payload: SignalPayload,
    ) -> Result<()> {
        self.fire(Command::Signal {
            channel_id,
            target,
            payload,
        })
        .await
    }

    /// A cloneable handle for the voice backend's webrtc callbacks to route
    /// signals through, bound to the voice channel `channel_id`.
    pub fn voice_signal_handle(&self, channel_id: ChannelId) -> VoiceSignalHandle {
        VoiceSignalHandle {
            cmd_tx: self.cmd_tx.clone(),
            channel_id,
        }
    }

    /// Publish this device's DM public key so peers can encrypt DMs to it. The
    /// server stores it and replies with the generic `Ack`.
    pub async fn publish_dm_key(&self) -> Result<()> {
        match self.rpc(Rpc::PublishDmKey).await? {
            ConnectionEvent::ReadAcknowledged { .. } => Ok(()),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Fetch a peer's published DM key, used to encrypt a DM to them. The
    /// accompanying signature (see [`ConnectionEvent::DmKeyReceived`])
    /// authenticates it.
    pub async fn fetch_dm_key(&self, user_id: UserId) -> Result<Vec<u8>> {
        match self.rpc(Rpc::FetchDmKey { user_id }).await? {
            ConnectionEvent::DmKeyReceived { public_key, .. } => Ok(public_key),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Open (or resume) the DM channel with a peer; returns its id.
    pub async fn open_dm(&self, peer: UserId) -> Result<ChannelId> {
        match self.rpc(Rpc::OpenDm { peer }).await? {
            ConnectionEvent::DmChannelOpened { channel_id, .. } => Ok(channel_id),
            ConnectionEvent::RequestFailed { message, .. } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }
}

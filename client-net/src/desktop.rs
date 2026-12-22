//! Desktop (tokio + tokio-tungstenite) transport for the Harmony client.
//!
//! [`DesktopConnection`] owns a WebSocket to the server and the pure
//! [`Connection`] state machine from `harmony-client-lib`, driven by a single
//! background task. The front end issues RPCs (each returns the server's
//! correlated response) and reads server-pushed events; it never touches a
//! frame or a socket directly.

use std::collections::HashMap;
use std::net::SocketAddr;

use anyhow::{anyhow, Context, Result};
use futures_util::{SinkExt, StreamExt};
use harmony_client_lib::{Connection, ConnectionEvent, Device, IdentityInfo};
use harmony_protocol::{
    decode, encode, Change, ChannelId, ChannelInfo, Frame, Message, MessageId, PositionSeq,
    RequestId, RevisionSeq, SignalPayload, UserId,
};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};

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
}

/// The server-assigned identity of a sent message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendReceipt {
    pub message_id: MessageId,
    pub position_seq: PositionSeq,
    pub revision_seq: RevisionSeq,
}

/// A client connected to a Harmony server over a WebSocket.
///
/// Build one with [`DesktopConnection::connect`], which completes the
/// device-key auth handshake. Issue RPCs afterwards (each returns the server's
/// correlated response) and read server-pushed events with [`next_event`].
pub struct DesktopConnection {
    cmd_tx: mpsc::Sender<Command>,
    event_rx: mpsc::Receiver<ConnectionEvent>,
    user_id: UserId,
    identity: IdentityInfo,
}

impl DesktopConnection {
    /// Connect to the server at `addr` and run the handshake for `device`.
    ///
    /// Returns once the server confirms the identity (`AuthOk` +
    /// `IdentityState`); the client is then ready for RPCs. `device` is moved
    /// into the connection's I/O task.
    pub async fn connect(addr: SocketAddr, device: Device) -> Result<Self> {
        let (ws, _) = connect_async(format!("ws://{addr}"))
            .await
            .context("connect websocket")?;
        let (mut sink, mut stream) = ws.split();

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(64);
        let (event_tx, mut event_rx) = mpsc::channel::<ConnectionEvent>(256);

        // Correlated responses awaiting delivery: request id -> reply channel.
        let mut pending: HashMap<RequestId, oneshot::Sender<ConnectionEvent>> = HashMap::new();

        tokio::spawn(async move {
            // The Connection borrows the device, so both live in this task.
            let mut connection = Connection::new(&device);
            'io: loop {
                tokio::select! {
                    incoming = stream.next() => {
                        let bytes = match incoming {
                            Some(Ok(WsMessage::Binary(bytes))) => bytes,
                            Some(Ok(_)) => continue 'io, // ignore ping/pong/text
                            Some(Err(_)) | None => break 'io,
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
                        let (frame, reply) = match cmd {
                            Command::Rpc { rpc, reply } => {
                                let frame = match rpc {
                                    Rpc::ListChannels => connection.list_channels(),
                                    Rpc::CreateChannel { kind, name } => {
                                        connection.create_channel(&kind, &name)
                                    }
                                    Rpc::SendMessage { channel_id, content } => {
                                        connection.send_message(channel_id, &content)
                                    }
                                    Rpc::FetchHistory {
                                        channel_id,
                                        before_position,
                                        limit,
                                    } => {
                                        connection.fetch_history(channel_id, before_position, limit)
                                    }
                                    Rpc::GapFill {
                                        channel_id,
                                        after_revision,
                                    } => connection.gap_fill(channel_id, after_revision),
                                    Rpc::ReportRead {
                                        channel_id,
                                        position_seq,
                                    } => connection.report_read(channel_id, position_seq),
                                    Rpc::VoiceMembers { channel_id } => {
                                        connection.voice_members(channel_id)
                                    }
                                };
                                (frame, Some(reply))
                            }
                            Command::Signal {
                                channel_id,
                                target,
                                payload,
                            } => (connection.signal(channel_id, target, payload), None),
                            Command::VoiceJoin { channel_id } => {
                                (connection.voice_join(channel_id), None)
                            }
                            Command::VoiceLeave { channel_id } => {
                                (connection.voice_leave(channel_id), None)
                            }
                        };
                        if sink
                            .send(WsMessage::Binary(encode(&frame).into()))
                            .await
                            .is_err()
                        {
                            break 'io;
                        }
                        if let Some(reply) = reply {
                            pending.insert(frame_request_id(&frame), reply);
                        }
                    }
                }
            }
        });

        // Wait for the handshake to complete before handing the client back.
        let (user_id, identity) = loop {
            match event_rx.recv().await {
                Some(ConnectionEvent::Connected { user_id, identity }) => {
                    break (user_id, identity)
                }
                Some(ConnectionEvent::Failed { message }) => {
                    return Err(anyhow!("handshake failed: {message}"))
                }
                Some(_) => continue,
                None => return Err(anyhow!("connection closed during handshake")),
            }
        };

        Ok(Self {
            cmd_tx,
            event_rx,
            user_id,
            identity,
        })
    }

    /// The user id the server assigned during the handshake.
    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    /// The identity the server confirmed during the handshake.
    pub fn identity(&self) -> &IdentityInfo {
        &self.identity
    }

    /// Read the next server-pushed event: new/edited/deleted messages, voice
    /// membership, the reconnect summary, or a relayed signal. Correlated RPC
    /// responses are delivered to the RPC call that issued them, not here.
    pub async fn next_event(&mut self) -> Result<ConnectionEvent> {
        self.event_rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("connection closed"))
    }

    /// Issue a correlated RPC and wait for the server's response event.
    async fn rpc(&self, rpc: Rpc) -> Result<ConnectionEvent> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Rpc { rpc, reply })
            .await
            .map_err(|_| anyhow!("connection closed"))?;
        rx.await.map_err(|_| anyhow!("connection closed"))
    }

    /// Put a fire-and-forget command on the wire; no response is expected.
    async fn fire(&self, cmd: Command) -> Result<()> {
        self.cmd_tx
            .send(cmd)
            .await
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
}

/// The request id carried by a client→server correlated request frame.
fn frame_request_id(frame: &Frame) -> RequestId {
    match frame {
        Frame::ListChannels { request_id } => *request_id,
        Frame::CreateChannel { request_id, .. } => *request_id,
        Frame::Send { request_id, .. } => *request_id,
        Frame::History { request_id, .. } => *request_id,
        Frame::GapFill { request_id, .. } => *request_id,
        Frame::ReportRead { request_id, .. } => *request_id,
        Frame::VoiceJoin { request_id, .. } => *request_id,
        Frame::VoiceLeave { request_id, .. } => *request_id,
        Frame::VoiceMembers { request_id, .. } => *request_id,
        other => panic!("frame is not a correlated request: {other:?}"),
    }
}

/// The request id of a server event that answers an RPC, if it is one.
fn correlated_request_id(event: &ConnectionEvent) -> Option<RequestId> {
    match event {
        ConnectionEvent::SendAcknowledged { request_id, .. } => Some(*request_id),
        ConnectionEvent::HistoryReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::GapFillReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::ReadAcknowledged { request_id } => Some(*request_id),
        ConnectionEvent::VoiceMembersReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::ChannelsReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::ChannelCreated { request_id, .. } => Some(*request_id),
        ConnectionEvent::RequestFailed { request_id, .. } => Some(*request_id),
        _ => None,
    }
}

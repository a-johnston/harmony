//! Per-connection protocol handling: the auth handshake, then the read/dispatch
//! loop that serves RPCs and forwards broadcast events.

use anyhow::{anyhow, Context, Result};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

use harmony_permissions::{allows, perms, Permissions};
use harmony_protocol::{
    decode, encode, ChannelInfo, Event, Frame, RequestId, UserId, PROTOCOL_VERSION,
};

use crate::{AppState, Signals, VoiceChannels};

type Ws = WebSocketStream<TcpStream>;
type Sink = SplitSink<Ws, Message>;
type Stream = SplitStream<Ws>;

/// Wrap a frame as a binary WebSocket message (the envelope is `Bytes` on the
/// tungstenite side).
fn bin(frame: &Frame) -> Message {
    Message::Binary(encode(frame).into())
}

/// Reject a request with an error correlated by its request id — the common reject
/// path (DESIGN.md -> Protocol -> Requests, approvals, and true state). The client
/// reverts its pending change and surfaces the reason. A failure to *send* the
/// reject propagates: the socket is already dead, so there is nothing to recover.
async fn reject(
    sink: &mut Sink,
    request_id: RequestId,
    reason: impl std::fmt::Display,
) -> Result<()> {
    sink.send(bin(&Frame::Error {
        request_id: Some(request_id),
        message: reason.to_string(),
    }))
    .await?;
    Ok(())
}

/// Unregisters a connection from the signaling registry when it goes out of
/// scope, so the slot is cleaned up even if the message loop exits via an error
/// rather than a normal disconnect.
struct SignalRegistration<'a> {
    signals: &'a Signals,
    user_id: UserId,
    id: u64,
}

impl Drop for SignalRegistration<'_> {
    fn drop(&mut self) {
        self.signals.unregister(self.user_id, self.id);
    }
}

/// Removes the connection's user from every voice channel when it goes out of
/// scope, so a disconnect does not leave a ghost member. Both the registry
/// mutation and the event broadcast are synchronous, so this runs cleanly from
/// `Drop` on every exit path — normal close, error, or a superseded connection.
struct VoiceRegistration<'a> {
    voice: &'a VoiceChannels,
    events: &'a broadcast::Sender<Event>,
    user_id: UserId,
}

impl Drop for VoiceRegistration<'_> {
    fn drop(&mut self) {
        for channel_id in self.voice.remove_user(self.user_id) {
            let _ = self.events.send(Event::VoiceMemberLeft {
                user_id: self.user_id,
                channel_id,
            });
        }
    }
}

/// Handle one connection: authenticate, then serve RPCs and push events.
pub async fn handle_socket(socket: Ws, state: AppState) -> Result<()> {
    let (mut sink, mut stream) = socket.split();

    // ---- auth handshake: challenge -> signed response ----
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("OS RNG unavailable: {e}"))?;
    sink.send(bin(&Frame::Challenge {
        nonce: nonce.to_vec(),
    }))
    .await?;

    let (user_id, public_key, identity) = handshake(&mut stream, &mut sink, &nonce, &state).await?;
    // The user's effective permissions for this connection (union across their
    // roles). Loaded once; a role change takes effect on the next connect.
    let permissions = state.db.permissions_for(user_id).await?;

    // Subscribe to events and register for signaling only after the device is
    // authenticated, but before AuthOk goes out, so nothing pushed during the
    // handshake is missed.
    let mut events = state.events.subscribe();
    let (signal_id, mut signal_rx) = state.signals.register(user_id);
    let _registration = SignalRegistration {
        signals: &state.signals,
        user_id,
        id: signal_id,
    };
    // Clean up voice membership on every exit path (see VoiceRegistration).
    let _voice_registration = VoiceRegistration {
        voice: &state.voice,
        events: &state.events,
        user_id,
    };
    sink.send(bin(&Frame::AuthOk {
        user_id,
        public_key,
    }))
    .await?;
    // The folded identity state — the root and the device keys the server
    // associates with this user — sent right after AuthOk so the client renders
    // server-confirmed identity (true state).
    let mut authorized: Vec<Vec<u8>> = identity.authorized.into_iter().collect();
    authorized.sort();
    sink.send(bin(&Frame::IdentityState {
        root: identity.root,
        authorized,
    }))
    .await?;
    // Reconnect sync summary — the latest seq and this user's last-read seq for
    // every visible channel, so a client can show unread indicators without
    // fetching each channel's history (DESIGN.md -> Sync). Sent right after
    // IdentityState.
    let summaries = state.db.channel_summaries(user_id).await?;
    sink.send(bin(&Frame::SyncSummary {
        channels: summaries,
    }))
    .await?;

    // ---- message loop ----
    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let frame = decode(&bytes).context("decode client frame")?;
                        dispatch(frame, user_id, permissions, &mut sink, &state).await?;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {} // ignore ping/pong/text during the loop
                    Some(Err(_)) => break,
                }
            }
            event = events.recv() => {
                use tokio::sync::broadcast::error::RecvError;
                match event {
                    Ok(event) => {
                        sink.send(bin(&Frame::Event(event))).await?;
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        // Fell behind the broadcast buffer; skip rather than die.
                        tracing::debug!(skipped, "event stream lagged");
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            signal = signal_rx.recv() => {
                match signal {
                    Some(frame) => {
                        sink.send(bin(&frame)).await?;
                    }
                    // The registry dropped this connection's slot because a
                    // newer connection for the same user replaced it. Yield the
                    // socket rather than spinning on a closed channel.
                    None => break,
                }
            }
        }
    }
    Ok(())
}

/// Run the M4 handshake: `Auth` (prove possession of the device key), then
/// `IdentityChain` (the device's authorization history), then fold the chain to
/// resolve the user via the key-server silo. Returns the authenticated user id,
/// public key, and folded identity state; on an invalid frame an error is sent
/// and an `Err` returned.
async fn handshake(
    stream: &mut Stream,
    sink: &mut Sink,
    nonce: &[u8],
    state: &AppState,
) -> Result<(UserId, Vec<u8>, harmony_identity::ChainState)> {
    // ---- Auth: prove possession of the device key ----
    let public_key = loop {
        match stream.next().await {
            Some(Ok(Message::Binary(bytes))) => {
                match decode(&bytes).context("decode auth frame")? {
                    Frame::Auth {
                        version,
                        public_key,
                        signature,
                    } => {
                        if version != PROTOCOL_VERSION {
                            return Err(fail_handshake(
                                sink,
                                format!(
                                    "unsupported protocol version {version}; server speaks {PROTOCOL_VERSION}"
                                ),
                            )
                            .await);
                        }
                        if !harmony_crypto::verify(&public_key, nonce, &signature) {
                            return Err(fail_handshake(sink, "authentication failed").await);
                        }
                        break public_key;
                    }
                    _ => return Err(fail_handshake(sink, "authentication failed").await),
                }
            }
            Some(Ok(_)) => continue, // ignore ping/pong/text mid-handshake
            Some(Err(_)) | None => return Err(anyhow!("connection closed during handshake")),
        }
    };

    // ---- IdentityChain: the device presents its authorization history ----
    let chain = loop {
        match stream.next().await {
            Some(Ok(Message::Binary(bytes))) => {
                match decode(&bytes).context("decode identity chain frame")? {
                    Frame::IdentityChain { events } => break events,
                    _ => {
                        return Err(
                            fail_handshake(sink, "expected an identity chain after auth").await,
                        )
                    }
                }
            }
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return Err(anyhow!("connection closed during handshake")),
        }
    };

    // ---- fold the chain and resolve the user (key-server silo) ----
    // A validation failure is reported like the other handshake failures (a
    // correlated Error frame), not just a closed socket.
    let (user_id, identity) =
        match crate::keyserver::authenticate_device(state.db.pool(), &public_key, &chain).await {
            Ok(resolved) => resolved,
            Err(e) => return Err(fail_handshake(sink, format!("identity rejected: {e}")).await),
        };
    Ok((user_id, public_key, identity))
}

/// Send a connection-level handshake error and build the matching `Err`. The
/// send is best-effort: if the socket is already dead there is nothing to tell.
async fn fail_handshake(sink: &mut Sink, message: impl Into<String>) -> anyhow::Error {
    let message = message.into();
    let _ = sink
        .send(bin(&Frame::Error {
            request_id: None,
            message: message.clone(),
        }))
        .await;
    anyhow!(message)
}

/// Serve one client RPC. A failed RPC is rejected with an `Error` correlated by
/// its request id rather than dropping the connection; `Send` also fans the new
/// message out to subscribers on success.
async fn dispatch(
    frame: Frame,
    user_id: UserId,
    permissions: Permissions,
    sink: &mut Sink,
    state: &AppState,
) -> Result<()> {
    match frame {
        // ---- channel management ----
        Frame::ListChannels { request_id } => match state.db.list_channels().await {
            Ok(channels) => {
                sink.send(bin(&Frame::ChannelsOk {
                    request_id,
                    channels,
                }))
                .await?;
            }
            Err(e) => reject(sink, request_id, e).await?,
        },
        Frame::CreateChannel {
            request_id,
            kind,
            name,
        } => {
            if !allows(permissions, perms::MANAGE_CHANNELS) {
                reject(sink, request_id, "missing permission to create channels").await?;
                return Ok(());
            }
            let created = state.db.create_channel(&kind, &name).await;
            match created {
                Ok(id) => {
                    // Report the created channel back to the requester. Other
                    // users see it on their next ListChannels; a NewChannel
                    // broadcast for real-time propagation lands with
                    // roles/membership.
                    let channel = ChannelInfo {
                        id,
                        kind,
                        name: Some(name),
                    };
                    sink.send(bin(&Frame::ChannelCreated {
                        request_id,
                        channel,
                    }))
                    .await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }

        Frame::Send {
            request_id,
            channel_id,
            content,
        } => {
            if !allows(permissions, perms::SEND_MESSAGES) {
                reject(sink, request_id, "missing permission to send messages").await?;
                return Ok(());
            }
            // A failed send is rejected, not fatal: the client keeps its pending
            // message and shows the reason (DESIGN.md -> true state).
            match state.db.create_message(channel_id, user_id, &content).await {
                Ok(message) => {
                    sink.send(bin(&Frame::SendOk {
                        request_id,
                        message_id: message.id,
                        position_seq: message.position_seq,
                        revision_seq: message.revision_seq,
                    }))
                    .await?;
                    // Fan out to every subscriber. The sender's own connection
                    // receives it too and dedupes by message id (it already has
                    // the SendOk ack).
                    let _ = state.events.send(Event::NewMessage(Box::new(message)));
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::History {
            request_id,
            channel_id,
            before_position,
            limit,
        } => {
            match state
                .db
                .get_history(channel_id, before_position, limit)
                .await
            {
                Ok(messages) => {
                    sink.send(bin(&Frame::HistoryOk {
                        request_id,
                        messages,
                    }))
                    .await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::GapFill {
            request_id,
            channel_id,
            after_revision,
        } => match state.db.get_gapfill(channel_id, after_revision).await {
            Ok((changes, latest_revision)) => {
                sink.send(bin(&Frame::GapFillOk {
                    request_id,
                    changes,
                    latest_revision,
                }))
                .await?;
            }
            Err(e) => reject(sink, request_id, e).await?,
        },
        Frame::ReportRead {
            request_id,
            channel_id,
            position_seq,
        } => {
            match state
                .db
                .update_last_read(user_id, channel_id, position_seq)
                .await
            {
                Ok(()) => {
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::Signal {
            channel_id,
            target,
            payload,
        } => {
            // Relay to the target's current connection. The server stamps
            // `from` with the sender's authenticated id; the client cannot
            // spoof it. Signaling is fire-and-forget: if the target is not
            // connected (or the channel is full), the signal is dropped.
            let delivered = state.signals.send(
                target,
                Frame::SignalFrom {
                    from: user_id,
                    channel_id,
                    payload,
                },
            );
            if !delivered {
                tracing::debug!(target_user = target, "signal dropped: target not connected");
            }
        }
        Frame::VoiceJoin { channel_id, .. } => {
            // Speak/membership gating is a stub until M5: any connected user may
            // join. The membership broadcast — not a response — is what confirms
            // the join, so a client renders the member only when this arrives.
            if state.voice.join(channel_id, user_id) {
                let _ = state.events.send(Event::VoiceMemberJoined {
                    user_id,
                    channel_id,
                });
            }
        }
        Frame::VoiceLeave { channel_id, .. } => {
            if state.voice.leave(channel_id, user_id) {
                let _ = state.events.send(Event::VoiceMemberLeft {
                    user_id,
                    channel_id,
                });
            }
        }
        Frame::VoiceMembers {
            request_id,
            channel_id,
        } => {
            let members = state.voice.members(channel_id);
            sink.send(bin(&Frame::VoiceMembersOk {
                request_id,
                members,
            }))
            .await?;
        }
        other => {
            sink.send(bin(&Frame::Error {
                request_id: None,
                message: format!("unsupported frame: {other:?}"),
            }))
            .await?;
        }
    }
    Ok(())
}

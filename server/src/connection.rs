//! Per-connection protocol handling: the auth handshake, then the read/dispatch
//! loop that serves RPCs and forwards broadcast events.

use anyhow::{anyhow, Context, Result};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

use harmony_protocol::{decode, encode, Event, Frame, UserId};

use crate::{AppState, Signals};

type Ws = WebSocketStream<TcpStream>;
type Sink = SplitSink<Ws, Message>;
type Stream = SplitStream<Ws>;

/// Wrap a frame as a binary WebSocket message (the envelope is `Bytes` on the
/// tungstenite side).
fn bin(frame: &Frame) -> Message {
    Message::Binary(encode(frame).into())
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

    let (user_id, public_key) = handshake(&mut stream, &mut sink, &nonce, &state).await?;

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
    sink.send(bin(&Frame::AuthOk {
        user_id,
        public_key,
    }))
    .await?;

    // ---- message loop ----
    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let frame = decode(&bytes).context("decode client frame")?;
                        dispatch(frame, user_id, &mut sink, &state).await?;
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

/// Wait for a valid `Auth` frame. Returns the authenticated user id and public
/// key; on an invalid frame an error is sent and an `Err` returned.
async fn handshake(
    stream: &mut Stream,
    sink: &mut Sink,
    nonce: &[u8],
    state: &AppState,
) -> Result<(UserId, Vec<u8>)> {
    loop {
        return match stream.next().await {
            Some(Ok(Message::Binary(bytes))) => {
                match decode(&bytes).context("decode auth frame")? {
                    Frame::Auth {
                        public_key,
                        signature,
                    } if harmony_crypto::verify(&public_key, nonce, &signature) => {
                        let user_id = state.db.authenticate_device(&public_key).await?;
                        Ok((user_id, public_key))
                    }
                    _ => {
                        sink.send(bin(&Frame::Error {
                            request_id: None,
                            message: "authentication failed".into(),
                        }))
                        .await?;
                        Err(anyhow!("authentication failed"))
                    }
                }
            }
            Some(Ok(_)) => continue, // ignore ping/pong/text mid-handshake
            Some(Err(_)) | None => Err(anyhow!("connection closed during handshake")),
        };
    }
}

/// Serve one client RPC. `Send` also fans the new message out to subscribers.
async fn dispatch(frame: Frame, user_id: UserId, sink: &mut Sink, state: &AppState) -> Result<()> {
    match frame {
        Frame::Send {
            request_id,
            channel_id,
            content,
        } => {
            let message = state
                .db
                .create_message(channel_id, user_id, &content)
                .await?;
            sink.send(bin(&Frame::SendOk {
                request_id,
                message_id: message.id,
                position_seq: message.position_seq,
                revision_seq: message.revision_seq,
            }))
            .await?;
            // Fan out to every subscriber. The sender's own connection receives
            // it too and dedupes by message id (it already has the SendOk ack).
            let _ = state.events.send(Event::NewMessage(Box::new(message)));
        }
        Frame::History {
            request_id,
            channel_id,
            before_position,
            limit,
        } => {
            let messages = state
                .db
                .get_history(channel_id, before_position, limit)
                .await?;
            sink.send(bin(&Frame::HistoryOk {
                request_id,
                messages,
            }))
            .await?;
        }
        Frame::GapFill {
            request_id,
            channel_id,
            after_revision,
        } => {
            let (changes, latest_revision) =
                state.db.get_gapfill(channel_id, after_revision).await?;
            sink.send(bin(&Frame::GapFillOk {
                request_id,
                changes,
                latest_revision,
            }))
            .await?;
        }
        Frame::ReportRead {
            request_id,
            channel_id,
            position_seq,
        } => {
            state
                .db
                .update_last_read(user_id, channel_id, position_seq)
                .await?;
            sink.send(bin(&Frame::Ack { request_id })).await?;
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

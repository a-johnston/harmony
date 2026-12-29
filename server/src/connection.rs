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

use harmony_permissions::{allows, can_edit_role, perms, Permissions};
use harmony_protocol::{
    decode, encode, ChannelInfo, ChannelKind, Event, Frame, IdentityEvent, RequestId, RoleId,
    UserId, PROTOCOL_VERSION,
};

use crate::{db::AccountStatus, AppState, DmRouter, Signals, VoiceChannels};

type Ws = WebSocketStream<TcpStream>;
type Sink = SplitSink<Ws, Message>;
type Stream = SplitStream<Ws>;

/// Wrap a frame as a binary WebSocket message (the envelope is `Bytes` on the
/// tungstenite side).
fn bin(frame: &Frame) -> Message {
    Message::Binary(encode(frame).into())
}

/// Per-connection send rate limit (M5): at most [`RATE_LIMIT_MAX`] sends per
/// [`RATE_LIMIT_WINDOW`]. Deliberately per-connection rather than per-user: a
/// spammer who reconnects pays a fresh ML-DSA handshake every time, which is
/// the natural cross-connection throttle.
const RATE_LIMIT_MAX: u32 = 5;
const RATE_LIMIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

struct RateLimiter {
    window_start: std::time::Instant,
    count: u32,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            window_start: std::time::Instant::now(),
            count: 0,
        }
    }

    /// Consume one send slot; false if the window is exhausted.
    fn allow(&mut self) -> bool {
        if self.window_start.elapsed() >= RATE_LIMIT_WINDOW {
            self.window_start = std::time::Instant::now();
            self.count = 0;
        }
        if self.count >= RATE_LIMIT_MAX {
            false
        } else {
            self.count += 1;
            true
        }
    }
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

/// Generate an invite code: 16 random bytes, hex-encoded (32 chars).
fn generate_invite_code() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS RNG unavailable");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The request id a client frame can be correlated with, if any. Every
/// client->server RPC except `Signal` (fire-and-forget) carries one.
fn correlatable_id(frame: &Frame) -> Option<RequestId> {
    match frame {
        Frame::ListChannels { request_id, .. }
        | Frame::CreateChannel { request_id, .. }
        | Frame::Send { request_id, .. }
        | Frame::History { request_id, .. }
        | Frame::GapFill { request_id, .. }
        | Frame::ReportRead { request_id, .. }
        | Frame::ListRoles { request_id, .. }
        | Frame::GrantRole { request_id, .. }
        | Frame::RevokeRole { request_id, .. }
        | Frame::CreateInvite { request_id, .. }
        | Frame::ListInvites { request_id, .. }
        | Frame::RevokeInvite { request_id, .. }
        | Frame::ListPendingUsers { request_id, .. }
        | Frame::ApproveUser { request_id, .. }
        | Frame::RejectUser { request_id, .. }
        | Frame::SetWaitingRoom { request_id, .. }
        | Frame::RedeemInvite { request_id, .. }
        | Frame::DeleteMessage { request_id, .. }
        | Frame::KickUser { request_id, .. }
        | Frame::BanUser { request_id, .. }
        | Frame::UnbanUser { request_id, .. }
        | Frame::ListBans { request_id, .. }
        | Frame::MuteUser { request_id, .. }
        | Frame::UnmuteUser { request_id, .. }
        | Frame::ReportUser { request_id, .. }
        | Frame::ListAuditEvents { request_id, .. }
        | Frame::VoiceJoin { request_id, .. }
        | Frame::VoiceLeave { request_id, .. }
        | Frame::VoiceMembers { request_id, .. }
        | Frame::PublishDmKey { request_id, .. }
        | Frame::FetchDmKey { request_id, .. }
        | Frame::OpenDm { request_id, .. }
        | Frame::SetHandle { request_id, .. } => Some(*request_id),
        // Fire-and-forget or server->client: nothing to correlate with.
        Frame::Signal { .. } => None,
        _ => None,
    }
}

/// Shared `GrantRole` / `RevokeRole` handling: the MANAGE_ROLES check, the
/// edit-below-highest rule, and existence checks. `grant` picks the direction.
#[allow(clippy::too_many_arguments)]
async fn grant_or_revoke(
    sink: &mut Sink,
    request_id: RequestId,
    actor: UserId,
    target: UserId,
    role_id: RoleId,
    grant: bool,
    permissions: Permissions,
    state: &AppState,
) -> Result<()> {
    if !allows(permissions, perms::MANAGE_ROLES) {
        reject(sink, request_id, "missing permission to manage roles").await?;
        return Ok(());
    }
    // Edit-below-highest (DESIGN.md -> Administration): only roles strictly
    // below the actor's highest position — which excludes the admin role
    // itself, so neither an admin nor a moderator can touch it here.
    let highest = state.db.highest_position(actor).await?;
    let target_position = match state.db.role_position(role_id).await? {
        Some(position) => position,
        None => {
            reject(sink, request_id, "no such role").await?;
            return Ok(());
        }
    };
    if !can_edit_role(highest, target_position) {
        reject(
            sink,
            request_id,
            "cannot modify a role at or above your own",
        )
        .await?;
        return Ok(());
    }
    if !state.db.user_exists(target).await? {
        reject(sink, request_id, "no such user").await?;
        return Ok(());
    }
    let result = if grant {
        state.db.grant_role(target, role_id).await
    } else {
        state.db.revoke_role(target, role_id).await
    };
    match result {
        Ok(()) => {
            sink.send(bin(&Frame::Ack { request_id })).await?;
            // Audit (best-effort): the action already happened.
            let _ = state
                .db
                .record_event(
                    if grant {
                        "role.granted"
                    } else {
                        "role.revoked"
                    },
                    Some(actor),
                    Some(target),
                    &format!("role {role_id}"),
                )
                .await;
        }
        Err(e) => reject(sink, request_id, e).await?,
    }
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

/// Removes the connection's slot from the [`DmRouter`] when it goes out of
/// scope, so a disconnect stops delivering dm frames to it. Runs on every exit
/// path (normal close, error, or a superseded connection), like
/// [`SignalRegistration`].
struct DmRegistration<'a> {
    dm_router: &'a DmRouter,
    user_id: UserId,
    id: u64,
}

impl Drop for DmRegistration<'_> {
    fn drop(&mut self) {
        self.dm_router.unregister(self.user_id, self.id);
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
/// A display handle must be non-empty after trimming, at most 32 characters,
/// and free of control characters — enough to keep the wire clean without
/// prescribing a character set. Returns the trimmed handle, or `None`.
fn validate_handle(handle: &str) -> Option<&str> {
    let trimmed = handle.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 32 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed)
}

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
    // A banned user is refused at the handshake (M5): before AuthOk goes out,
    // so the socket never becomes usable.
    if state.db.is_banned(user_id).await? {
        return Err(fail_handshake(&mut sink, "you are banned from this server").await);
    }
    // The user's effective permissions for this connection (union across their
    // roles). Loaded once; a role change takes effect on the next connect.
    let permissions = state.db.permissions_for(user_id).await?;
    // Waiting room (M5): a pending or rejected user gets an empty sync
    // summary; the per-frame gate in `dispatch` handles the rest.
    let status = state.db.account_status(user_id).await?;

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
    // Targeted dm delivery: dm message events and dm discovery for this user
    // arrive on `dm_rx` (see `DmRouter`). The device key tags the slot so an
    // un-pair can revoke exactly this device's connections.
    let (dm_id, mut dm_rx) = state.dm_router.register(user_id, public_key.clone());
    let _dm_registration = DmRegistration {
        dm_router: &state.dm_router,
        user_id,
        id: dm_id,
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
    let summaries = if status == AccountStatus::Active {
        state.db.channel_summaries(user_id).await?
    } else {
        Vec::new()
    };
    sink.send(bin(&Frame::SyncSummary {
        channels: summaries,
    }))
    .await?;
    // Display handles (phase 4): every user's handle on this server, so clients
    // can render names. Sent unconditionally — empty for pending/rejected users,
    // like the summaries — so the handshake frame shape stays fixed.
    let handles = if status == AccountStatus::Active {
        state.db.all_handles().await?
    } else {
        Vec::new()
    };
    sink.send(bin(&Frame::HandlesReceived { handles })).await?;
    // The deployment's TURN relay, so hard-NAT peers can relay media. The
    // credential is minted per connection (short-lived); sent only when
    // configured, otherwise clients stay on STUN.
    if let Some(provider) = &state.turn_provider {
        let servers = provider.ice_servers();
        if !servers.is_empty() {
            sink.send(bin(&Frame::TurnServers { servers })).await?;
        }
    }

    // ---- message loop ----
    let mut rate = RateLimiter::new();
    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let frame = decode(&bytes).context("decode client frame")?;
                        dispatch(frame, user_id, permissions, &mut rate, &mut sink, &state)
                            .await?;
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
                    // The registry dropped this connection's slot: the user
                    // was kicked (see `Signals::disconnect`). Yield the socket
                    // rather than spinning on a closed channel.
                    None => break,
                }
            }
            dm = dm_rx.recv() => {
                match dm {
                    Some(frame) => {
                        sink.send(bin(&frame)).await?;
                    }
                    // The router dropped this connection's slot: the connection
                    // is tearing down. Yield the socket rather than spinning on
                    // a closed channel.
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
    let mut presented = loop {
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

    // ---- resolve the presented identity, negotiating an unknown one ----
    // A known identity resolves straight through. An unknown one is *not*
    // created implicitly: the server reports it, and the client either
    // registers the presented identity, discovers which of its other identities
    // the server already knows, or re-presents a different chain. A validation
    // failure is reported like the other handshake failures (a correlated Error
    // frame), not just a closed socket.
    loop {
        let resolution = match crate::keyserver::resolve_identity(
            state.db.pool(),
            &public_key,
            &presented,
        )
        .await
        {
            Ok(resolved) => resolved,
            Err(e) => return Err(fail_handshake(sink, format!("identity rejected: {e}")).await),
        };
        match resolution {
            crate::keyserver::Resolution::Known(user_id, identity) => {
                return Ok((user_id, public_key, identity));
            }
            crate::keyserver::Resolution::Unknown => {
                sink.send(bin(&Frame::IdentityUnknown)).await?;
                // The client decides: discover, register, re-present, or leave.
                loop {
                    let frame = next_negotiation_frame(stream).await?;
                    match frame {
                        Frame::DiscoverIdentities { claims } => {
                            let known = match crate::keyserver::discover(
                                state.db.pool(),
                                &public_key,
                                &claims,
                            )
                            .await
                            {
                                Ok(known) => known,
                                Err(e) => {
                                    return Err(fail_handshake(
                                        sink,
                                        format!("identity rejected: {e}"),
                                    )
                                    .await)
                                }
                            };
                            sink.send(bin(&Frame::DiscoveryResult { known })).await?;
                        }
                        Frame::RegisterIdentity => {
                            let (user_id, identity) = match crate::keyserver::register_identity(
                                state.db.pool(),
                                &public_key,
                                &presented,
                            )
                            .await
                            {
                                Ok(resolved) => resolved,
                                Err(e) => {
                                    return Err(fail_handshake(
                                        sink,
                                        format!("identity rejected: {e}"),
                                    )
                                    .await)
                                }
                            };
                            return Ok((user_id, public_key, identity));
                        }
                        Frame::IdentityChain { events } => {
                            presented = events;
                            break; // re-resolve the new chain in the outer loop
                        }
                        other => {
                            return Err(fail_handshake(
                                sink,
                                format!("unexpected frame during identity negotiation: {other:?}"),
                            )
                            .await)
                        }
                    }
                }
            }
        }
    }
}

/// Read the next frame during the identity negotiation, skipping ping/pong/text.
/// A closed stream ends the negotiation — the client may have walked away from
/// the prompt.
async fn next_negotiation_frame(stream: &mut Stream) -> Result<Frame> {
    loop {
        match stream.next().await {
            Some(Ok(Message::Binary(bytes))) => {
                return decode(&bytes).context("decode negotiation frame");
            }
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => {
                return Err(anyhow!("connection closed during identity negotiation"))
            }
        }
    }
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

/// Shared guards for the moderation RPCs (kick/ban/mute): the actor holds
/// MODERATE, the target exists, the target is not the actor themself, and the
/// target does not hold ADMIN (the single admin cannot be moderated). Returns
/// `Ok(true)` when the action may proceed.
async fn moderation_guard(
    sink: &mut Sink,
    request_id: RequestId,
    actor: UserId,
    target: UserId,
    permissions: Permissions,
    state: &AppState,
) -> Result<bool> {
    if !allows(permissions, perms::MODERATE) {
        reject(sink, request_id, "missing permission to moderate users").await?;
        return Ok(false);
    }
    if target == actor {
        reject(sink, request_id, "you cannot moderate yourself").await?;
        return Ok(false);
    }
    if !state.db.user_exists(target).await? {
        reject(sink, request_id, "no such user").await?;
        return Ok(false);
    }
    if state.db.permissions_for(target).await?.has(perms::ADMIN) {
        reject(sink, request_id, "the admin cannot be moderated").await?;
        return Ok(false);
    }
    Ok(true)
}

/// Serve one client RPC. A failed RPC is rejected with an `Error` correlated by
/// its request id rather than dropping the connection; `Send` also fans the new
/// message out to subscribers on success.
async fn dispatch(
    frame: Frame,
    user_id: UserId,
    permissions: Permissions,
    rate: &mut RateLimiter,
    sink: &mut Sink,
    state: &AppState,
) -> Result<()> {
    // Waiting room (M5): everyone but an approved user is turned away — the
    // one exception is `RedeemInvite`, the way out of the waiting room. The
    // status is re-checked per frame (not cached at connect) so an approval
    // that lands mid-connection takes effect on the user's next frame.
    if !matches!(frame, Frame::RedeemInvite { .. }) {
        let status = state.db.account_status(user_id).await?;
        if status != AccountStatus::Active {
            let message = match status {
                AccountStatus::Pending => "account is awaiting approval",
                AccountStatus::Rejected => "account was not approved",
                AccountStatus::Active => unreachable!("checked above"),
            };
            match correlatable_id(&frame) {
                Some(request_id) => reject(sink, request_id, message).await?,
                None => {
                    sink.send(bin(&Frame::Error {
                        request_id: None,
                        message: message.to_string(),
                    }))
                    .await?;
                }
            }
            return Ok(());
        }
    }
    match frame {
        // ---- channel management ----
        Frame::ListChannels { request_id } => match state.db.list_channels(user_id).await {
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
                    let detail = format!("{kind} '{name}'");
                    let channel = ChannelInfo {
                        id,
                        kind: ChannelKind::from_stored(&kind),
                        name: Some(name),
                        peer: None,
                    };
                    sink.send(bin(&Frame::ChannelCreated {
                        request_id,
                        channel,
                    }))
                    .await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("channel.created", Some(user_id), Some(id), &detail)
                        .await;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }

        // ---- profile ----
        Frame::SetHandle { request_id, handle } => {
            let Some(handle) = validate_handle(&handle) else {
                reject(
                    sink,
                    request_id,
                    "handle must be 1-32 characters without control characters",
                )
                .await?;
                return Ok(());
            };
            match state.db.set_handle(user_id, handle).await {
                Ok(()) => {
                    // Broadcast so every connected client re-renders names;
                    // the requester learns of it through the same broadcast.
                    let _ = state.events.send(Event::HandleChanged {
                        user_id,
                        handle: handle.to_string(),
                    });
                    sink.send(bin(&Frame::Ack { request_id })).await?;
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
            // A dm channel is participants-only (M6); text/voice are open.
            if !state.db.can_access_channel(user_id, channel_id).await? {
                reject(sink, request_id, "not a member of this channel").await?;
                return Ok(());
            }
            // A muted user's sends are refused (M5). Checked per frame, so
            // lifting a mute takes effect at once.
            if state.db.is_muted(user_id).await? {
                reject(sink, request_id, "you are muted").await?;
                return Ok(());
            }
            // Rate limit (M5): excess sends in the window are thrown.
            if !rate.allow() {
                reject(sink, request_id, "you are sending too quickly").await?;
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
                    // Route the new message. A dm goes only to its two
                    // participants — the global broadcast would leak dm metadata
                    // to every subscriber; anything else fans out to all. The
                    // sender is a participant and receives it too, deduping by
                    // message id (it already has the SendOk ack).
                    let message_id = message.id;
                    match state.db.dm_participants(channel_id).await? {
                        Some((a, b)) => {
                            let event = Frame::Event(Event::NewMessage(Box::new(message)));
                            state.dm_router.send(a, event.clone());
                            if b != a {
                                state.dm_router.send(b, event);
                            }
                        }
                        None => {
                            let _ = state.events.send(Event::NewMessage(Box::new(message)));
                        }
                    }
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event(
                            "message.sent",
                            Some(user_id),
                            Some(message_id),
                            &format!("channel {channel_id}"),
                        )
                        .await;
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
            if !state.db.can_access_channel(user_id, channel_id).await? {
                reject(sink, request_id, "not a member of this channel").await?;
                return Ok(());
            }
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
        } => {
            if !state.db.can_access_channel(user_id, channel_id).await? {
                reject(sink, request_id, "not a member of this channel").await?;
                return Ok(());
            }
            match state.db.get_gapfill(channel_id, after_revision).await {
                Ok((changes, latest_revision)) => {
                    sink.send(bin(&Frame::GapFillOk {
                        request_id,
                        changes,
                        latest_revision,
                    }))
                    .await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::ReportRead {
            request_id,
            channel_id,
            position_seq,
        } => {
            if !state.db.can_access_channel(user_id, channel_id).await? {
                reject(sink, request_id, "not a member of this channel").await?;
                return Ok(());
            }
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
        // ---- administration (M5) ----
        Frame::ListRoles { request_id } => match state.db.list_roles().await {
            Ok(roles) => {
                sink.send(bin(&Frame::RolesOk { request_id, roles }))
                    .await?;
            }
            Err(e) => reject(sink, request_id, e).await?,
        },
        Frame::GrantRole {
            request_id,
            user_id: target,
            role_id,
        } => {
            grant_or_revoke(
                sink,
                request_id,
                user_id,
                target,
                role_id,
                true,
                permissions,
                state,
            )
            .await?;
        }
        Frame::RevokeRole {
            request_id,
            user_id: target,
            role_id,
        } => {
            grant_or_revoke(
                sink,
                request_id,
                user_id,
                target,
                role_id,
                false,
                permissions,
                state,
            )
            .await?;
        }
        Frame::CreateInvite {
            request_id,
            max_uses,
            ttl_ms,
        } => {
            if !allows(permissions, perms::CREATE_INVITES) {
                reject(sink, request_id, "missing permission to create invites").await?;
                return Ok(());
            }
            match state
                .db
                .create_invite(user_id, &generate_invite_code(), max_uses, ttl_ms)
                .await
            {
                Ok(invite) => {
                    let detail = invite.code.clone();
                    sink.send(bin(&Frame::InviteCreated { request_id, invite }))
                        .await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("invite.created", Some(user_id), None, &detail)
                        .await;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::ListInvites { request_id } => {
            if !allows(permissions, perms::CREATE_INVITES) {
                reject(sink, request_id, "missing permission to list invites").await?;
                return Ok(());
            }
            match state.db.list_invites().await {
                Ok(invites) => {
                    sink.send(bin(&Frame::InvitesOk {
                        request_id,
                        invites,
                    }))
                    .await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::RevokeInvite { request_id, code } => {
            if !allows(permissions, perms::CREATE_INVITES) {
                reject(sink, request_id, "missing permission to revoke invites").await?;
                return Ok(());
            }
            // Only the creator — or an admin — may revoke a code.
            match state.db.invite_creator(&code).await {
                Ok(Some(creator)) if creator == user_id || allows(permissions, perms::ADMIN) => {
                    match state.db.revoke_invite(&code).await {
                        Ok(true) => {
                            sink.send(bin(&Frame::Ack { request_id })).await?;
                            // Audit (best-effort): the action already happened.
                            let _ = state
                                .db
                                .record_event("invite.revoked", Some(user_id), None, &code)
                                .await;
                        }
                        Ok(false) => reject(sink, request_id, "no such invite").await?,
                        Err(e) => reject(sink, request_id, e).await?,
                    }
                }
                Ok(Some(_)) => reject(sink, request_id, "you did not create this invite").await?,
                Ok(None) => reject(sink, request_id, "no such invite").await?,
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::RedeemInvite { request_id, code } => {
            // A rejected account cannot redeem its way back in; a pending one
            // can — which is exactly the way out of the waiting room.
            if state.db.account_status(user_id).await? == AccountStatus::Rejected {
                reject(sink, request_id, "account was not approved").await?;
                return Ok(());
            }
            match state.db.redeem_invite(&code).await {
                Ok(()) => {
                    // A valid code lifts a pending user into the server.
                    if state.db.account_status(user_id).await? == AccountStatus::Pending {
                        state.db.approve_user(user_id).await?;
                    }
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("invite.redeemed", Some(user_id), None, &code)
                        .await;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::ListPendingUsers { request_id } => {
            if !allows(permissions, perms::ADMIN) {
                reject(sink, request_id, "missing permission to view pending users").await?;
                return Ok(());
            }
            match state.db.list_pending_users().await {
                Ok(users) => {
                    sink.send(bin(&Frame::PendingUsersOk { request_id, users }))
                        .await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::ApproveUser {
            request_id,
            user_id: target,
        } => {
            if !allows(permissions, perms::ADMIN) {
                reject(sink, request_id, "missing permission to approve users").await?;
                return Ok(());
            }
            match state.db.approve_user(target).await {
                Ok(true) => {
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("user.approved", Some(user_id), Some(target), "")
                        .await;
                }
                Ok(false) => reject(sink, request_id, "user is not awaiting approval").await?,
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::RejectUser {
            request_id,
            user_id: target,
        } => {
            if !allows(permissions, perms::ADMIN) {
                reject(sink, request_id, "missing permission to reject users").await?;
                return Ok(());
            }
            match state.db.reject_user(target).await {
                Ok(true) => {
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("user.rejected", Some(user_id), Some(target), "")
                        .await;
                }
                Ok(false) => reject(sink, request_id, "user is not awaiting approval").await?,
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::SetWaitingRoom {
            request_id,
            enabled,
        } => {
            if !allows(permissions, perms::ADMIN) {
                reject(
                    sink,
                    request_id,
                    "missing permission to toggle the waiting room",
                )
                .await?;
                return Ok(());
            }
            match state.db.set_waiting_room(enabled).await {
                Ok(()) => {
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event(
                            "waiting_room.set",
                            Some(user_id),
                            None,
                            if enabled { "on" } else { "off" },
                        )
                        .await;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        // ---- moderation (M5) ----
        Frame::DeleteMessage {
            request_id,
            message_id,
        } => {
            // The author may delete their own message; MODERATE may delete
            // anyone's (DESIGN.md -> moderation controls).
            match state.db.get_message(message_id).await {
                Ok(Some(message)) => {
                    if message.author != user_id && !allows(permissions, perms::MODERATE) {
                        reject(
                            sink,
                            request_id,
                            "missing permission to delete this message",
                        )
                        .await?;
                        return Ok(());
                    }
                    match state.db.delete_message(message_id).await {
                        Ok(deleted) => {
                            sink.send(bin(&Frame::Ack { request_id })).await?;
                            // True state: the tombstone reaches the channel's
                            // audience (gap-fill replays it for clients that
                            // were away). A dm tombstone goes only to its two
                            // participants; anything else to every subscriber.
                            let channel_id = deleted.channel_id;
                            match state.db.dm_participants(channel_id).await? {
                                Some((a, b)) => {
                                    let event = Frame::Event(Event::Deleted {
                                        message_id: deleted.id,
                                        position_seq: deleted.position_seq,
                                        revision_seq: deleted.revision_seq,
                                    });
                                    state.dm_router.send(a, event.clone());
                                    if b != a {
                                        state.dm_router.send(b, event);
                                    }
                                }
                                None => {
                                    let _ = state.events.send(Event::Deleted {
                                        message_id: deleted.id,
                                        position_seq: deleted.position_seq,
                                        revision_seq: deleted.revision_seq,
                                    });
                                }
                            }
                            // Audit (best-effort): the action already happened.
                            let _ = state
                                .db
                                .record_event(
                                    "message.deleted",
                                    Some(user_id),
                                    Some(message_id),
                                    &format!(
                                        "message {} by user {} in channel {}",
                                        deleted.id, deleted.author, deleted.channel_id
                                    ),
                                )
                                .await;
                        }
                        Err(e) => reject(sink, request_id, e).await?,
                    }
                }
                Ok(None) => reject(sink, request_id, "message not found").await?,
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::KickUser {
            request_id,
            user_id: target,
        } => {
            if !moderation_guard(sink, request_id, user_id, target, permissions, state).await? {
                return Ok(());
            }
            // True state: tell the target why, then drop their connection slot
            // — the connection loop exits on a dropped slot and the socket
            // closes. A kick is not a ban: the user may reconnect.
            let _ = state.signals.send(
                target,
                Frame::Error {
                    request_id: None,
                    message: "you have been kicked from this server".to_string(),
                },
            );
            state.signals.disconnect(target);
            sink.send(bin(&Frame::Ack { request_id })).await?;
            // Audit (best-effort): the action already happened.
            let _ = state
                .db
                .record_event("user.kicked", Some(user_id), Some(target), "")
                .await;
        }
        Frame::BanUser {
            request_id,
            user_id: target,
            reason,
        } => {
            if !moderation_guard(sink, request_id, user_id, target, permissions, state).await? {
                return Ok(());
            }
            match state.db.ban_user(target, user_id, &reason).await {
                Ok(()) => {
                    // A ban implies a kick: the live connection drops now, and
                    // the handshake refuses the user until the ban is lifted.
                    let _ = state.signals.send(
                        target,
                        Frame::Error {
                            request_id: None,
                            message: "you have been banned from this server".to_string(),
                        },
                    );
                    state.signals.disconnect(target);
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("user.banned", Some(user_id), Some(target), &reason)
                        .await;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::UnbanUser {
            request_id,
            user_id: target,
        } => {
            if !allows(permissions, perms::ADMIN) {
                reject(sink, request_id, "missing permission to unban users").await?;
                return Ok(());
            }
            match state.db.unban_user(target).await {
                Ok(true) => {
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("user.unbanned", Some(user_id), Some(target), "")
                        .await;
                }
                Ok(false) => reject(sink, request_id, "user is not banned").await?,
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::ListBans { request_id } => {
            if !allows(permissions, perms::ADMIN) {
                reject(sink, request_id, "missing permission to list bans").await?;
                return Ok(());
            }
            match state.db.list_bans().await {
                Ok(bans) => {
                    sink.send(bin(&Frame::BansOk { request_id, bans })).await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::MuteUser {
            request_id,
            user_id: target,
            duration_ms,
        } => {
            if !moderation_guard(sink, request_id, user_id, target, permissions, state).await? {
                return Ok(());
            }
            match state.db.mute_user(target, user_id, duration_ms).await {
                Ok(()) => {
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let detail = duration_ms
                        .map(|d| format!("{d}ms"))
                        .unwrap_or_else(|| "indefinite".to_string());
                    let _ = state
                        .db
                        .record_event("user.muted", Some(user_id), Some(target), &detail)
                        .await;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::UnmuteUser {
            request_id,
            user_id: target,
        } => {
            if !allows(permissions, perms::ADMIN) {
                reject(sink, request_id, "missing permission to unmute users").await?;
                return Ok(());
            }
            match state.db.unmute_user(target).await {
                Ok(true) => {
                    sink.send(bin(&Frame::Ack { request_id })).await?;
                    // Audit (best-effort): the action already happened.
                    let _ = state
                        .db
                        .record_event("user.unmuted", Some(user_id), Some(target), "")
                        .await;
                }
                Ok(false) => reject(sink, request_id, "user is not muted").await?,
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::ReportUser {
            request_id,
            user_id: target,
            reason,
        } => {
            if target == user_id {
                reject(sink, request_id, "you cannot report yourself").await?;
                return Ok(());
            }
            match state.db.user_exists(target).await {
                Ok(false) => {
                    reject(sink, request_id, "no such user").await?;
                    return Ok(());
                }
                Ok(true) => {}
                Err(e) => reject(sink, request_id, e).await?,
            }
            // A report is evidence, not enforcement: it lands in the audit log
            // for the moderation view (DESIGN.md -> user reporting).
            sink.send(bin(&Frame::Ack { request_id })).await?;
            let _ = state
                .db
                .record_event("user.reported", Some(user_id), Some(target), &reason)
                .await;
        }
        Frame::ListAuditEvents {
            request_id,
            before_id,
            limit,
        } => {
            if !allows(permissions, perms::MODERATE) {
                reject(sink, request_id, "missing permission to view the audit log").await?;
                return Ok(());
            }
            match state.db.list_events(before_id, limit).await {
                Ok(events) => {
                    sink.send(bin(&Frame::AuditEventsOk { request_id, events }))
                        .await?;
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::Signal {
            channel_id,
            target,
            payload,
        } => {
            // M5 gating: signaling is the speak mechanism — relaying media
            // requires SPEAK. Signaling is fire-and-forget (no request id to
            // correlate a rejection with), so a gated signal is dropped.
            if !allows(permissions, perms::SPEAK) {
                tracing::debug!(target_user = target, "signal dropped: sender lacks SPEAK");
                return Ok(());
            }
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
        Frame::VoiceJoin {
            request_id,
            channel_id,
        } => {
            // M5 gating: joining voice requires CONNECT, and a muted user is
            // silenced entirely — P2P media cannot be filtered per-peer, so the
            // join is the enforceable point of muting. The membership broadcast
            // (not a response) confirms the join; failures are Error{request_id}.
            if !allows(permissions, perms::CONNECT) {
                reject(sink, request_id, "missing permission to join voice").await?;
                return Ok(());
            }
            if state.db.is_muted(user_id).await? {
                reject(sink, request_id, "you are muted").await?;
                return Ok(());
            }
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
        Frame::PublishDmKey {
            request_id,
            public_key,
            signature,
        } => {
            // The key is bound to the authenticated connection's user, so a
            // user can only publish (or rotate) their own DM key. The server
            // stores it without verifying the signature — a trusted keyserver;
            // recipients verify it themselves.
            if let Err(e) = state
                .db
                .store_dm_key(user_id, &public_key, &signature)
                .await
            {
                reject(sink, request_id, e).await?;
                return Ok(());
            }
            sink.send(bin(&Frame::Ack { request_id })).await?;
        }
        Frame::FetchDmKey {
            request_id,
            user_id: target,
        } => match state.db.get_dm_key(target).await {
            Ok(Some((public_key, signature))) => {
                sink.send(bin(&Frame::DmKeyReceived {
                    request_id,
                    user_id: target,
                    public_key,
                    signature,
                }))
                .await?;
            }
            Ok(None) => {
                reject(sink, request_id, "no DM key published for that user").await?;
            }
            Err(e) => reject(sink, request_id, e).await?,
        },
        Frame::OpenDm { request_id, peer } => {
            // Opening a DM is a participant action, not channel management, so
            // it needs no special permission — the per-frame waiting-room gate
            // already limits it to active users.
            if peer == user_id {
                reject(sink, request_id, "cannot open a DM with yourself").await?;
                return Ok(());
            }
            match state.db.open_dm_channel(user_id, peer).await {
                Ok(channel_id) => {
                    sink.send(bin(&Frame::DmChannel {
                        request_id,
                        channel_id,
                    }))
                    .await?;
                    // Announce the channel to the peer so it surfaces live
                    // instead of on their next refresh. Targeted: broadcasting
                    // it would leak the dm's existence to everyone. The opener
                    // already has the DmChannel response above, so only the
                    // peer is notified; from their side `peer` is the opener.
                    state.dm_router.send(
                        peer,
                        Frame::Event(Event::DmChannelOpened {
                            channel_id,
                            peer: user_id,
                        }),
                    );
                }
                Err(e) => reject(sink, request_id, e).await?,
            }
        }
        Frame::IdentityEvent { request_id, event } => {
            // A device pushing an identity event — an un-pair (M9.5) — so the
            // revocation takes effect live instead of waiting for the unpaired
            // device's next reconnect. Only un-pairs are pushed; other identity
            // events still travel via the connect-time chain.
            let target = match &event {
                IdentityEvent::Unpair { target, .. } => target.clone(),
                _ => {
                    reject(sink, request_id, "only un-pair events can be pushed").await?;
                    return Ok(());
                }
            };
            // Validate + store the event against the user's history, dropping the
            // user link of any device the fold no longer authorizes.
            if let Err(e) = crate::keyserver::apply_event(state.db.pool(), user_id, &event).await {
                reject(sink, request_id, e).await?;
                return Ok(());
            }
            // Revoke the unpaired device's live connections now: dropping its dm
            // slots closes its connection loop, so it is disconnected immediately
            // rather than at its next reconnect. The pusher keeps its own.
            state.dm_router.remove_device(user_id, &target);
            sink.send(bin(&Frame::Ack { request_id })).await?;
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

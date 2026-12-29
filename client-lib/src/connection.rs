//! The connection session: the client side of the server's frame protocol as a
//! pure state machine.
//!
//! A [`Connection`] owns no socket. The front end moves frames: it feeds each
//! frame the server sends into [`Connection::handle`], and sends back whatever
//! [`ConnectionUpdate::outgoing`] returns. The state machine performs the auth
//! handshake — `Challenge` -> signed `Auth` + `IdentityChain` -> `AuthOk` +
//! `IdentityState` — and tracks the connection's lifecycle.
//!
//! Keeping it pure (no I/O, no async) means the whole handshake is testable
//! without a server, and the same code drives a desktop or a web transport.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use harmony_identity::DevicePublicKey;
use harmony_protocol::{
    Change, ChannelId, ChannelInfo, ChannelKind, ChannelSummary, Event, Frame, IdentityEvent,
    Message, MessageId, PositionSeq, RequestId, RevisionSeq, SignalPayload, TurnServer, UserHandle,
    UserId, PROTOCOL_VERSION,
};

use crate::device::Device;
use crate::dm::{dm_aad, dm_content_kind, DmContentKind, DmKeyAgreement};

/// The secret id for a channel's send key agreement. v1 establishes one
/// agreement per dm channel per direction, so a fixed id is unambiguous; a
/// ratchet would vary it to rotate keys.
const DM_SEND_SECRET_ID: u64 = 1;

/// Where the connection is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for the server's `Challenge`.
    AwaitingChallenge,
    /// `Auth` + `IdentityChain` sent; waiting for `AuthOk` + `IdentityState`.
    Handshaking,
    /// The server reported the presented identity unknown (`IdentityUnknown`);
    /// the client is negotiating — register, discover, or re-present a chain.
    IdentityUnknown,
    /// Handshake complete; the connection is usable.
    Connected,
    /// The handshake failed; the connection is done.
    Failed,
}

/// The folded identity the server confirmed during the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityInfo {
    /// The current root device.
    pub root: DevicePublicKey,
    /// The device keys the server associates with the user.
    pub authorized: Vec<DevicePublicKey>,
}

/// What a [`Connection`] produces in response to an incoming frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectionUpdate {
    /// Frames to send back to the server, in order.
    pub outgoing: Vec<Frame>,
    /// State changes for the front end.
    pub events: Vec<ConnectionEvent>,
}

/// A state change the front end reacts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionEvent {
    /// The handshake completed: the device is authenticated and the server has
    /// confirmed its identity.
    Connected {
        user_id: UserId,
        identity: IdentityInfo,
    },
    /// The server does not recognise the presented identity. The connection is
    /// negotiating: the front end should ask the user whether to register this
    /// identity, discover which of the device's other identities the server
    /// knows, or re-present a different chain.
    IdentityUnknown,
    /// The roots of the claimed identities the server knows — known users with
    /// a valid, un-revoked pairing of the device. Minimal by design: no chains,
    /// no state, no user ids.
    DiscoveryResult { known: Vec<DevicePublicKey> },
    /// The connection failed — the server rejected the handshake, or the peer
    /// spoke out of protocol.
    Failed { message: String },

    // --- RPC acknowledgements, correlated by request id ---
    /// A `Send` was accepted; the server assigned its position and revision.
    SendAcknowledged {
        request_id: RequestId,
        message_id: MessageId,
        position_seq: PositionSeq,
        revision_seq: RevisionSeq,
    },
    /// A `History` request returned a page of messages.
    HistoryReceived {
        request_id: RequestId,
        messages: Vec<Message>,
    },
    /// A `GapFill` request returned the changes since the client's cursor.
    GapFillReceived {
        request_id: RequestId,
        changes: Vec<Change>,
        latest_revision: RevisionSeq,
    },
    /// A `ReportRead` was accepted.
    ReadAcknowledged { request_id: RequestId },
    /// A `VoiceMembers` request returned the current members.
    VoiceMembersReceived {
        request_id: RequestId,
        members: Vec<UserId>,
    },
    /// An RPC failed; the request id identifies which one.
    RequestFailed {
        request_id: RequestId,
        message: String,
    },

    /// The channels the client can see, in response to `ListChannels`.
    ChannelsReceived {
        request_id: RequestId,
        channels: Vec<ChannelInfo>,
    },
    /// A channel was created, in response to `CreateChannel`.
    ChannelCreated {
        request_id: RequestId,
        channel: ChannelInfo,
    },

    // --- direct messages (M6) ---
    /// A user's published DM key, in response to `FetchDmKey`. The signature
    /// authenticates the key against the user's device key; verify it before
    /// trusting the key to encrypt a DM.
    DmKeyReceived {
        request_id: RequestId,
        user_id: UserId,
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
    /// The dm channel id for a peer, in response to `OpenDm`.
    DmChannelOpened {
        request_id: RequestId,
        channel_id: ChannelId,
    },

    // --- Server-pushed events ---
    /// A dm channel was opened (by this user or their peer) and routed only to
    /// the participants. The front end surfaces it live instead of waiting for
    /// a refresh; `peer` is the other participant.
    DmChannelDiscovered { channel_id: ChannelId, peer: UserId },
    /// A new message appeared in a channel the client follows.
    MessageReceived(Message),
    /// An existing message was edited.
    MessageEdited(Message),
    /// A message was deleted.
    MessageDeleted {
        message_id: MessageId,
        position_seq: PositionSeq,
        revision_seq: RevisionSeq,
    },
    /// A user joined a voice channel.
    VoiceMemberJoined {
        user_id: UserId,
        channel_id: ChannelId,
    },
    /// A user left a voice channel.
    VoiceMemberLeft {
        user_id: UserId,
        channel_id: ChannelId,
    },
    /// A WebRTC signal was relayed from another participant.
    SignalReceived {
        from: UserId,
        channel_id: ChannelId,
        payload: SignalPayload,
    },
    /// The reconnect sync summary: each channel's latest position and this
    /// user's last-read seq, so the client can show unread indicators.
    SyncSummaryReceived { channels: Vec<ChannelSummary> },
    /// The server's display-handle list, pushed right after the sync summary on
    /// connect: render names for these users; users not listed have none yet.
    HandlesReceived { handles: Vec<UserHandle> },
    /// The deployment's TURN relay servers, pushed on connect so hard-NAT peers
    /// can relay media. Absent when the deployment has no TURN configured.
    TurnServersReceived { servers: Vec<TurnServer> },
    /// A user set or changed their display handle.
    HandleChanged { user_id: UserId, handle: String },
}

/// The client side of the wire protocol, as a pure state machine.
///
/// Drive it by feeding [`Connection::handle`] each frame the server sends and
/// sending back the [`ConnectionUpdate::outgoing`] it returns. It performs the
/// auth handshake; request/response RPCs layer on once the handshake is in
/// place.
pub struct Connection<'d> {
    device: &'d Device,
    state: State,
    user_id: Option<UserId>,
    identity: Option<IdentityInfo>,
    next_request_id: RequestId,
    pending: HashSet<RequestId>,
    /// dm channels this connection has opened or resumed via `OpenDm`; their
    /// messages are decrypted rather than passed through as ciphertext.
    dm_channels: HashSet<ChannelId>,
    /// Received dm key agreements by channel, recovered from key-agreement
    /// envelopes so the channel's incoming messages can be opened.
    dm_recv_agreements: HashMap<ChannelId, DmKeyAgreement>,
    /// Send dm key agreements by channel, established on the first send so the
    /// one-time key agreement is emitted once and later messages reuse it.
    dm_send_agreements: HashMap<ChannelId, DmKeyAgreement>,
}

impl<'d> Connection<'d> {
    /// Create a connection for `device`, ready to receive the server's challenge.
    pub fn new(device: &'d Device) -> Self {
        Self {
            device,
            state: State::AwaitingChallenge,
            user_id: None,
            identity: None,
            next_request_id: 1,
            pending: HashSet::new(),
            dm_channels: HashSet::new(),
            dm_recv_agreements: HashMap::new(),
            dm_send_agreements: HashMap::new(),
        }
    }

    /// Whether the handshake has completed.
    pub fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    /// The user id the server assigned, once the handshake has completed.
    pub fn user_id(&self) -> Option<UserId> {
        self.user_id
    }

    /// The folded identity the server confirmed, once the handshake has completed.
    pub fn identity(&self) -> Option<&IdentityInfo> {
        self.identity.as_ref()
    }

    /// Register the presented identity explicitly — the user's consent — in
    /// answer to the server's `IdentityUnknown`. Sends `RegisterIdentity`; the
    /// server then completes the handshake (`AuthOk` + `IdentityState`).
    pub fn register_identity(&mut self) -> ConnectionUpdate {
        if self.state != State::IdentityUnknown {
            return ConnectionUpdate::default();
        }
        self.state = State::Handshaking;
        ConnectionUpdate {
            outgoing: vec![Frame::RegisterIdentity],
            events: vec![],
        }
    }

    /// Claim the device's other identities for discovery, in answer to the
    /// server's `IdentityUnknown`. The server replies with `DiscoveryResult`.
    pub fn discover_identities(&mut self, claims: Vec<Vec<IdentityEvent>>) -> ConnectionUpdate {
        if self.state != State::IdentityUnknown {
            return ConnectionUpdate::default();
        }
        ConnectionUpdate {
            outgoing: vec![Frame::DiscoverIdentities { claims }],
            events: vec![],
        }
    }

    /// Re-present a different identity chain (switch), in answer to the server's
    /// `IdentityUnknown`. The server resolves it: `AuthOk` (known) or
    /// `IdentityUnknown` (still unknown).
    pub fn present(&mut self, chain: Vec<IdentityEvent>) -> ConnectionUpdate {
        if self.state != State::IdentityUnknown {
            return ConnectionUpdate::default();
        }
        self.state = State::Handshaking;
        ConnectionUpdate {
            outgoing: vec![Frame::IdentityChain { events: chain }],
            events: vec![],
        }
    }

    /// Feed a frame from the server; returns the frames to send back and any
    /// state changes.
    pub fn handle(&mut self, frame: Frame) -> ConnectionUpdate {
        if self.state == State::Failed {
            return ConnectionUpdate::default();
        }
        // Errors are handled in any state. A connection-level error (no request
        // id) fails the connection; a correlated error fails just the RPC.
        match frame {
            Frame::Error {
                request_id: None,
                message,
            } => self.fail(message),
            Frame::Error {
                request_id: Some(request_id),
                message,
            } => {
                self.pending.remove(&request_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::RequestFailed {
                        request_id,
                        message,
                    }],
                }
            }
            frame if self.state == State::Connected => self.on_connected(frame),
            frame => self.on_handshake(frame),
        }
    }

    /// Handle frames while the handshake is in progress.
    fn on_handshake(&mut self, frame: Frame) -> ConnectionUpdate {
        match frame {
            Frame::Challenge { nonce } => {
                if self.state != State::AwaitingChallenge {
                    return self.fail("challenge out of order");
                }
                self.respond_to_challenge(&nonce)
            }
            Frame::AuthOk { user_id, .. } => {
                if self.state != State::Handshaking {
                    return self.fail("auth ok out of order");
                }
                self.user_id = Some(user_id);
                self.finish_handshake()
            }
            Frame::IdentityState { root, authorized } => {
                if self.state != State::Handshaking {
                    return self.fail("identity state out of order");
                }
                self.identity = Some(IdentityInfo { root, authorized });
                self.finish_handshake()
            }
            // The server currently reports handshake failure as a
            // connection-level `Error`; `AuthErr` is the protocol's dedicated
            // counterpart to `AuthOk`, so accept it too rather than treating it
            // as a protocol violation.
            Frame::IdentityUnknown => {
                if self.state != State::Handshaking {
                    return self.fail("identity unknown out of order");
                }
                self.state = State::IdentityUnknown;
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::IdentityUnknown],
                }
            }
            Frame::DiscoveryResult { known } => {
                if self.state != State::IdentityUnknown {
                    return self.fail("discovery result out of order");
                }
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::DiscoveryResult { known }],
                }
            }
            Frame::AuthErr { message } => self.fail(message),
            other => self.fail(format!("unexpected frame during handshake: {other:?}")),
        }
    }

    /// Handle frames once the connection is usable: RPC responses correlated by
    /// request id, plus the server-pushed event stream and relayed signals.
    fn on_connected(&mut self, frame: Frame) -> ConnectionUpdate {
        match frame {
            Frame::SendOk {
                request_id,
                message_id,
                position_seq,
                revision_seq,
            } => {
                self.pending.remove(&request_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::SendAcknowledged {
                        request_id,
                        message_id,
                        position_seq,
                        revision_seq,
                    }],
                }
            }
            Frame::HistoryOk {
                request_id,
                messages,
            } => {
                self.pending.remove(&request_id);
                let messages = self.process_dm_history(messages);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::HistoryReceived {
                        request_id,
                        messages,
                    }],
                }
            }
            Frame::GapFillOk {
                request_id,
                changes,
                latest_revision,
            } => {
                self.pending.remove(&request_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::GapFillReceived {
                        request_id,
                        changes,
                        latest_revision,
                    }],
                }
            }
            Frame::Ack { request_id } => {
                self.pending.remove(&request_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::ReadAcknowledged { request_id }],
                }
            }
            Frame::VoiceMembersOk {
                request_id,
                members,
            } => {
                self.pending.remove(&request_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::VoiceMembersReceived {
                        request_id,
                        members,
                    }],
                }
            }
            Frame::ChannelsOk {
                request_id,
                channels,
            } => {
                self.pending.remove(&request_id);
                // Track dm channels so their messages decrypt: the client learns
                // which channels are dms from the list, without opening each one.
                for ch in &channels {
                    if ch.kind == ChannelKind::Dm {
                        self.dm_channels.insert(ch.id);
                    }
                }
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::ChannelsReceived {
                        request_id,
                        channels,
                    }],
                }
            }
            Frame::ChannelCreated {
                request_id,
                channel,
            } => {
                self.pending.remove(&request_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::ChannelCreated {
                        request_id,
                        channel,
                    }],
                }
            }
            Frame::DmKeyReceived {
                request_id,
                user_id,
                public_key,
                signature,
            } => {
                self.pending.remove(&request_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::DmKeyReceived {
                        request_id,
                        user_id,
                        public_key,
                        signature,
                    }],
                }
            }
            Frame::DmChannel {
                request_id,
                channel_id,
            } => {
                self.pending.remove(&request_id);
                self.dm_channels.insert(channel_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::DmChannelOpened {
                        request_id,
                        channel_id,
                    }],
                }
            }
            // The reconnect summary is a server push (no request id); it arrives
            // right after the handshake completes.
            Frame::SyncSummary { channels } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::SyncSummaryReceived { channels }],
            },
            // The handle list is a server push too, right after the summary.
            Frame::HandlesReceived { handles } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::HandlesReceived { handles }],
            },
            // The deployment's TURN relay servers — also a server push.
            Frame::TurnServers { servers } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::TurnServersReceived { servers }],
            },
            Frame::Event(event) => self.on_event(event),
            Frame::SignalFrom {
                from,
                channel_id,
                payload,
            } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::SignalReceived {
                    from,
                    channel_id,
                    payload,
                }],
            },
            other => self.fail(format!("unexpected frame while connected: {other:?}")),
        }
    }

    /// Translate a server-pushed event into a front-end event.
    fn on_event(&mut self, event: Event) -> ConnectionUpdate {
        match event {
            Event::NewMessage(message) => self.on_new_message(*message),
            Event::Edited(message) => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::MessageEdited(*message)],
            },
            Event::Deleted {
                message_id,
                position_seq,
                revision_seq,
            } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::MessageDeleted {
                    message_id,
                    position_seq,
                    revision_seq,
                }],
            },
            Event::VoiceMemberJoined {
                user_id,
                channel_id,
            } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::VoiceMemberJoined {
                    user_id,
                    channel_id,
                }],
            },
            Event::VoiceMemberLeft {
                user_id,
                channel_id,
            } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::VoiceMemberLeft {
                    user_id,
                    channel_id,
                }],
            },
            Event::HandleChanged { user_id, handle } => ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::HandleChanged { user_id, handle }],
            },
            Event::DmChannelOpened { channel_id, peer } => {
                // Track the channel so its messages decrypt, and surface it to
                // the front end (it appeared without this client opening it).
                self.dm_channels.insert(channel_id);
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![ConnectionEvent::DmChannelDiscovered { channel_id, peer }],
                }
            }
        }
    }

    /// Handle an incoming message. Messages in a dm channel are decrypted: a
    /// key-agreement envelope is recovered into a [`DmKeyAgreement`] cached for
    /// the channel, and a message envelope is opened under it and surfaced with
    /// its plaintext content. Other channels pass through unchanged.
    fn on_new_message(&mut self, mut message: Message) -> ConnectionUpdate {
        if !self.dm_channels.contains(&message.channel_id) {
            return ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::MessageReceived(message)],
            };
        }
        // The sender's own messages echo back through the broadcast. They are
        // sealed under the *send* agreement cached at send time — the sender
        // cannot recover it from the envelope, because decapsulation needs the
        // recipient's secret — so open under that cache; key agreements and
        // unopenable content stay skipped.
        if Some(message.author) == self.user_id {
            // The user's own self-wrap: recover the send agreement so this
            // device can open the user's sent messages (and send more).
            if matches!(
                dm_content_kind(&message.content),
                Ok(DmContentKind::SelfAgreement)
            ) {
                if let Ok(ka) = self.device.recover_dm_send_agreement(&message.content) {
                    self.dm_send_agreements.insert(message.channel_id, ka);
                }
                return ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![],
                };
            }
            let plaintext = self
                .dm_send_agreements
                .get(&message.channel_id)
                .and_then(|ka| {
                    ka.open(&message.content, &dm_aad(message.channel_id))
                        .ok()
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                });
            let events = match plaintext {
                Some(plaintext) => {
                    message.content = plaintext;
                    vec![ConnectionEvent::MessageReceived(message)]
                }
                None => vec![],
            };
            return ConnectionUpdate {
                outgoing: vec![],
                events,
            };
        }
        let kind = dm_content_kind(&message.content);
        match kind {
            Ok(DmContentKind::KeyAgreement) => {
                if let Ok(ka) = self.device.recover_dm_key_agreement(&message.content) {
                    self.dm_recv_agreements.insert(message.channel_id, ka);
                }
                ConnectionUpdate {
                    outgoing: vec![],
                    events: vec![],
                }
            }
            Ok(DmContentKind::Message) => ConnectionUpdate {
                outgoing: vec![],
                events: self
                    .decrypt_dm_message(message)
                    .into_iter()
                    .map(ConnectionEvent::MessageReceived)
                    .collect(),
            },
            Ok(DmContentKind::SelfAgreement) => ConnectionUpdate {
                // Another user's self-wrap: not ours to unwrap; stays hidden.
                outgoing: vec![],
                events: vec![],
            },
            Err(_) => ConnectionUpdate {
                outgoing: vec![],
                events: vec![],
            },
        }
    }

    /// Decrypt a dm message envelope under the channel's recovered agreement,
    /// returning it with plaintext content, or `None` if it cannot be opened.
    /// The channel id is bound into the AAD, so a ciphertext lifted into a
    /// different channel fails to open.
    fn decrypt_dm_message(&self, mut message: Message) -> Option<Message> {
        let plaintext = self
            .dm_recv_agreements
            .get(&message.channel_id)
            .and_then(|ka| ka.open(&message.content, &dm_aad(message.channel_id)).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok())?;
        message.content = plaintext;
        Some(message)
    }

    /// Decrypt a page of dm-channel history. History is newest-first, so a key
    /// agreement can appear *after* the messages it protects; recover agreements
    /// in a first pass, then decrypt messages in a second. The sender's own
    /// messages open under their *send* agreement — either the one cached at
    /// send time or one recovered from this page's self-wrap; key agreements and
    /// self-wraps themselves stay hidden (control material). Non-dm pages pass
    /// through unchanged.
    fn process_dm_history(&mut self, messages: Vec<Message>) -> Vec<Message> {
        let is_dm = messages
            .first()
            .is_some_and(|m| self.dm_channels.contains(&m.channel_id));
        if !is_dm {
            return messages;
        }
        for m in messages.iter() {
            let kind = dm_content_kind(&m.content);
            if Some(m.author) == self.user_id {
                // The user's own self-wrap: recover the send agreement so this
                // device can open the user's sent messages (and send more).
                if matches!(kind, Ok(DmContentKind::SelfAgreement)) {
                    if let Ok(ka) = self.device.recover_dm_send_agreement(&m.content) {
                        self.dm_send_agreements.insert(m.channel_id, ka);
                    }
                }
                continue;
            }
            if let Ok(DmContentKind::KeyAgreement) = kind {
                if let Ok(ka) = self.device.recover_dm_key_agreement(&m.content) {
                    self.dm_recv_agreements.insert(m.channel_id, ka);
                }
            }
        }
        let mut out = Vec::with_capacity(messages.len());
        for m in messages {
            let is_own = Some(m.author) == self.user_id;
            if !matches!(dm_content_kind(&m.content), Ok(DmContentKind::Message)) {
                continue;
            }
            let decrypted = if is_own {
                self.dm_send_agreements
                    .get(&m.channel_id)
                    .and_then(|ka| {
                        ka.open(&m.content, &dm_aad(m.channel_id))
                            .ok()
                            .and_then(|bytes| String::from_utf8(bytes).ok())
                    })
                    .map(|plaintext| {
                        let mut m = m;
                        m.content = plaintext;
                        m
                    })
            } else {
                self.decrypt_dm_message(m)
            };
            if let Some(decrypted) = decrypted {
                out.push(decrypted);
            }
        }
        out
    }

    /// Answer the server's challenge with `Auth` (the device key over the nonce)
    /// and the device's identity chain.
    fn respond_to_challenge(&mut self, nonce: &[u8]) -> ConnectionUpdate {
        let auth = Frame::Auth {
            version: PROTOCOL_VERSION,
            public_key: self.device.public_key().clone(),
            signature: self.device.sign_challenge(nonce),
        };
        let chain = Frame::IdentityChain {
            events: self.device.identity_chain(),
        };
        self.state = State::Handshaking;
        ConnectionUpdate {
            outgoing: vec![auth, chain],
            events: vec![],
        }
    }

    /// Emit `Connected` once both `AuthOk` and `IdentityState` have arrived.
    fn finish_handshake(&mut self) -> ConnectionUpdate {
        if self.state != State::Handshaking {
            return ConnectionUpdate::default();
        }
        if let (Some(user_id), Some(identity)) = (self.user_id, self.identity.take()) {
            self.state = State::Connected;
            ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::Connected { user_id, identity }],
            }
        } else {
            ConnectionUpdate::default()
        }
    }

    /// Mark the connection failed and report why.
    fn fail(&mut self, message: impl Into<String>) -> ConnectionUpdate {
        self.state = State::Failed;
        ConnectionUpdate {
            outgoing: vec![],
            events: vec![ConnectionEvent::Failed {
                message: message.into(),
            }],
        }
    }

    /// Allocate the next request id and record it as pending.
    fn begin_request(&mut self) -> RequestId {
        let id = self.next_request_id;
        self.next_request_id += 1;
        self.pending.insert(id);
        id
    }

    /// Allocate the next request id for a request the server confirms by
    /// **broadcast** rather than a correlated response (voice join and leave).
    /// Such a request has no response to await, so the id is deliberately *not*
    /// recorded as pending — recording it would leak, because the confirming
    /// broadcast (`VoiceMemberJoined` / `VoiceMemberLeft`) carries no request id
    /// to relieve it. A failure still correlates by this id
    /// (`Error { request_id }` → `RequestFailed`).
    fn begin_broadcast_request(&mut self) -> RequestId {
        let id = self.next_request_id;
        self.next_request_id += 1;
        id
    }

    /// Request the list of channels the client can see. Visibility is open for
    /// now (no role gating until M5), so this returns every channel.
    pub fn list_channels(&mut self) -> Frame {
        debug_assert!(self.is_connected(), "list_channels before connected");
        let request_id = self.begin_request();
        Frame::ListChannels { request_id }
    }

    /// Request creation of a channel. `kind` is 'text' (voice/dm arrive later).
    /// Authorization gating lands with roles (M5); for now any user may create.
    pub fn create_channel(&mut self, kind: &str, name: &str) -> Frame {
        debug_assert!(self.is_connected(), "create_channel before connected");
        let request_id = self.begin_request();
        Frame::CreateChannel {
            request_id,
            kind: kind.to_string(),
            name: name.to_string(),
        }
    }

    /// Set this user's display handle on the server. The server validates it
    /// and broadcasts [`ConnectionEvent::HandleChanged`]; the ack merely
    /// correlates the RPC.
    pub fn set_handle(&mut self, handle: &str) -> Frame {
        debug_assert!(self.is_connected(), "set_handle before connected");
        let request_id = self.begin_request();
        Frame::SetHandle {
            request_id,
            handle: handle.to_string(),
        }
    }

    /// Publish this device's DM public key (signed by the device key) so others
    /// can encrypt DMs to this user. The server stores it and serves it to
    /// peers; the signature lets fetchers authenticate it.
    pub fn publish_dm_key(&mut self) -> Frame {
        debug_assert!(self.is_connected(), "publish_dm_key before connected");
        let request_id = self.begin_request();
        Frame::PublishDmKey {
            request_id,
            public_key: self.device.dm_public_bytes(),
            signature: self.device.sign_dm_public_key(),
        }
    }

    /// Fetch another user's published DM key, to encrypt a DM to them. The
    /// response carries the key and its authenticating signature.
    pub fn fetch_dm_key(&mut self, user_id: UserId) -> Frame {
        debug_assert!(self.is_connected(), "fetch_dm_key before connected");
        let request_id = self.begin_request();
        Frame::FetchDmKey {
            request_id,
            user_id,
        }
    }

    /// Open (or resume) the direct-message channel with `peer`. Both directions
    /// resolve to the same channel.
    pub fn open_dm(&mut self, peer: UserId) -> Frame {
        debug_assert!(self.is_connected(), "open_dm before connected");
        let request_id = self.begin_request();
        Frame::OpenDm { request_id, peer }
    }

    /// Push an identity event (an un-pair) to the server for the live path.
    /// The event should already be recorded on the device (see
    /// [`Device::unpair`]) so the on-reconnect fallback presents it if this
    /// push fails; the server's ack merely confirms the live revocation.
    pub fn push_identity_event(&mut self, event: IdentityEvent) -> Frame {
        debug_assert!(self.is_connected(), "push_identity_event before connected");
        let request_id = self.begin_request();
        Frame::IdentityEvent { request_id, event }
    }

    /// Request to send a message. The server assigns its `position_seq` and
    /// `revision_seq` and confirms via `SendOk`; until then the message is only
    /// pending. Returns the frame to transmit.
    pub fn send_message(&mut self, channel_id: ChannelId, content: &str) -> Frame {
        debug_assert!(self.is_connected(), "send_message before connected");
        let request_id = self.begin_request();
        Frame::Send {
            request_id,
            channel_id,
            content: content.to_string(),
        }
    }

    /// Send a direct message: seal `plaintext` under the channel's send
    /// agreement and return the frames to put on the wire, in order.
    ///
    /// The first send for a channel also emits the one-time key agreement (so
    /// the recipient can recover the shared secret); later sends emit only the
    /// sealed message. The channel id is bound into the message's AAD.
    pub fn send_dm(
        &mut self,
        channel_id: ChannelId,
        recipient_dm_public: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<Frame>> {
        debug_assert!(self.is_connected(), "send_dm before connected");
        let mut frames = Vec::new();
        // Establish the send agreement once per channel; emit its key agreement
        // first so the recipient can recover the shared secret. Clone out of the
        // cache so its borrow ends before the frames are built.
        let agreement = match self.dm_send_agreements.get(&channel_id).cloned() {
            Some(agreement) => agreement,
            None => {
                let agreement = DmKeyAgreement::establish(recipient_dm_public, DM_SEND_SECRET_ID)?;
                let ka_env = agreement.key_agreement_envelope()?;
                // Wrap the shared secret to this user's own DM key so the user's
                // other devices can read — and send in — this dm.
                let self_env = agreement.self_envelope(&self.device.dm_public_bytes())?;
                frames.push(self.send_message(channel_id, &ka_env));
                frames.push(self.send_message(channel_id, &self_env));
                self.dm_send_agreements
                    .insert(channel_id, agreement.clone());
                agreement
            }
        };
        let nonce = harmony_crypto::dm::random_nonce()?;
        let sealed = agreement.seal(&nonce, plaintext, &dm_aad(channel_id))?;
        frames.push(self.send_message(channel_id, &sealed));
        Ok(frames)
    }

    /// Request one page of a channel's history, newest-first, up to `limit`
    /// messages strictly before `before_position`.
    pub fn fetch_history(
        &mut self,
        channel_id: ChannelId,
        before_position: PositionSeq,
        limit: u32,
    ) -> Frame {
        debug_assert!(self.is_connected(), "fetch_history before connected");
        let request_id = self.begin_request();
        Frame::History {
            request_id,
            channel_id,
            before_position,
            limit,
        }
    }

    /// Request the changes (upserts and deletes) since `after_revision`, so a
    /// client that missed broadcasts can catch up.
    pub fn gap_fill(&mut self, channel_id: ChannelId, after_revision: RevisionSeq) -> Frame {
        debug_assert!(self.is_connected(), "gap_fill before connected");
        let request_id = self.begin_request();
        Frame::GapFill {
            request_id,
            channel_id,
            after_revision,
        }
    }

    /// Report the highest `position_seq` the client has read in a channel. The
    /// server owns last-read; this only reports it.
    pub fn report_read(&mut self, channel_id: ChannelId, position_seq: PositionSeq) -> Frame {
        debug_assert!(self.is_connected(), "report_read before connected");
        let request_id = self.begin_request();
        Frame::ReportRead {
            request_id,
            channel_id,
            position_seq,
        }
    }

    /// Ask to join a voice channel. Membership is confirmed by the
    /// `VoiceMemberJoined` broadcast, not by a response — so the request id is
    /// allocated untracked (see [`begin_broadcast_request`](Self::begin_broadcast_request)).
    pub fn voice_join(&mut self, channel_id: ChannelId) -> Frame {
        debug_assert!(self.is_connected(), "voice_join before connected");
        let request_id = self.begin_broadcast_request();
        Frame::VoiceJoin {
            request_id,
            channel_id,
        }
    }

    /// Ask to leave a voice channel. Confirmed by the `VoiceMemberLeft`
    /// broadcast, so the request id is allocated untracked (see
    /// [`begin_broadcast_request`](Self::begin_broadcast_request)).
    pub fn voice_leave(&mut self, channel_id: ChannelId) -> Frame {
        debug_assert!(self.is_connected(), "voice_leave before connected");
        let request_id = self.begin_broadcast_request();
        Frame::VoiceLeave {
            request_id,
            channel_id,
        }
    }

    /// Request the current member list of a voice channel.
    pub fn voice_members(&mut self, channel_id: ChannelId) -> Frame {
        debug_assert!(self.is_connected(), "voice_members before connected");
        let request_id = self.begin_request();
        Frame::VoiceMembers {
            request_id,
            channel_id,
        }
    }

    /// Send a WebRTC signal to another participant in a voice channel.
    /// Signaling is fire-and-forget: no request id, no pending tracking.
    pub fn signal(&self, channel_id: ChannelId, target: UserId, payload: SignalPayload) -> Frame {
        debug_assert!(self.is_connected(), "signal before connected");
        Frame::Signal {
            channel_id,
            target,
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::setup_device;
    use crate::dm::{dm_aad, dm_content_kind, DmContentKind, DmKeyAgreement, DM_NONCE_LEN};
    use harmony_protocol::SdpKind;

    #[test]
    fn handshake_completes_and_confirms_identity() {
        let device = setup_device(b"a device secret");
        let mut conn = Connection::new(&device);
        let nonce = vec![9u8; 32];

        let update = conn.handle(Frame::Challenge {
            nonce: nonce.clone(),
        });
        assert_eq!(update.outgoing.len(), 2);
        assert!(update.events.is_empty());

        match &update.outgoing[0] {
            Frame::Auth {
                version,
                public_key,
                signature,
            } => {
                assert_eq!(*version, PROTOCOL_VERSION);
                assert_eq!(public_key, device.public_key());
                assert!(harmony_crypto::verify(public_key, &nonce, signature));
            }
            other => panic!("expected Auth, got {other:?}"),
        }
        match &update.outgoing[1] {
            Frame::IdentityChain { events } => {
                assert_eq!(events, &device.identity_chain());
            }
            other => panic!("expected IdentityChain, got {other:?}"),
        }

        // AuthOk alone does not complete the handshake.
        let update = conn.handle(Frame::AuthOk {
            user_id: 7,
            public_key: device.public_key().clone(),
        });
        assert!(update.events.is_empty());

        let update = conn.handle(Frame::IdentityState {
            root: device.public_key().clone(),
            authorized: vec![device.public_key().clone()],
        });
        match &update.events[..] {
            [ConnectionEvent::Connected { user_id, identity }] => {
                assert_eq!(*user_id, 7);
                assert_eq!(identity.root, *device.public_key());
            }
            other => panic!("expected Connected, got {other:?}"),
        }
        assert!(conn.is_connected());
    }

    #[test]
    fn a_server_error_fails_the_handshake() {
        let device = setup_device(b"a device secret");
        let mut conn = Connection::new(&device);
        let update = conn.handle(Frame::Error {
            request_id: None,
            message: "authentication failed".into(),
        });
        match &update.events[..] {
            [ConnectionEvent::Failed { message }] => {
                assert_eq!(message, "authentication failed");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn out_of_order_frames_fail() {
        let device = setup_device(b"a device secret");
        let mut conn = Connection::new(&device);
        // AuthOk before any challenge is out of order.
        let update = conn.handle(Frame::AuthOk {
            user_id: 7,
            public_key: device.public_key().clone(),
        });
        assert!(matches!(
            update.events[..],
            [ConnectionEvent::Failed { .. }]
        ));
    }

    // --- messaging layer ---

    /// Drive a connection through the handshake so it is `Connected`.
    fn connected(device: &Device) -> Connection<'_> {
        let mut conn = Connection::new(device);
        conn.handle(Frame::Challenge {
            nonce: vec![9u8; 32],
        });
        conn.handle(Frame::AuthOk {
            user_id: 7,
            public_key: device.public_key().clone(),
        });
        conn.handle(Frame::IdentityState {
            root: device.public_key().clone(),
            authorized: vec![device.public_key().clone()],
        });
        assert!(conn.is_connected());
        conn
    }

    /// A minimal message for event / history tests.
    fn message(id: MessageId, content: &str) -> Message {
        Message {
            id,
            channel_id: 3,
            author: 7,
            position_seq: id,
            revision_seq: 1,
            content: content.to_string(),
            created_at: 0,
            edited_at: None,
        }
    }

    #[test]
    fn send_message_is_acked_and_correlated() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        let frame = conn.send_message(3, "hello");
        let request_id = match &frame {
            Frame::Send {
                request_id,
                channel_id,
                content,
            } => {
                assert_eq!(*channel_id, 3);
                assert_eq!(content, "hello");
                *request_id
            }
            other => panic!("expected Send, got {other:?}"),
        };

        let update = conn.handle(Frame::SendOk {
            request_id,
            message_id: 100,
            position_seq: 42,
            revision_seq: 1,
        });
        match &update.events[..] {
            [ConnectionEvent::SendAcknowledged {
                request_id: rid,
                message_id,
                position_seq,
                revision_seq,
            }] => {
                assert_eq!(*rid, request_id);
                assert_eq!(*message_id, 100);
                assert_eq!(*position_seq, 42);
                assert_eq!(*revision_seq, 1);
            }
            other => panic!("expected SendAcknowledged, got {other:?}"),
        }
    }

    #[test]
    fn request_ids_increment_across_calls() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);
        let first = conn.send_message(1, "a");
        let second = conn.send_message(1, "b");
        let rid = |f: &Frame| match f {
            Frame::Send { request_id, .. } => *request_id,
            other => panic!("expected Send, got {other:?}"),
        };
        assert_eq!(rid(&first), 1);
        assert_eq!(rid(&second), 2);
    }

    #[test]
    fn a_failed_rpc_reports_the_request_id_without_dropping() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        let frame = conn.send_message(3, "hello");
        let request_id = match &frame {
            Frame::Send { request_id, .. } => *request_id,
            other => panic!("expected Send, got {other:?}"),
        };

        let update = conn.handle(Frame::Error {
            request_id: Some(request_id),
            message: "channel not found".into(),
        });
        match &update.events[..] {
            [ConnectionEvent::RequestFailed {
                request_id: rid,
                message,
            }] => {
                assert_eq!(*rid, request_id);
                assert_eq!(message, "channel not found");
            }
            other => panic!("expected RequestFailed, got {other:?}"),
        }
        // A single RPC failure does not tear the connection down.
        assert!(conn.is_connected());
    }

    #[test]
    fn the_event_stream_reaches_the_front_end() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(message(5, "hi")))));
        match &update.events[..] {
            [ConnectionEvent::MessageReceived(m)] => {
                assert_eq!(m.id, 5);
                assert_eq!(m.content, "hi");
            }
            other => panic!("expected MessageReceived, got {other:?}"),
        }

        let update = conn.handle(Frame::Event(Event::Edited(Box::new(message(
            5, "hi there",
        )))));
        assert!(matches!(
            update.events[..],
            [ConnectionEvent::MessageEdited(_)]
        ));

        let update = conn.handle(Frame::Event(Event::Deleted {
            message_id: 5,
            position_seq: 5,
            revision_seq: 2,
        }));
        match &update.events[..] {
            [ConnectionEvent::MessageDeleted {
                message_id,
                position_seq,
                revision_seq,
            }] => {
                assert_eq!(*message_id, 5);
                assert_eq!(*position_seq, 5);
                assert_eq!(*revision_seq, 2);
            }
            other => panic!("expected MessageDeleted, got {other:?}"),
        }
    }

    #[test]
    fn history_gapfill_read_and_voice_are_correlated() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        let frame = conn.fetch_history(3, 0, 50);
        let rid = match &frame {
            Frame::History { request_id, .. } => *request_id,
            other => panic!("expected History, got {other:?}"),
        };
        let update = conn.handle(Frame::HistoryOk {
            request_id: rid,
            messages: vec![message(1, "a"), message(2, "b")],
        });
        match &update.events[..] {
            [ConnectionEvent::HistoryReceived {
                request_id: r,
                messages,
            }] => {
                assert_eq!(*r, rid);
                assert_eq!(messages.len(), 2);
            }
            other => panic!("expected HistoryReceived, got {other:?}"),
        }

        let frame = conn.gap_fill(3, 1);
        let rid = match &frame {
            Frame::GapFill { request_id, .. } => *request_id,
            other => panic!("expected GapFill, got {other:?}"),
        };
        let update = conn.handle(Frame::GapFillOk {
            request_id: rid,
            changes: vec![Change::Upserted(Box::new(message(3, "c")))],
            latest_revision: 5,
        });
        match &update.events[..] {
            [ConnectionEvent::GapFillReceived {
                request_id: r,
                changes,
                latest_revision,
            }] => {
                assert_eq!(*r, rid);
                assert_eq!(changes.len(), 1);
                assert_eq!(*latest_revision, 5);
            }
            other => panic!("expected GapFillReceived, got {other:?}"),
        }

        let frame = conn.report_read(3, 10);
        let rid = match &frame {
            Frame::ReportRead { request_id, .. } => *request_id,
            other => panic!("expected ReportRead, got {other:?}"),
        };
        let update = conn.handle(Frame::Ack { request_id: rid });
        assert!(matches!(
            update.events[..],
            [ConnectionEvent::ReadAcknowledged { .. }]
        ));

        let frame = conn.voice_members(3);
        let rid = match &frame {
            Frame::VoiceMembers { request_id, .. } => *request_id,
            other => panic!("expected VoiceMembers, got {other:?}"),
        };
        let update = conn.handle(Frame::VoiceMembersOk {
            request_id: rid,
            members: vec![7, 8],
        });
        match &update.events[..] {
            [ConnectionEvent::VoiceMembersReceived { members, .. }] => {
                assert_eq!(members, &vec![7, 8]);
            }
            other => panic!("expected VoiceMembersReceived, got {other:?}"),
        }
    }

    #[test]
    fn relayed_signals_reach_the_front_end() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        let frame = conn.signal(
            3,
            8,
            SignalPayload::Sdp {
                kind: SdpKind::Offer,
                sdp: "v=0...".into(),
            },
        );
        assert!(matches!(frame, Frame::Signal { .. }));

        let update = conn.handle(Frame::SignalFrom {
            from: 8,
            channel_id: 3,
            payload: SignalPayload::Sdp {
                kind: SdpKind::Answer,
                sdp: "v=0...".into(),
            },
        });
        match &update.events[..] {
            [ConnectionEvent::SignalReceived {
                from,
                channel_id,
                payload,
            }] => {
                assert_eq!(*from, 8);
                assert_eq!(*channel_id, 3);
                assert!(matches!(
                    payload,
                    SignalPayload::Sdp {
                        kind: SdpKind::Answer,
                        ..
                    }
                ));
            }
            other => panic!("expected SignalReceived, got {other:?}"),
        }
    }

    #[test]
    fn channel_rpcs_and_sync_summary_are_correlated() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        // ListChannels -> ChannelsOk
        let frame = conn.list_channels();
        let rid = match &frame {
            Frame::ListChannels { request_id } => *request_id,
            other => panic!("expected ListChannels, got {other:?}"),
        };
        let update = conn.handle(Frame::ChannelsOk {
            request_id: rid,
            channels: vec![ChannelInfo {
                id: 1,
                kind: ChannelKind::Text,
                name: Some("general".into()),
                peer: None,
            }],
        });
        match &update.events[..] {
            [ConnectionEvent::ChannelsReceived {
                request_id: r,
                channels,
            }] => {
                assert_eq!(*r, rid);
                assert_eq!(channels.len(), 1);
                assert_eq!(channels[0].name.as_deref(), Some("general"));
            }
            other => panic!("expected ChannelsReceived, got {other:?}"),
        }

        // CreateChannel -> ChannelCreated
        let frame = conn.create_channel("text", "random");
        let rid = match &frame {
            Frame::CreateChannel {
                request_id,
                kind,
                name,
            } => {
                assert_eq!(kind, "text");
                assert_eq!(name, "random");
                *request_id
            }
            other => panic!("expected CreateChannel, got {other:?}"),
        };
        let update = conn.handle(Frame::ChannelCreated {
            request_id: rid,
            channel: ChannelInfo {
                id: 2,
                kind: ChannelKind::Text,
                name: Some("random".into()),
                peer: None,
            },
        });
        match &update.events[..] {
            [ConnectionEvent::ChannelCreated {
                request_id: r,
                channel,
            }] => {
                assert_eq!(*r, rid);
                assert_eq!(channel.id, 2);
            }
            other => panic!("expected ChannelCreated, got {other:?}"),
        }

        // SyncSummary is a server push (no request id).
        let update = conn.handle(Frame::SyncSummary {
            channels: vec![ChannelSummary {
                channel_id: 1,
                latest_position: 42,
                last_read: Some(40),
            }],
        });
        match &update.events[..] {
            [ConnectionEvent::SyncSummaryReceived { channels }] => {
                assert_eq!(channels.len(), 1);
                assert_eq!(channels[0].latest_position, 42);
                assert_eq!(channels[0].last_read, Some(40));
            }
            other => panic!("expected SyncSummaryReceived, got {other:?}"),
        }
    }

    #[test]
    fn handles_are_received_and_changed() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        // The on-connect handle list is a server push (no request id).
        let update = conn.handle(Frame::HandlesReceived {
            handles: vec![UserHandle {
                user_id: 7,
                handle: "alice".into(),
            }],
        });
        match &update.events[..] {
            [ConnectionEvent::HandlesReceived { handles }] => {
                assert_eq!(handles.len(), 1);
                assert_eq!(handles[0].user_id, 7);
                assert_eq!(handles[0].handle, "alice");
            }
            other => panic!("expected HandlesReceived, got {other:?}"),
        }

        // A handle change arrives as an event-stream push.
        let update = conn.handle(Frame::Event(Event::HandleChanged {
            user_id: 7,
            handle: "alice2".into(),
        }));
        match &update.events[..] {
            [ConnectionEvent::HandleChanged { user_id, handle }] => {
                assert_eq!(*user_id, 7);
                assert_eq!(handle, "alice2");
            }
            other => panic!("expected HandleChanged, got {other:?}"),
        }
    }

    #[test]
    fn set_handle_builds_a_correlatable_rpc() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        let frame = conn.set_handle("alice");
        let (request_id, handle) = match &frame {
            Frame::SetHandle { request_id, handle } => (*request_id, handle.clone()),
            other => panic!("expected SetHandle, got {other:?}"),
        };
        assert_eq!(handle, "alice");
        // The generic ack path correlates the RPC.
        let update = conn.handle(Frame::Ack { request_id });
        match &update.events[..] {
            [ConnectionEvent::ReadAcknowledged { request_id: rid }] => {
                assert_eq!(*rid, request_id)
            }
            other => panic!("expected ReadAcknowledged, got {other:?}"),
        }
    }

    #[test]
    fn voice_join_leave_do_not_leak_pending_request_ids() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        // Voice join/leave are confirmed by broadcast (no correlated response),
        // so their request ids must not be tracked as pending: the confirming
        // broadcast carries no id to relieve it, so tracking would leak.
        let _ = conn.voice_join(5);
        let _ = conn.voice_leave(5);
        assert!(
            conn.pending.is_empty(),
            "voice join/leave must not track a pending request id"
        );

        // A correlated RPC still tracks its id, relieved by its response.
        let _ = conn.list_channels();
        assert_eq!(conn.pending.len(), 1, "a correlated RPC tracks its id");
    }

    #[test]
    fn dm_key_and_channel_rpcs_are_correlated() {
        let device = setup_device(b"a device secret");
        let mut conn = connected(&device);

        // PublishDmKey carries the device's DM public key + a signature over it.
        let frame = conn.publish_dm_key();
        let (public_key, signature) = match &frame {
            Frame::PublishDmKey {
                public_key,
                signature,
                ..
            } => (public_key.clone(), signature.clone()),
            other => panic!("expected PublishDmKey, got {other:?}"),
        };
        assert_eq!(&public_key, &device.dm_public_bytes());
        assert!(harmony_crypto::dm::verify_dm_public_key(
            device.public_key(),
            &public_key,
            &signature
        ));

        // FetchDmKey -> DmKeyReceived
        let frame = conn.fetch_dm_key(8);
        let rid = match &frame {
            Frame::FetchDmKey {
                request_id,
                user_id,
            } => {
                assert_eq!(*user_id, 8);
                *request_id
            }
            other => panic!("expected FetchDmKey, got {other:?}"),
        };
        let update = conn.handle(Frame::DmKeyReceived {
            request_id: rid,
            user_id: 8,
            public_key: vec![1, 2, 3],
            signature: vec![4, 5, 6],
        });
        match &update.events[..] {
            [ConnectionEvent::DmKeyReceived {
                user_id,
                public_key,
                signature,
                ..
            }] => {
                assert_eq!(*user_id, 8);
                assert_eq!(public_key, &vec![1, 2, 3]);
                assert_eq!(signature, &vec![4, 5, 6]);
            }
            other => panic!("expected DmKeyReceived, got {other:?}"),
        }

        // OpenDm -> DmChannel
        let frame = conn.open_dm(8);
        let rid = match &frame {
            Frame::OpenDm { request_id, peer } => {
                assert_eq!(*peer, 8);
                *request_id
            }
            other => panic!("expected OpenDm, got {other:?}"),
        };
        let update = conn.handle(Frame::DmChannel {
            request_id: rid,
            channel_id: 42,
        });
        match &update.events[..] {
            [ConnectionEvent::DmChannelOpened { channel_id, .. }] => {
                assert_eq!(*channel_id, 42);
            }
            other => panic!("expected DmChannelOpened, got {other:?}"),
        }
    }

    #[test]
    fn the_sender_sees_their_own_dm_echo() {
        let bob = setup_device(b"bob secret");
        let mut conn = connected(&bob);
        let bob_id = conn.user_id().expect("connected");

        // Bob opens the dm channel with user 8 and sends a first message: the
        // key agreement and the sealed message go out, and the send agreement
        // is cached for the channel.
        let open = conn.open_dm(8);
        let rid = match &open {
            Frame::OpenDm { request_id, .. } => *request_id,
            other => panic!("expected OpenDm, got {other:?}"),
        };
        conn.handle(Frame::DmChannel {
            request_id: rid,
            channel_id: 5,
        });
        let recipient = harmony_crypto::dm::DmKeyPair::generate();
        let frames = conn
            .send_dm(5, &recipient.public_bytes(), b"hi from bob")
            .expect("send_dm");
        let (ka_content, sealed_content) = match (frames.first(), frames.last()) {
            (
                Some(Frame::Send { content: ka, .. }),
                Some(Frame::Send {
                    content: sealed, ..
                }),
            ) => (ka.clone(), sealed.clone()),
            other => panic!("expected key agreement + sealed Send, got {other:?}"),
        };

        let dm_message = |id: MessageId, content: String| Message {
            id,
            channel_id: 5,
            author: bob_id,
            position_seq: id,
            revision_seq: 1,
            content,
            created_at: 0,
            edited_at: None,
        };

        // The sender's own key-agreement echo stays hidden (control material).
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            1, ka_content,
        )))));
        assert!(
            update.events.is_empty(),
            "the sender's key agreement echo stays hidden"
        );

        // The sender's own sealed message opens under the cached send
        // agreement and surfaces as plaintext.
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            2,
            sealed_content,
        )))));
        match &update.events[..] {
            [ConnectionEvent::MessageReceived(m)] => {
                assert_eq!(m.author, bob_id);
                assert_eq!(m.content, "hi from bob");
            }
            other => panic!("expected the sender's echo, got {other:?}"),
        }
    }

    #[test]
    fn dm_messages_are_decrypted_on_receive() {
        let bob = setup_device(b"bob secret");
        let mut conn = connected(&bob);

        // Bob opens the dm channel with user 7; the server's DmChannel makes
        // Bob track it, so its messages are decrypted rather than passed through.
        let open = conn.open_dm(7);
        let rid = match &open {
            Frame::OpenDm { request_id, .. } => *request_id,
            other => panic!("expected OpenDm, got {other:?}"),
        };
        conn.handle(Frame::DmChannel {
            request_id: rid,
            channel_id: 5,
        });

        // Alice (elsewhere) establishes a key agreement to Bob's public key and
        // seals a message under it.
        let alice_ka = DmKeyAgreement::establish(&bob.dm_public_bytes(), 1).unwrap();
        let ka_env = alice_ka.key_agreement_envelope().unwrap();
        let sealed = alice_ka
            .seal(&[0; DM_NONCE_LEN], b"secret meeting", &dm_aad(5))
            .unwrap();

        let dm_message = |id: MessageId, content: String| Message {
            id,
            channel_id: 5,
            author: 8,
            position_seq: id,
            revision_seq: 1,
            content,
            created_at: 0,
            edited_at: None,
        };

        // The key agreement arrives first: it is cached, surfacing no event.
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            1, ka_env,
        )))));
        assert!(
            update.events.is_empty(),
            "a key agreement surfaces no message"
        );

        // The sealed message then decrypts to its plaintext.
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            2, sealed,
        )))));
        match &update.events[..] {
            [ConnectionEvent::MessageReceived(m)] => {
                assert_eq!(m.channel_id, 5);
                assert_eq!(m.content, "secret meeting");
            }
            other => panic!("expected a decrypted MessageReceived, got {other:?}"),
        }
    }

    #[test]
    fn dm_discovery_tracks_the_channel_and_surfaces_it() {
        let bob = setup_device(b"bob secret");
        let mut conn = connected(&bob);

        // Alice (elsewhere) opens a dm with Bob and establishes a key agreement
        // to Bob's public key. The server routes the channel-open to Bob as a
        // targeted event (not a response), and the sealed message follows.
        let alice_ka = DmKeyAgreement::establish(&bob.dm_public_bytes(), 1).unwrap();
        let ka_env = alice_ka.key_agreement_envelope().unwrap();
        let sealed = alice_ka
            .seal(&[0; DM_NONCE_LEN], b"discovered dm", &dm_aad(6))
            .unwrap();

        // The discovery push surfaces the channel to the front end ...
        let update = conn.handle(Frame::Event(Event::DmChannelOpened {
            channel_id: 6,
            peer: 8,
        }));
        match &update.events[..] {
            [ConnectionEvent::DmChannelDiscovered { channel_id, peer }] => {
                assert_eq!(*channel_id, 6);
                assert_eq!(*peer, 8);
            }
            other => panic!("expected DmChannelDiscovered, got {other:?}"),
        }

        // ... and tracks it, so the dm's messages decrypt rather than pass
        // through as ciphertext.
        let dm_message = |id: MessageId, content: String| Message {
            id,
            channel_id: 6,
            author: 8,
            position_seq: id,
            revision_seq: 1,
            content,
            created_at: 0,
            edited_at: None,
        };
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            1, ka_env,
        )))));
        assert!(
            update.events.is_empty(),
            "a key agreement surfaces no message"
        );
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            2, sealed,
        )))));
        match &update.events[..] {
            [ConnectionEvent::MessageReceived(m)] => {
                assert_eq!(m.channel_id, 6);
                assert_eq!(m.content, "discovered dm");
            }
            other => panic!("expected a decrypted MessageReceived, got {other:?}"),
        }
    }

    #[test]
    fn dm_history_is_decrypted_on_load() {
        let bob = setup_device(b"bob secret");
        let mut conn = connected(&bob);

        // Bob opens the dm channel with user 8; it is tracked as a dm channel.
        let open = conn.open_dm(8);
        let rid = match &open {
            Frame::OpenDm { request_id, .. } => *request_id,
            other => panic!("expected OpenDm, got {other:?}"),
        };
        conn.handle(Frame::DmChannel {
            request_id: rid,
            channel_id: 5,
        });

        // Alice (user 8) establishes a key agreement to Bob's public key and
        // seals a message under it.
        let alice_ka = DmKeyAgreement::establish(&bob.dm_public_bytes(), 1).unwrap();
        let ka_env = alice_ka.key_agreement_envelope().unwrap();
        let sealed = alice_ka
            .seal(&[0; DM_NONCE_LEN], b"history secret", &dm_aad(5))
            .unwrap();

        let dm_msg = |id: MessageId, content: String| Message {
            id,
            channel_id: 5,
            author: 8,
            position_seq: id,
            revision_seq: 1,
            content,
            created_at: 0,
            edited_at: None,
        };

        // Request a page, then deliver it newest-first: the message (position 2)
        // precedes the key agreement (position 1) that protects it.
        let fetch = conn.fetch_history(5, 0, 50);
        let fetch_rid = match &fetch {
            Frame::History { request_id, .. } => *request_id,
            other => panic!("expected History, got {other:?}"),
        };
        let update = conn.handle(Frame::HistoryOk {
            request_id: fetch_rid,
            messages: vec![dm_msg(2, sealed), dm_msg(1, ka_env)],
        });
        match &update.events[..] {
            [ConnectionEvent::HistoryReceived { messages, .. }] => {
                assert_eq!(messages.len(), 1, "the key agreement is not surfaced");
                assert_eq!(messages[0].content, "history secret");
            }
            other => panic!("expected HistoryReceived, got {other:?}"),
        }
    }

    #[test]
    fn dm_channels_are_tracked_from_the_channel_list() {
        let bob = setup_device(b"bob secret");
        let mut conn = connected(&bob);

        // The channel list marks channel 5 as a dm; the connection tracks it for
        // decryption without the client having to open it.
        let list = conn.list_channels();
        let rid = match &list {
            Frame::ListChannels { request_id, .. } => *request_id,
            other => panic!("expected ListChannels, got {other:?}"),
        };
        conn.handle(Frame::ChannelsOk {
            request_id: rid,
            channels: vec![ChannelInfo {
                id: 5,
                kind: ChannelKind::Dm,
                name: None,
                peer: None,
            }],
        });

        // A key agreement then a message in that channel now decrypt: the channel
        // was discovered from the list, not opened.
        let alice_ka = DmKeyAgreement::establish(&bob.dm_public_bytes(), 1).unwrap();
        let ka_env = alice_ka.key_agreement_envelope().unwrap();
        let sealed = alice_ka
            .seal(&[0; DM_NONCE_LEN], b"discovered", &dm_aad(5))
            .unwrap();
        let dm_message = |id: MessageId, content: String| Message {
            id,
            channel_id: 5,
            author: 8,
            position_seq: id,
            revision_seq: 1,
            content,
            created_at: 0,
            edited_at: None,
        };
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            1, ka_env,
        )))));
        assert!(
            update.events.is_empty(),
            "a key agreement surfaces no message"
        );
        let update = conn.handle(Frame::Event(Event::NewMessage(Box::new(dm_message(
            2, sealed,
        )))));
        match &update.events[..] {
            [ConnectionEvent::MessageReceived(m)] => assert_eq!(m.content, "discovered"),
            other => panic!("expected a decrypted MessageReceived, got {other:?}"),
        }
    }

    /// The content of a `Frame::Send`, for asserting on what `send_dm` emits.
    fn send_content(frame: &Frame) -> String {
        match frame {
            Frame::Send { content, .. } => content.clone(),
            other => panic!("expected a Send frame, got {other:?}"),
        }
    }

    #[test]
    fn send_dm_emits_the_key_agreement_and_self_wrap_once_then_seals() {
        let alice = setup_device(b"alice secret");
        let bob = setup_device(b"bob secret");
        let mut conn = connected(&alice);

        // The first send emits the key agreement, the sender's self-wrap, then
        // the sealed message.
        let frames = conn
            .send_dm(5, &bob.dm_public_bytes(), b"hello dm")
            .expect("send_dm");
        assert_eq!(frames.len(), 3, "key agreement + self-wrap + message");
        let ka_env = send_content(&frames[0]);
        let self_env = send_content(&frames[1]);
        let sealed = send_content(&frames[2]);
        assert_eq!(
            dm_content_kind(&ka_env).unwrap(),
            DmContentKind::KeyAgreement
        );
        assert_eq!(
            dm_content_kind(&self_env).unwrap(),
            DmContentKind::SelfAgreement
        );
        assert_eq!(dm_content_kind(&sealed).unwrap(), DmContentKind::Message);

        // Bob (the recipient) recovers the agreement and opens the message under
        // the channel AAD.
        let bob_ka = bob.recover_dm_key_agreement(&ka_env).expect("recover");
        assert_eq!(bob_ka.open(&sealed, &dm_aad(5)).unwrap(), b"hello dm");

        // The second send reuses the agreement: only the message is emitted.
        let frames = conn
            .send_dm(5, &bob.dm_public_bytes(), b"again")
            .expect("send_dm");
        assert_eq!(frames.len(), 1, "the agreement is reused");
        let sealed2 = send_content(&frames[0]);
        assert_eq!(bob_ka.open(&sealed2, &dm_aad(5)).unwrap(), b"again");
    }

    #[test]
    fn a_new_session_recovers_the_send_agreement_from_the_self_wrap() {
        let alice = setup_device(b"alice secret");
        let bob = setup_device(b"bob secret");
        let mut conn = connected(&alice);
        let alice_id = conn.user_id().expect("connected");

        // Alice opens the dm channel with Bob and sends a first message: the
        // key agreement, her self-wrap, and the sealed message go out.
        let open = conn.open_dm(8);
        let rid = match &open {
            Frame::OpenDm { request_id, .. } => *request_id,
            other => panic!("expected OpenDm, got {other:?}"),
        };
        conn.handle(Frame::DmChannel {
            request_id: rid,
            channel_id: 5,
        });
        let frames = conn
            .send_dm(5, &bob.dm_public_bytes(), b"hello dm")
            .expect("send_dm");
        assert_eq!(frames.len(), 3);
        let self_env = send_content(&frames[1]);
        let sealed = send_content(&frames[2]);

        // A *fresh* connection for the same device — a new session — has no
        // cached send agreement. It tracks the channel, then loads a history
        // page whose message precedes the self-wrap that protects it.
        let mut conn2 = connected(&alice);
        let open2 = conn2.open_dm(8);
        let rid2 = match &open2 {
            Frame::OpenDm { request_id, .. } => *request_id,
            other => panic!("expected OpenDm, got {other:?}"),
        };
        conn2.handle(Frame::DmChannel {
            request_id: rid2,
            channel_id: 5,
        });

        let dm_msg = |id: MessageId, content: String| Message {
            id,
            channel_id: 5,
            author: alice_id,
            position_seq: id,
            revision_seq: 1,
            content,
            created_at: 0,
            edited_at: None,
        };
        let fetch = conn2.fetch_history(5, 0, 50);
        let fetch_rid = match &fetch {
            Frame::History { request_id, .. } => *request_id,
            other => panic!("expected History, got {other:?}"),
        };
        // Newest-first: the message (position 2) precedes the self-wrap (position 1).
        let update = conn2.handle(Frame::HistoryOk {
            request_id: fetch_rid,
            messages: vec![dm_msg(2, sealed), dm_msg(1, self_env)],
        });
        match &update.events[..] {
            [ConnectionEvent::HistoryReceived { messages, .. }] => {
                assert_eq!(messages.len(), 1, "the self-wrap is not surfaced");
                assert_eq!(messages[0].content, "hello dm");
            }
            other => panic!("expected HistoryReceived, got {other:?}"),
        }
    }
}

//! The wire envelope: one `Frame` per WebSocket message, bincode-encoded.
//!
//! Each frame is a type tag (the enum variant) plus its payload; RPCs are
//! correlated by `request_id`. Direction is implicit in the variant. See
//! DESIGN.md -> Protocol.

use serde::{Deserialize, Serialize};

use crate::types::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    // ---- server -> client: auth handshake ----
    /// Sent on connect; the client signs this nonce with its device key.
    Challenge {
        nonce: Vec<u8>,
    },
    /// Auth result.
    AuthOk {
        user_id: UserId,
        public_key: DevicePublicKey,
    },
    AuthErr {
        message: String,
    },

    // ---- identity: device authorization history (M4) ----
    /// Client -> server: the device presents its identity history — its genesis
    /// and subsequent pairing / un-pair / root-transfer events. The server folds
    /// the presented events into the authorization state (see the
    /// `harmony-identity` kernel) and replies with [`Frame::IdentityState`].
    /// Presented on every connect (not only by new devices), so it also carries
    /// the device's current revocation state and lets the server reconcile
    /// divergent histories against the full graph it tracks.
    IdentityChain {
        events: Vec<IdentityEvent>,
    },
    /// Server -> client: the folded authorization state for the connecting
    /// device — the current root and the device keys the server associates with
    /// the user. The client renders only this server-confirmed state.
    IdentityState {
        root: DevicePublicKey,
        authorized: Vec<DevicePublicKey>,
    },
    /// Server -> client: the presented identity is unknown to this server —
    /// no user is rooted at the chain's root and the connecting device is not
    /// associated with any known user. The server does not create a user
    /// implicitly: the client decides whether to register the presented
    /// identity ([`Frame::RegisterIdentity`]) or to present a different one
    /// (re-send [`Frame::IdentityChain`]), optionally discovering which of its
    /// other identities the server already knows
    /// ([`Frame::DiscoverIdentities`] / [`Frame::DiscoveryResult`]).
    IdentityUnknown,
    /// Client -> server: in answer to [`Frame::IdentityUnknown`], the device
    /// claims the other identities it hosts — the full chains of the identities
    /// in its vault. The server folds each claim (verifying its signatures),
    /// keeps those whose root is a known user with no recorded un-pair of the
    /// connecting device, and replies with [`Frame::DiscoveryResult`]. Claims
    /// are sent only after an `IdentityUnknown`, so the normal connect path
    /// carries none.
    DiscoverIdentities {
        claims: Vec<Vec<IdentityEvent>>,
    },
    /// Server -> client: the roots of the claimed identities the server knows —
    /// known users with a valid, un-revoked pairing of the connecting device.
    /// Minimal by design: no chains, no state, no user ids. A known member's
    /// current history is never sent to the joiner.
    DiscoveryResult {
        known: Vec<DevicePublicKey>,
    },
    /// Client -> server: explicit consent to register the presented identity on
    /// this server (in answer to [`Frame::IdentityUnknown`]). Idempotent: if a
    /// concurrent registration of the same identity won the race, the server
    /// resolves to the user it created rather than making a second one.
    RegisterIdentity,
    /// Client -> server: push a new identity event — an un-pair, say — for
    /// immediate processing instead of waiting for the device's next connect to
    /// present it. The server folds it into its stored history and reconciles
    /// (an un-pair drops the target device's access and kicks its live
    /// connection), replying with an `Ack` or an `Error`. A push that cannot be
    /// applied now is not lost: the device's next connect presents the full
    /// chain, which carries the event anyway.
    IdentityEvent {
        request_id: RequestId,
        event: IdentityEvent,
    },
    /// Server -> client: the reconnect sync summary — the latest `position_seq`
    /// and this user's last-read seq for every visible channel. Sent right after
    /// `IdentityState` so a client can show unread indicators without fetching
    /// each channel's history (DESIGN.md -> Sync). Not a response to a request,
    /// so it carries no `request_id`.
    SyncSummary {
        channels: Vec<ChannelSummary>,
    },
    /// Server -> client: every user's display handle on this server, sent right
    /// after `SyncSummary` on connect so clients can render names without
    /// fetching each one. Users without a handle are omitted. Not a response to
    /// a request, so it carries no `request_id`.
    HandlesReceived {
        handles: Vec<UserHandle>,
    },
    /// Server -> client: the deployment's TURN relay servers, pushed on connect
    /// so hard-NAT peers can relay media. Sent only when the deployment has a
    /// TURN configured; clients add these to their ICE servers alongside STUN.
    TurnServers {
        servers: Vec<TurnServer>,
    },

    // ---- DM keyserver (M6): publish / fetch users' public DM keys ----
    /// Client -> server: publish (or rotate) this user's public DM key, with the
    /// owner's ML-DSA signature over it. The server stores it and serves it to
    /// other users so they can encrypt DMs to them; it does not verify the
    /// signature (a trusted keyserver — DESIGN.md -> Trust model). The key is
    /// bound to the authenticated connection's user, so a user can only publish
    /// their own.
    PublishDmKey {
        request_id: RequestId,
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Client -> server: fetch another user's published DM key (and its
    /// authentication signature) in order to encrypt a DM to them.
    FetchDmKey {
        request_id: RequestId,
        user_id: UserId,
    },
    /// Server -> client: the requested user's DM key. If they have not published
    /// one, the request is rejected with an `Error` instead.
    DmKeyReceived {
        request_id: RequestId,
        user_id: UserId,
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Client -> server: open (or resume) the direct-message channel with
    /// another user. The server finds the existing `dm` channel for the pair or
    /// creates it and replies with its id; both directions resolve to the same
    /// channel.
    OpenDm {
        request_id: RequestId,
        peer: UserId,
    },
    /// Server -> client: the `dm` channel id for the requested peer, in
    /// response to `OpenDm`.
    DmChannel {
        request_id: RequestId,
        channel_id: ChannelId,
    },

    // ---- client -> server: RPC requests ----
    /// Prove possession of a device key and declare the wire protocol version.
    /// For a new device this registers the user (single-device identity in M1).
    /// The signature is over the nonce from the preceding `Challenge`; the version
    /// lets the server reject an incompatible peer before doing any work.
    Auth {
        version: u32,
        public_key: DevicePublicKey,
        signature: Vec<u8>,
    },
    // ---- client -> server: profile ----
    /// Set this connection's user display handle. The server validates it
    /// (non-empty after trimming, at most 32 characters, no control characters)
    /// and, on success, broadcasts [`Event::HandleChanged`] and acks. Handles
    /// need not be unique — a handle is a display name, not an identifier.
    SetHandle {
        request_id: RequestId,
        handle: String,
    },
    // ---- client -> server: channel management ----
    /// List the channels the client can see. Per-channel visibility gating is
    /// deferred, so this returns every channel.
    ListChannels {
        request_id: RequestId,
    },
    /// Create a channel, gated server-wide by `MANAGE_CHANNELS`. `kind` is
    /// 'text' (voice/dm arrive later).
    CreateChannel {
        request_id: RequestId,
        kind: String,
        name: String,
    },

    /// Send a message; the server assigns position/revision seq and acks.
    Send {
        request_id: RequestId,
        channel_id: ChannelId,
        content: String,
    },
    /// Page history (folded content) ordered by `position_seq`. A
    /// `before_position` of 0 means "start from the latest and page backwards".
    History {
        request_id: RequestId,
        channel_id: ChannelId,
        before_position: PositionSeq,
        limit: u32,
    },
    /// Gap-fill: the messages changed (created/edited/deleted) since a revision.
    GapFill {
        request_id: RequestId,
        channel_id: ChannelId,
        after_revision: RevisionSeq,
    },
    /// Report reading up to a `position_seq` (server-owned last-read).
    ReportRead {
        request_id: RequestId,
        channel_id: ChannelId,
        position_seq: PositionSeq,
    },

    // ---- client -> server: administration (M5) ----
    /// List the server's roles. Informational: any approved user may list them
    /// (the permission layout is not secret; see DESIGN.md -> Administration).
    ListRoles {
        request_id: RequestId,
    },
    /// Grant `role_id` to `user_id`. Gated by `MANAGE_ROLES` and the
    /// edit-below-highest rule: an actor may only grant roles strictly below
    /// their own highest position, so the admin role itself can never be
    /// granted. Effective on the target's next connect (permissions load once
    /// per connection).
    GrantRole {
        request_id: RequestId,
        user_id: UserId,
        role_id: RoleId,
    },
    /// Revoke `role_id` from `user_id` (same gating as `GrantRole`). Revoking
    /// one's own highest role is impossible under that rule, which is what
    /// keeps the single admin from demoting themselves.
    RevokeRole {
        request_id: RequestId,
        user_id: UserId,
        role_id: RoleId,
    },
    /// Create an invite code others can redeem to join. `max_uses` / `ttl_ms`
    /// of `None` mean unlimited uses / no expiry. Gated by `CREATE_INVITES`.
    CreateInvite {
        request_id: RequestId,
        max_uses: Option<u32>,
        ttl_ms: Option<i64>,
    },
    /// List the active (non-revoked) invite codes. Gated by `CREATE_INVITES`.
    ListInvites {
        request_id: RequestId,
    },
    /// Revoke an invite code. Only the code's creator — or an admin — may.
    RevokeInvite {
        request_id: RequestId,
        code: String,
    },
    /// List the users awaiting approval in the waiting room. Gated by `ADMIN`.
    ListPendingUsers {
        request_id: RequestId,
    },
    /// Approve a pending (or previously rejected) user: they regain access at
    /// once. Gated by `ADMIN`.
    ApproveUser {
        request_id: RequestId,
        user_id: UserId,
    },
    /// Reject a user awaiting approval: the account stays blocked and cannot
    /// redeem invites back in. Gated by `ADMIN`.
    RejectUser {
        request_id: RequestId,
        user_id: UserId,
    },
    /// Toggle the waiting room: while on, brand-new users await admin approval
    /// instead of joining directly. Gated by `ADMIN`.
    SetWaitingRoom {
        request_id: RequestId,
        enabled: bool,
    },
    /// Redeem an invite code. Any connected user may redeem; a valid code
    /// lifts a pending user into the server. A rejected account cannot.
    RedeemInvite {
        request_id: RequestId,
        code: String,
    },

    // ---- client -> server: moderation (M5) ----
    /// Delete a message. The author may delete their own; `MODERATE` may
    /// delete anyone's. The delete is a tombstone: history filters it and
    /// gap-fill replays it as a `Change::Deleted`.
    DeleteMessage {
        request_id: RequestId,
        message_id: MessageId,
    },
    /// Disconnect a user. Gated by `MODERATE`; neither the admin nor the
    /// actor themself may be kicked. A kick is not a ban: the user may
    /// reconnect.
    KickUser {
        request_id: RequestId,
        user_id: UserId,
    },
    /// Ban a user: their connection drops and they are refused at the
    /// handshake until unbanned. Gated by `MODERATE`; the admin and the actor
    /// themself may not be banned.
    BanUser {
        request_id: RequestId,
        user_id: UserId,
        reason: String,
    },
    /// Lift a ban. Gated by `ADMIN`.
    UnbanUser {
        request_id: RequestId,
        user_id: UserId,
    },
    /// List the active bans. Gated by `ADMIN`.
    ListBans {
        request_id: RequestId,
    },
    /// Mute a user server-wide: their `Send` RPCs are refused until the mute
    /// expires (or is lifted). `duration_ms` of `None` mutes indefinitely.
    /// Gated by `MODERATE`; the admin and the actor themself may not be muted.
    MuteUser {
        request_id: RequestId,
        user_id: UserId,
        duration_ms: Option<i64>,
    },
    /// Lift a mute. Gated by `ADMIN`.
    UnmuteUser {
        request_id: RequestId,
        user_id: UserId,
    },
    /// Report a user to the moderators: the report lands in the audit log
    /// (`user.reported`) for the moderation view. Any approved user may
    /// report; a user may not report themself.
    ReportUser {
        request_id: RequestId,
        user_id: UserId,
        reason: String,
    },
    /// Page the audit log, newest first, for the moderation view. A
    /// `before_id` of 0 means "start from the latest and page backwards";
    /// the response is ordered by id ascending, mirroring `History`.
    /// Gated by `MODERATE`.
    ListAuditEvents {
        request_id: RequestId,
        before_id: u64,
        limit: u32,
    },

    // ---- client -> server: voice channel membership ----
    /// Join a voice channel. The server records membership and broadcasts
    /// `Event::VoiceMemberJoined`. The joiner is confirmed by that broadcast
    /// (true state), not by a separate response; joining requires `CONNECT` and
    /// a user who is not muted, and a failure is rejected with `Error{request_id}`.
    VoiceJoin {
        request_id: RequestId,
        channel_id: ChannelId,
    },
    /// Leave a voice channel; the server broadcasts `Event::VoiceMemberLeft`.
    VoiceLeave {
        request_id: RequestId,
        channel_id: ChannelId,
    },
    /// List the current members of a voice channel (read-only).
    VoiceMembers {
        request_id: RequestId,
        channel_id: ChannelId,
    },

    // ---- client -> server: WebRTC signaling ----
    /// WebRTC signaling (SDP/ICE) destined for a peer in a channel; requires
    /// `SPEAK` (signaling is the speak mechanism). The server stamps the sender's
    /// authenticated user id and relays to `target`; it never inspects the
    /// payload. Fire-and-forget: there is no ack, and a gated or unroutable
    /// signal is dropped.
    Signal {
        channel_id: ChannelId,
        target: UserId,
        payload: SignalPayload,
    },

    // ---- server -> client: RPC responses ----
    /// The channels the client can see, in response to `ListChannels`.
    ChannelsOk {
        request_id: RequestId,
        channels: Vec<ChannelInfo>,
    },
    /// The newly created channel, in response to `CreateChannel`.
    ChannelCreated {
        request_id: RequestId,
        channel: ChannelInfo,
    },
    SendOk {
        request_id: RequestId,
        message_id: MessageId,
        position_seq: PositionSeq,
        revision_seq: RevisionSeq,
    },
    HistoryOk {
        request_id: RequestId,
        messages: Vec<Message>,
    },
    GapFillOk {
        request_id: RequestId,
        changes: Vec<Change>,
        /// The channel's current revision, so the client can advance its cursor.
        latest_revision: RevisionSeq,
    },
    /// Ack for an RPC with no payload (e.g. `ReportRead`).
    Ack {
        request_id: RequestId,
    },
    /// The current members of a voice channel.
    VoiceMembersOk {
        request_id: RequestId,
        members: Vec<UserId>,
    },
    /// The server's roles, in response to `ListRoles`.
    RolesOk {
        request_id: RequestId,
        roles: Vec<RoleInfo>,
    },
    /// The newly created invite, in response to `CreateInvite`.
    InviteCreated {
        request_id: RequestId,
        invite: InviteInfo,
    },
    /// The active invite codes, in response to `ListInvites`.
    InvitesOk {
        request_id: RequestId,
        invites: Vec<InviteInfo>,
    },
    /// The users awaiting approval, in response to `ListPendingUsers`.
    PendingUsersOk {
        request_id: RequestId,
        users: Vec<PendingUser>,
    },
    /// A page of the audit log, in response to `ListAuditEvents`.
    AuditEventsOk {
        request_id: RequestId,
        events: Vec<AuditEvent>,
    },
    /// The active bans, in response to `ListBans`.
    BansOk {
        request_id: RequestId,
        bans: Vec<BanInfo>,
    },
    /// Error for an RPC, or a connection-level failure.
    Error {
        request_id: Option<RequestId>,
        message: String,
    },

    // ---- server -> client: relayed WebRTC signaling ----
    /// Signaling relayed from another peer. `from` is stamped by the server from
    /// the sender's authenticated identity, so a client cannot spoof it.
    SignalFrom {
        from: UserId,
        channel_id: ChannelId,
        payload: SignalPayload,
    },

    // ---- server -> client: event stream ----
    Event(Event),
}

/// Encode a frame to its wire bytes.
pub fn encode(frame: &Frame) -> Vec<u8> {
    bincode::serialize(frame).expect("serializing a Frame is infallible")
}

/// Decode a frame from its wire bytes.
pub fn decode(bytes: &[u8]) -> Result<Frame, bincode::Error> {
    bincode::deserialize(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_message() -> Message {
        Message {
            id: 1,
            channel_id: 2,
            author: 7,
            position_seq: 3,
            revision_seq: 4,
            content: "hello".into(),
            created_at: 1_000,
            edited_at: None,
        }
    }

    #[test]
    fn identity_frames_round_trip() {
        // A presented chain: a genesis, exercising the identity event enum over
        // the wire. (Structural round-trip only; signature validity is the
        // kernel's concern, verified in `harmony-identity`.)
        let genesis = IdentityEvent::Genesis {
            device_key: vec![1; 1312],
            transfer_commitment: vec![2; 32],
        };
        let chain = Frame::IdentityChain {
            events: vec![genesis],
        };
        assert_eq!(decode(&encode(&chain)).unwrap(), chain);

        let state = Frame::IdentityState {
            root: vec![1; 1312],
            authorized: vec![vec![1; 1312], vec![3; 1312]],
        };
        assert_eq!(decode(&encode(&state)).unwrap(), state);
    }

    #[test]
    fn event_frame_round_trips() {
        let frame = Frame::Event(Event::NewMessage(Box::new(sample_message())));
        let decoded = decode(&encode(&frame)).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn rpc_frame_round_trips() {
        let frame = Frame::Send {
            request_id: 1,
            channel_id: 2,
            content: "hi".into(),
        };
        let decoded = decode(&encode(&frame)).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn gapfill_frame_round_trips() {
        let frame = Frame::GapFillOk {
            request_id: 9,
            changes: vec![
                Change::Upserted(Box::new(sample_message())),
                Change::Deleted {
                    message_id: 5,
                    position_seq: 6,
                    revision_seq: 7,
                },
            ],
            latest_revision: 12,
        };
        let decoded = decode(&encode(&frame)).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn signaling_frames_round_trip() {
        // Client -> server signal, with each payload variant.
        for payload in [
            SignalPayload::Sdp {
                kind: SdpKind::Offer,
                sdp: "v=0\r\n...".into(),
            },
            SignalPayload::IceCandidate {
                candidate: "candidate:1 1 udp 233...".into(),
                sdp_mid: "0".into(),
                sdp_mline_index: 0,
            },
        ] {
            let frame = Frame::Signal {
                channel_id: 2,
                target: 3,
                payload: payload.clone(),
            };
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }

        // Server -> client relayed signal carries the server-stamped sender.
        let frame = Frame::SignalFrom {
            from: 7,
            channel_id: 2,
            payload: SignalPayload::Sdp {
                kind: SdpKind::Answer,
                sdp: "v=0\r\n...".into(),
            },
        };
        assert_eq!(decode(&encode(&frame)).unwrap(), frame);
    }

    #[test]
    fn administration_frames_round_trip() {
        for frame in [
            Frame::ListRoles { request_id: 1 },
            Frame::GrantRole {
                request_id: 2,
                user_id: 3,
                role_id: 4,
            },
            Frame::RevokeRole {
                request_id: 5,
                user_id: 6,
                role_id: 7,
            },
            Frame::CreateInvite {
                request_id: 8,
                max_uses: Some(5),
                ttl_ms: Some(3_600_000),
            },
            Frame::CreateInvite {
                request_id: 9,
                max_uses: None,
                ttl_ms: None,
            },
            Frame::ListInvites { request_id: 10 },
            Frame::RevokeInvite {
                request_id: 11,
                code: "abc123".into(),
            },
            Frame::ListPendingUsers { request_id: 12 },
            Frame::ApproveUser {
                request_id: 13,
                user_id: 14,
            },
            Frame::RejectUser {
                request_id: 15,
                user_id: 16,
            },
            Frame::SetWaitingRoom {
                request_id: 17,
                enabled: true,
            },
            Frame::RedeemInvite {
                request_id: 18,
                code: "def456".into(),
            },
            Frame::RolesOk {
                request_id: 19,
                roles: vec![RoleInfo {
                    id: 1,
                    name: "member".into(),
                    position: 0,
                    permissions: 1 << 7 | 1 << 8 | 1 << 9,
                }],
            },
            Frame::InviteCreated {
                request_id: 20,
                invite: InviteInfo {
                    code: "abc123".into(),
                    creator: 1,
                    created_at: 1_000,
                    expires_at: None,
                    max_uses: Some(5),
                    uses: 0,
                },
            },
            Frame::InvitesOk {
                request_id: 21,
                invites: vec![],
            },
            Frame::PendingUsersOk {
                request_id: 22,
                users: vec![PendingUser {
                    user_id: 7,
                    requested_at: 1_000,
                }],
            },
        ] {
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }
    }

    #[test]
    fn dm_key_frames_round_trip() {
        for frame in [
            Frame::PublishDmKey {
                request_id: 1,
                public_key: vec![0xab; 1184],
                signature: vec![0xcd; 2420],
            },
            Frame::FetchDmKey {
                request_id: 3,
                user_id: 4,
            },
            Frame::DmKeyReceived {
                request_id: 5,
                user_id: 6,
                public_key: vec![0xab; 32],
                signature: vec![0xcd; 64],
            },
            Frame::OpenDm {
                request_id: 6,
                peer: 7,
            },
            Frame::DmChannel {
                request_id: 8,
                channel_id: 9,
            },
        ] {
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }
    }

    #[test]
    fn moderation_frames_round_trip() {
        for frame in [
            Frame::DeleteMessage {
                request_id: 1,
                message_id: 2,
            },
            Frame::KickUser {
                request_id: 3,
                user_id: 4,
            },
            Frame::BanUser {
                request_id: 5,
                user_id: 6,
                reason: "spam".into(),
            },
            Frame::UnbanUser {
                request_id: 7,
                user_id: 8,
            },
            Frame::ListBans { request_id: 9 },
            Frame::MuteUser {
                request_id: 10,
                user_id: 11,
                duration_ms: Some(60_000),
            },
            Frame::MuteUser {
                request_id: 12,
                user_id: 13,
                duration_ms: None,
            },
            Frame::UnmuteUser {
                request_id: 14,
                user_id: 15,
            },
            Frame::ReportUser {
                request_id: 16,
                user_id: 17,
                reason: "harassment".into(),
            },
            Frame::ListAuditEvents {
                request_id: 18,
                before_id: 0,
                limit: 50,
            },
            Frame::AuditEventsOk {
                request_id: 19,
                events: vec![AuditEvent {
                    id: 1,
                    kind: "message.sent".into(),
                    actor: Some(7),
                    target: Some(3),
                    detail: "channel 2".into(),
                    created_at: 1_000,
                }],
            },
            Frame::BansOk {
                request_id: 20,
                bans: vec![BanInfo {
                    user_id: 7,
                    banned_by: 1,
                    banned_at: 1_000,
                    reason: "spam".into(),
                }],
            },
        ] {
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }
    }

    #[test]
    fn voice_membership_frames_round_trip() {
        // Client -> server voice RPCs.
        for frame in [
            Frame::VoiceJoin {
                request_id: 1,
                channel_id: 2,
            },
            Frame::VoiceLeave {
                request_id: 3,
                channel_id: 2,
            },
            Frame::VoiceMembers {
                request_id: 4,
                channel_id: 2,
            },
        ] {
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }

        // Server -> client member list.
        let frame = Frame::VoiceMembersOk {
            request_id: 5,
            members: vec![7, 8, 9],
        };
        assert_eq!(decode(&encode(&frame)).unwrap(), frame);

        // Membership events ride the event stream.
        for event in [
            Event::VoiceMemberJoined {
                user_id: 7,
                channel_id: 2,
            },
            Event::VoiceMemberLeft {
                user_id: 7,
                channel_id: 2,
            },
        ] {
            let frame = Frame::Event(event);
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }
    }
}

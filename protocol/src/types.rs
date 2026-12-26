//! Core wire types shared by server and client.
//!
//! These are the identities and sequence numbers that the sync model is built
//! on (see DESIGN.md -> Data model / Protocol). IDs and sequence numbers are
//! assigned by the server; clients never mint them.

/// Per-server user identity.
pub type UserId = u64;

/// A channel (text / voice / dm). A DM is a `dm`-kind channel.
pub type ChannelId = u64;

/// Stable message identity, invariant across edits.
pub type MessageId = u64;

/// Per-channel, set at creation, never changes: the message's chronological
/// slot. History is ordered by this.
pub type PositionSeq = u64;

/// Per-channel, bumped on every create/edit/delete: the gap-fill change marker.
pub type RevisionSeq = u64;

/// Correlates an RPC with its response.
pub type RequestId = u64;

/// A server role (M5 administration).
pub type RoleId = u64;

// Device-identity types live in the `harmony-identity` crate (the validation
// kernel that owns the event model). Re-exported here so the wire contract has
// a single import point for server and client; the definitions are not
// duplicated. See DESIGN.md -> Identity.
pub use harmony_identity::{DevicePublicKey, EventHash, IdentityEvent, TransferCommitment};

/// A message in its current (folded) state. `content` is plaintext for channel
/// messages and ciphertext for DM messages (E2EE, M6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub channel_id: ChannelId,
    pub author: UserId,
    pub position_seq: PositionSeq,
    pub revision_seq: RevisionSeq,
    pub content: String,
    pub created_at: i64,
    pub edited_at: Option<i64>,
}

/// The kind of a channel. `Dm` channels are end-to-end encrypted and
/// participants-only; clients use the kind to identify them (and track them for
/// decryption) without opening each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ChannelKind {
    Text,
    Voice,
    Dm,
}

impl ChannelKind {
    /// Map a channel-kind string — as stored by the server and sent by clients
    /// — to the enum. Unknown kinds map to [`ChannelKind::Text`].
    pub fn from_stored(s: &str) -> ChannelKind {
        match s {
            "dm" => ChannelKind::Dm,
            "voice" => ChannelKind::Voice,
            _ => ChannelKind::Text,
        }
    }
}

/// A channel as the client sees it. Dm channels are listed only for their two
/// participants; other channels are visible to every connected user.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChannelInfo {
    pub id: ChannelId,
    pub kind: ChannelKind,
    pub name: Option<String>,
    /// For a `dm` channel, the id of the other participant — the front end
    /// needs it to address the channel (for example, to seal a send to the
    /// peer). `None` for every other channel kind.
    pub peer: Option<UserId>,
}

/// Per-channel sync state the server pushes on (re)connect so a client can show
/// unread indicators without fetching each channel's history: the channel's
/// latest assigned `position_seq` and this user's last-read `position_seq`, if
/// any. See DESIGN.md -> Sync.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChannelSummary {
    pub channel_id: ChannelId,
    pub latest_position: PositionSeq,
    pub last_read: Option<PositionSeq>,
}

/// A server role as the client sees it (M5 administration). `permissions` is a
/// `harmony-permissions` bit mask; a user's effective permissions are the union
/// across the roles they hold. `position` orders roles linearly: the
/// edit-below-highest rule lets a user modify roles strictly below their own
/// highest. See DESIGN.md -> Administration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoleInfo {
    pub id: RoleId,
    pub name: String,
    pub position: i64,
    pub permissions: u64,
}

/// An invite code (M5): shareable so others can join, optionally limited by
/// uses and lifetime. `expires_at` / `max_uses` of `None` mean no expiry /
/// unlimited uses.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InviteInfo {
    pub code: String,
    pub creator: UserId,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub max_uses: Option<u32>,
    pub uses: u32,
}

/// A user awaiting approval in the waiting room (M5), with the time they
/// started waiting.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingUser {
    pub user_id: UserId,
    pub requested_at: i64,
}

/// One row of the server's append-only audit log (M5 moderation). `id` is the
/// global monotonic sequence; `actor` is who acted (none for system events),
/// `target` the affected user/message/channel/role where the kind has one,
/// and `detail` a kind-specific human-readable note. See DESIGN.md -> Data
/// model -> `events`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditEvent {
    pub id: u64,
    pub kind: String,
    pub actor: Option<UserId>,
    pub target: Option<u64>,
    pub detail: String,
    pub created_at: i64,
}

/// An active ban (M5 moderation).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BanInfo {
    pub user_id: UserId,
    pub banned_by: UserId,
    pub banned_at: i64,
    pub reason: String,
}

/// A change since a revision cursor, returned by gap-fill. The client applies
/// each to its local view keyed by message id; applying is idempotent and
/// order-independent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Change {
    /// A message that was created or edited; carries current state.
    Upserted(Box<Message>),
    /// A message that was deleted (tombstone).
    Deleted {
        message_id: MessageId,
        position_seq: PositionSeq,
        revision_seq: RevisionSeq,
    },
}

/// A user's display handle on a server (phase 4): the name clients show for
/// that user there. Users who have not set one are absent from the list.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UserHandle {
    pub user_id: UserId,
    pub handle: String,
}

/// A TURN relay server for ICE, with optional credentials. The server pushes
/// these to clients on connect so peers behind a hard (symmetric) NAT can
/// relay media through the deployment's TURN server; STUN alone cannot find a
/// path for them. Credentials are optional — an unauthenticated relay omits
/// them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TurnServer {
    pub url: String,
    pub username: Option<String>,
    pub credential: Option<String>,
}

/// An event-stream push (server -> client). Membership / presence / typing are
/// added in later milestones.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Event {
    NewMessage(Box<Message>),
    Edited(Box<Message>),
    Deleted {
        message_id: MessageId,
        position_seq: PositionSeq,
        revision_seq: RevisionSeq,
    },
    /// A user joined a voice channel. This broadcast — not the join request — is
    /// what tells clients (including the joiner) the membership is real, so a
    /// client renders the member only once this arrives (true state).
    VoiceMemberJoined {
        user_id: UserId,
        channel_id: ChannelId,
    },
    /// A user left a voice channel (voluntarily or by disconnecting).
    VoiceMemberLeft {
        user_id: UserId,
        channel_id: ChannelId,
    },
    /// A user set or changed their display handle. Every connected client
    /// re-renders names for that user when this arrives; the on-connect
    /// counterpart is [`Frame::HandlesReceived`].
    HandleChanged {
        user_id: UserId,
        handle: String,
    },
    /// A dm channel involving this user was opened — by them or by their peer.
    /// Routed **only to the two participants** (the global broadcast would leak
    /// the dm's existence to everyone). The recipient surfaces the channel live
    /// instead of waiting for a refresh; `peer` is the other participant.
    DmChannelOpened {
        channel_id: ChannelId,
        peer: UserId,
    },
}

/// The role an SDP plays in offer/answer negotiation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SdpKind {
    Offer,
    Answer,
}

/// A WebRTC signaling payload relayed between peers (M2 voice/video).
///
/// The server treats this as opaque — it routes signaling but never inspects it.
/// The shape is typed here so the wire contract is self-documenting and stays
/// independent of any one WebRTC implementation's session/candidate types; the
/// client converts to and from whatever the media stack uses.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SignalPayload {
    /// A session description (offer or answer).
    Sdp { kind: SdpKind, sdp: String },
    /// A trickle-ICE candidate, tagged with the media section it belongs to.
    IceCandidate {
        candidate: String,
        sdp_mid: String,
        sdp_mline_index: u32,
    },
}

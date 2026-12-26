//! Harmony wire protocol: the shared contract between server and client.
//!
//! Defines the bincode envelope (`Frame`) and the core types the sync model is
//! built on. See DESIGN.md -> Protocol and Data model.
//!
//! # The true-state convention
//!
//! The server is the single source of truth: clients render only server-confirmed
//! state and never assume a request succeeded. Every state-mutating frame is a
//! *request* the server validates. On success the server broadcasts the canonical
//! state (the [`Event`] stream and the `*Ok` responses); on failure it returns
//! [`Frame::Error`] correlated by the same `request_id`, and the client reverts its
//! pending change. See DESIGN.md -> Protocol -> Requests, approvals, and true state.

pub mod envelope;
pub mod types;

/// The wire protocol version, negotiated at the handshake. A client presents the
/// version it speaks in [`Frame::Auth`]; the server rejects a mismatch rather than
/// guessing at an incompatible envelope. Bump this whenever the `Frame` layout
/// changes in a way an older peer could misread. (A per-message version/migration
/// wrapper is deferred; this handshake check is the v1 mechanism.)
pub const PROTOCOL_VERSION: u32 = 1;

pub use envelope::{decode, encode, Frame};
pub use types::{
    AuditEvent, BanInfo, Change, ChannelId, ChannelInfo, ChannelKind, ChannelSummary,
    DevicePublicKey, Event, EventHash, IdentityEvent, InviteInfo, Message, MessageId, PendingUser,
    PositionSeq, RequestId, RevisionSeq, RoleId, RoleInfo, SdpKind, SignalPayload,
    TransferCommitment, TurnServer, UserHandle, UserId,
};

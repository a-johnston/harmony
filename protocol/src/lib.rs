//! Harmony wire protocol: the shared contract between server and client.
//!
//! Defines the bincode envelope (`Frame`) and the core types the sync model is
//! built on. See DESIGN.md -> Protocol and Data model.

pub mod envelope;
pub mod types;

pub use envelope::{decode, encode, Frame};
pub use types::{
    Change, ChannelId, DevicePublicKey, Event, Message, MessageId, PositionSeq, RequestId,
    RevisionSeq, SdpKind, SignalPayload, UserId,
};

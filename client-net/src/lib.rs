//! Transports for the frontend-agnostic Harmony client library.
//!
//! `harmony-client-lib`'s [`Connection`](harmony_client_lib::Connection) is a
//! pure state machine: you feed it frames and it hands back the frames to send
//! and the events for the front end. This crate supplies the other half — a
//! real WebSocket — and bundles it into a client a thin front-end shell can
//! drive without ever touching a frame or a socket directly.
//!
//! The `Connection` core stays synchronous and I/O-free, so the same design
//! drives a browser WebSocket on web: only the socket plumbing differs. The
//! `desktop` feature (default) provides the tokio/tokio-tungstenite transport
//! for native apps; the `wasm` feature provides the browser-WebSocket
//! transport for web front ends.

use harmony_client_lib::ConnectionEvent;
use harmony_protocol::{Frame, MessageId, PositionSeq, RequestId, RevisionSeq};

/// The server-assigned identity of a sent message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendReceipt {
    pub message_id: MessageId,
    pub position_seq: PositionSeq,
    pub revision_seq: RevisionSeq,
}

/// The request id carried by a client→server correlated request frame.
pub(crate) fn frame_request_id(frame: &Frame) -> RequestId {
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
        Frame::PublishDmKey { request_id, .. } => *request_id,
        Frame::FetchDmKey { request_id, .. } => *request_id,
        Frame::OpenDm { request_id, .. } => *request_id,
        Frame::SetHandle { request_id, .. } => *request_id,
        Frame::IdentityEvent { request_id, .. } => *request_id,
        other => panic!("frame is not a correlated request: {other:?}"),
    }
}

/// The request id of a server event that answers an RPC, if it is one.
pub(crate) fn correlated_request_id(event: &ConnectionEvent) -> Option<RequestId> {
    match event {
        ConnectionEvent::SendAcknowledged { request_id, .. } => Some(*request_id),
        ConnectionEvent::HistoryReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::GapFillReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::ReadAcknowledged { request_id } => Some(*request_id),
        ConnectionEvent::VoiceMembersReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::ChannelsReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::ChannelCreated { request_id, .. } => Some(*request_id),
        ConnectionEvent::DmKeyReceived { request_id, .. } => Some(*request_id),
        ConnectionEvent::DmChannelOpened { request_id, .. } => Some(*request_id),
        ConnectionEvent::RequestFailed { request_id, .. } => Some(*request_id),
        _ => None,
    }
}

#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "wasm")]
mod wasm;
// Voice session policy (target-neutral) plus the platform media backends; the
// web backend is wasm-only, the desktop backend lands with M10's desktop voice.
mod voice;
// The file-based pairing exchange needs a filesystem, so it is native-only.
#[cfg(not(target_arch = "wasm32"))]
mod pairing;
// Device persistence: a device file (desktop) or localStorage (web).
mod store;
// The client-side list of servers the user has joined.
mod registry;
// User-configurable settings, persisted like the device and registry.
mod settings;
// Always-on connections to every joined server, merged into one event stream.
mod pool;

#[cfg(feature = "desktop")]
pub use desktop::DesktopConnection;
#[cfg(not(target_arch = "wasm32"))]
pub use pairing::{read_blob, write_blob, ACCEPT_BLOB, CONFIRM_BLOB, OFFER_BLOB};
pub use pool::ServerPool;
pub use registry::{JoinedServer, ServerEntryId, ServerRegistry};
pub use settings::{Settings, Theme};
pub use store::{
    load_device, load_or_create_device, load_or_create_vault, load_registry, load_settings,
    load_vault, save_device, save_registry, save_settings, save_vault,
};
#[cfg(feature = "desktop")]
pub use voice::DesktopVoiceBackend;
pub use voice::{VoiceBackend, VoiceSession};
#[cfg(feature = "wasm")]
pub use wasm::WebConnection;

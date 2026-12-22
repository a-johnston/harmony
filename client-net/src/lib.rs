//! Desktop transport for the frontend-agnostic Harmony client library.
//!
//! `harmony-client-lib`'s [`Connection`](harmony_client_lib::Connection) is a
//! pure state machine: you feed it frames and it hands back the frames to send
//! and the events for the front end. This crate supplies the other half — a
//! real WebSocket — and bundles it into a client a thin front-end shell can
//! drive without ever touching a frame or a socket directly.
//!
//! The `Connection` core stays synchronous and I/O-free, so the same design can
//! drive a browser WebSocket on web: only the socket plumbing differs.

mod desktop;

pub use desktop::{DesktopConnection, SendReceipt};

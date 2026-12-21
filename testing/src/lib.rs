//! Shared test infrastructure for Harmony.
//!
//! Two reusable pieces live here so the server, media, and end-to-end tests do
//! not each carry their own copy:
//!
//! - [`ws`]: a minimal WebSocket client that performs the device-key auth
//!   handshake and then sends/receives protocol frames.
//! - [`webrtc`]: peer-connection setup helpers (media engine, event handler,
//!   track/sender wiring) for driving real `webrtc-rs` peers in tests.
//!
//! This crate is test-only; nothing in the production dependency graph links it.

pub mod webrtc;
pub mod ws;

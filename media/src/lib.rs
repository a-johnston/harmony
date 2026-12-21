//! Harmony media: the WebRTC p2p path for voice / video / screen share (M2+).
//!
//! Currently a proof-of-concept crate validating that two peers can establish a
//! p2p WebRTC connection and flow media under our tokio runtime. The capture /
//! encode / render logic and the server-signaling integration will land here as
//! M2 is built out; see `tests/` for the PoC.

//! File-based pairing-exchange transport.
//!
//! Pairing is fundamentally a file exchange: the two devices seal their
//! [`PairingSession`](harmony_client_lib) blobs — offer, accept, confirm — and
//! move them between themselves by hand (a USB stick, a QR code, a shared
//! folder). The cryptography, the state machine, and the counterparty binding
//! all live in `harmony-client-lib`; this module is only the crudest possible
//! transport, reading and writing those sealed blobs to disk.
//!
//! Two properties fall out of where the blobs are sealed rather than here:
//!
//! - The server is never in this path, so it cannot sign, substitute, or forge
//!   any step of the exchange.
//! - Each blob is sealed to the counterparty's keys and the pairing's signing
//!   bytes, so no signature in one blob verifies against a different device or
//!   a different pairing.
//!
//! Available on native targets only; a browser has no filesystem, so the web
//! front end pairs through a different channel (a future trusted-server bridge,
//! which likewise must never sign).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

/// Conventional file name for the joiner's `Offer` blob.
pub const OFFER_BLOB: &str = "harmony-offer.bin";
/// Conventional file name for the anchor's `Accept` blob.
pub const ACCEPT_BLOB: &str = "harmony-accept.bin";
/// Conventional file name for the joiner's `Confirm` blob.
pub const CONFIRM_BLOB: &str = "harmony-confirm.bin";

/// Write a pairing blob to `path`, replacing any previous contents.
pub fn write_blob(path: &Path, blob: &[u8]) -> Result<()> {
    fs::write(path, blob).with_context(|| format!("write pairing blob to {}", path.display()))
}

/// Read a pairing blob previously written by [`write_blob`].
pub fn read_blob(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("read pairing blob from {}", path.display()))
}

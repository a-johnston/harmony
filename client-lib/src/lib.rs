//! Harmony client library — the frontend-agnostic client-side logic.
//!
//! This crate holds the security-critical client behavior: device identity
//! (setup and the transfer-key derivation), the pairing exchange, and signing
//! of identity events. It is deliberately pure — no UI framework, no I/O, no
//! async runtime — so the logic can be analyzed and tested in isolation, the
//! same way the identity kernel's fold is. A dioxus (or other) front end is a
//! thin layer over this crate: it collects the device secret, surfaces the
//! confirmations this library requires, moves protocol blobs between devices,
//! and renders results. Nothing security-bearing lives in the front end.

mod connection;
mod device;
mod dm;
mod pairing;
mod vault;

pub use connection::{Connection, ConnectionEvent, ConnectionUpdate, IdentityInfo};
pub use device::{setup_device, Device};
pub use dm::{dm_aad, dm_content_kind, DmContentKind, DmKeyAgreement, DM_NONCE_LEN};
pub use pairing::{PairingError, PairingSession, PeerInfo, RootChoice};
pub use vault::{IdentityRole, IdentityVault, VaultEntry};

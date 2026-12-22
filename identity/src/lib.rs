//! Harmony identity validation kernel.
//!
//! A device's authorization history is a **hash-chained event log forming a
//! DAG**: a per-device unsigned [genesis](IdentityEvent::Genesis) naming the
//! device key and its transfer-key commitment, then co-signed
//! [merge-commits](IdentityEvent::Pairing), un-pairs, and root transfers, each
//! linked to its parent(s) by hash. Folding that history answers the one
//! question a server needs: **which device keys does it associate with this
//! user?** — the devices reachable from the current root.
//!
//! This crate is deliberately pure (no `sqlx`, no `tokio`, no application
//! logic) so the security-critical fold can be analyzed and tested in isolation.
//! The server's key-server silo calls into it; it does not embed the fold. See
//! DESIGN.md -> Identity and the M4 ledger.
//!
//! # Guarantees and their limits
//!
//! Hash-chaining gives tamper *detection* with localization: editing, dropping,
//! or reordering an event breaks every descendant's link, and divergent
//! histories have a locatable fork point. It does **not** give causal ordering
//! (only ancestry), and it does **not** adjudicate genuinely conflicting valid
//! events — a tampered root device emitting two mutually-exclusive transfers is
//! the Byzantine boundary, mitigated operationally (eager sync, sync-failure
//! warnings), not cryptographically. Validity is checked at *acceptance time*
//! against the current state, not against an event's ancestry.

mod event;
mod fold;

pub use event::{DevicePublicKey, EventHash, IdentityEvent, TransferCommitment};
pub use fold::{fold, ChainState, FoldError};

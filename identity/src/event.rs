//! Identity event types and their canonical hashing / signing.
//!
//! The authorization history of a user is a hash-chained event log forming a
//! DAG. Every event is content-addressed — `event_hash = SHA-256(canonical
//! event)` — and each event carries the hash(es) of its parent(s), so editing,
//! dropping, or reordering any event breaks every descendant's link and the
//! fork point is locatable. See DESIGN.md -> Identity and the M4 ledger.
//!
//! The canonical encoding is bincode over these fixed types. The `signing_bytes`
//! (what a signer signs) deliberately exclude the signature(s); the
//! `event_hash` (identity) covers the full event including signatures. Both mix
//! a domain-separation tag so a signature produced for one kind of event can
//! never be replayed as another.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A device public key (encoded ML-DSA-44). Variable length on the wire; kept
/// as a byte vector so an identity decision never rests on a fixed key size.
pub type DevicePublicKey = Vec<u8>;

/// The public half of a device's transfer key, derived from the device secret
/// (`KDF(secret, device_key)`, memory-hard). Committed in the device's genesis;
/// the server verifies transfer-key signatures against it without ever seeing
/// the secret.
pub type TransferCommitment = Vec<u8>;

/// A content-addressed event hash (SHA-256 over the canonical event bytes).
pub type EventHash = Vec<u8>;

/// Domain-separation tags mixed into each *signed* event's signing payload, so a
/// signature produced for one kind of event can never be replayed as another.
/// (Genesis is an unsigned anchor and has no signing payload.)
const PAIRING_CONTEXT: &[u8] = b"harmony-identity/pairing/v1";
const UNPAIR_CONTEXT: &[u8] = b"harmony-identity/unpair/v1";
const TRANSFER_CONTEXT: &[u8] = b"harmony-identity/transfer/v1";

/// One event in a user's identity history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityEvent {
    /// A device's own root: names the device key and its transfer commitment.
    ///
    /// The unsigned trust anchor — there is no earlier key to sign with. Each
    /// device allocates exactly one, at setup, before it is shared with any
    /// server or linked to another device. The most-trusted moment in the
    /// model: the device attests only to itself and makes no claim about any
    /// other device.
    Genesis {
        device_key: DevicePublicKey,
        transfer_commitment: TransferCommitment,
    },
    /// Merge-commit joining two device histories: *"paired D1 and D2, treating
    /// D1 as root device."*
    ///
    /// Two parents (the effective heads of the two histories being joined,
    /// possibly just two genesis events) and an explicit root. Co-signed by
    /// both devices so the named root is non-disputable. Because it is anchored
    /// to specific parent hashes, it cannot be re-added after a later un-pair:
    /// re-pairing would require a new event with different parents, and these
    /// signatures will not verify against it.
    ///
    /// Each device signs [`IdentityEvent::signing_bytes`] twice: once with its
    /// device key (proving possession) and once with its transfer key (proving
    /// it also knows the device secret). A thief with an unlocked device has
    /// the device key but not the secret, so cannot produce the transfer
    /// signature.
    Pairing {
        /// The two joined histories' heads.
        parents: [EventHash; 2],
        /// The two devices being paired.
        device_a: DevicePublicKey,
        device_b: DevicePublicKey,
        /// The device treated as root after this pairing.
        root: DevicePublicKey,
        /// `device_a`'s device-key signature over [`IdentityEvent::signing_bytes`].
        signature_a: Vec<u8>,
        /// `device_b`'s device-key signature over [`IdentityEvent::signing_bytes`].
        signature_b: Vec<u8>,
        /// `device_a`'s transfer-key signature over the same bytes.
        transfer_signature_a: Vec<u8>,
        /// `device_b`'s transfer-key signature over the same bytes.
        transfer_signature_b: Vec<u8>,
    },
    /// Revoke a device: *"un-pair D2."* A single-parent commit appended to the
    /// current head. Removing D2 isolates anything reachable only through D2
    /// (transitive un-pair falls out of the reachability fold — no explicit
    /// descendant events are needed).
    Unpair {
        /// The head this commit extends.
        parent: EventHash,
        /// The device being unpaired.
        target: DevicePublicKey,
        /// The device signing (must be authorized at acceptance).
        signer: DevicePublicKey,
        /// `signer`'s device-key signature over [`IdentityEvent::signing_bytes`].
        signature: Vec<u8>,
        /// `signer`'s transfer-key signature over the same bytes (proves the
        /// signer knows the secret, not just the device key).
        transfer_signature: Vec<u8>,
    },
    /// Move the root to another device. A single-parent commit; only the
    /// current root may sign it.
    RootTransfer {
        /// The head this commit extends.
        parent: EventHash,
        /// The device becoming root.
        new_root: DevicePublicKey,
        /// The signing device (must be the current root).
        signer: DevicePublicKey,
        /// `signer`'s device-key signature over [`IdentityEvent::signing_bytes`].
        signature: Vec<u8>,
        /// `signer`'s transfer-key signature over the same bytes (proves the
        /// root knows the secret, not just the device key).
        transfer_signature: Vec<u8>,
    },
}

impl IdentityEvent {
    /// The bytes the signer(s) sign — the canonical event content with the
    /// signature(s) removed, prefixed with a domain-separation tag.
    ///
    /// `None` for [`IdentityEvent::Genesis`], which is an unsigned trust
    /// anchor. A merge-commit is signed by both devices over the *same* bytes.
    pub fn signing_bytes(&self) -> Option<Vec<u8>> {
        match self {
            Self::Genesis { .. } => None,
            Self::Pairing {
                parents,
                device_a,
                device_b,
                root,
                ..
            } => Some(signed(
                PAIRING_CONTEXT,
                &(parents, device_a, device_b, root),
            )),
            Self::Unpair {
                parent,
                target,
                signer,
                ..
            } => Some(signed(UNPAIR_CONTEXT, &(parent, target, signer))),
            Self::RootTransfer {
                parent,
                new_root,
                signer,
                ..
            } => Some(signed(TRANSFER_CONTEXT, &(parent, new_root, signer))),
        }
    }

    /// The content-addressed hash of the full event (signatures included). This
    /// is the event's identity: parents link to it, and a tampered event no
    /// longer hashes to what its children reference.
    pub fn event_hash(&self) -> EventHash {
        let bytes = bincode::serialize(self).expect("serializing an IdentityEvent is infallible");
        Sha256::digest(&bytes).to_vec()
    }

    /// The parent hashes this event links to (empty for [`Genesis`]). Chain
    /// integrity requires each to already be known.
    pub fn parent_hashes(&self) -> Vec<&EventHash> {
        match self {
            Self::Genesis { .. } => Vec::new(),
            Self::Pairing { parents, .. } => parents.iter().collect(),
            Self::Unpair { parent, .. } => vec![parent],
            Self::RootTransfer { parent, .. } => vec![parent],
        }
    }
}

/// Concatenate a domain tag with the bincode encoding of `payload`. The tag is
/// what makes a signature over one event kind unverifiable as another, even if
/// the payloads happened to share bytes.
fn signed<T: Serialize>(context: &[u8], payload: &T) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(context.len() + 64);
    bytes.extend_from_slice(context);
    let payload_bytes =
        bincode::serialize(payload).expect("serializing a signing payload is infallible");
    bytes.extend_from_slice(&payload_bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pairing() -> IdentityEvent {
        IdentityEvent::Pairing {
            parents: [vec![1; 32], vec![2; 32]],
            device_a: vec![10; 1312],
            device_b: vec![11; 1312],
            root: vec![10; 1312],
            signature_a: vec![0xa; 16],
            signature_b: vec![0xb; 16],
            transfer_signature_a: vec![0xc; 16],
            transfer_signature_b: vec![0xd; 16],
        }
    }

    #[test]
    fn event_hash_is_stable_and_signature_sensitive() {
        let event = sample_pairing();
        assert_eq!(
            event.event_hash(),
            event.event_hash(),
            "hash is deterministic"
        );

        let mut tampered = event.clone();
        if let IdentityEvent::Pairing { signature_b, .. } = &mut tampered {
            signature_b[0] ^= 0xff;
        }
        assert_ne!(
            event.event_hash(),
            tampered.event_hash(),
            "changing a signature changes the event identity"
        );
    }

    #[test]
    fn signing_bytes_exclude_the_signatures() {
        let mut event = sample_pairing();
        let before = event.signing_bytes().expect("pairing signs");
        // Mutate all four signatures; the signing payload must not budge.
        if let IdentityEvent::Pairing {
            signature_a,
            signature_b,
            transfer_signature_a,
            transfer_signature_b,
            ..
        } = &mut event
        {
            signature_a[0] ^= 0xff;
            signature_b[0] ^= 0xff;
            transfer_signature_a[0] ^= 0xff;
            transfer_signature_b[0] ^= 0xff;
        }
        let after = event.signing_bytes().expect("pairing signs");
        assert_eq!(before, after, "signing bytes ignore the signatures");
    }

    #[test]
    fn domain_tags_differ_across_event_kinds() {
        let unpair = IdentityEvent::Unpair {
            parent: vec![1; 32],
            target: vec![9; 1312],
            signer: vec![10; 1312],
            signature: vec![0xc; 16],
            transfer_signature: vec![0xd; 16],
        };
        let transfer = IdentityEvent::RootTransfer {
            parent: vec![1; 32],
            new_root: vec![9; 1312],
            signer: vec![10; 1312],
            signature: vec![0xc; 16],
            transfer_signature: vec![0xd; 16],
        };
        // Same fields, different kinds: the tags must keep the payloads apart.
        assert_ne!(unpair.signing_bytes(), transfer.signing_bytes());
    }

    #[test]
    fn genesis_has_no_signing_bytes_but_hashes() {
        let genesis = IdentityEvent::Genesis {
            device_key: vec![7; 1312],
            transfer_commitment: vec![8; 32],
        };
        assert!(genesis.signing_bytes().is_none());
        assert_eq!(genesis.event_hash().len(), 32);
        assert!(genesis.parent_hashes().is_empty());
    }
}

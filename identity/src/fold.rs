//! Folding an identity event history into the devices a server associates with
//! a user.
//!
//! The fold is the security-critical core, so it lives here — a pure function
//! over a slice of [`IdentityEvent`] with no I/O — and is exercised against
//! adversarial graph shapes in the tests below. The server's key-server silo
//! calls [`fold`]; it never reimplements it.
//!
//! # Model
//!
//! Authorization history is a DAG of events. The fold rebuilds an *authorization
//! graph* (nodes = device keys, an edge where one device authorized another) and
//! answers the only question that matters: **which device keys are reachable
//! from the root?** Those are the devices associated with the user. Un-pairing a
//! device removes it and isolates anything reachable only through it; a later
//! edge from the root re-authorizes an isolated device. Authorization is a
//! property of the *current* graph, not a one-way blacklist.
//!
//! # Validity
//!
//! Events are applied in acceptance order. An event is accepted only if:
//! - every parent hash it references is already known (chain integrity), and
//! - its device-key signature(s) verify, and
//! - its transfer-key signature(s) verify against the signer's
//!   genesis-committed transfer key — proving the signer knows the device
//!   *secret*, not merely the device key, and
//! - its signer was authorized *at the moment of acceptance* — checked against
//!   the state built from previously accepted events, **not** the event's own
//!   ancestry. An event signed by a device that has since been un-paired is
//!   therefore rejected if it arrives after the un-pair.
//!
//! The transfer-key proof is what raises the bar from "holds the device key" to
//! "knows the device secret": the transfer key is derived from the secret via a
//! memory-hard KDF (`harmony_crypto::transfer_key_from_secret`), so a thief with
//! an unlocked device — device key, not secret — cannot produce a valid transfer
//! signature. And because a device is *defined by* its genesis, a second genesis
//! for the same device is rejected rather than allowed to overwrite the committed
//! transfer key.

use std::collections::{HashMap, HashSet};

use crate::event::{DevicePublicKey, EventHash, IdentityEvent, TransferCommitment};

/// The result of folding a history: the current root and the set of device keys
/// reachable from it (the devices associated with the user).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    pub root: DevicePublicKey,
    pub authorized: HashSet<DevicePublicKey>,
}

/// Why a fold rejected the history. The index is the position of the offending
/// event in the input slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoldError {
    /// An event referenced a parent hash that is not in the history.
    UnknownParent { index: usize },
    /// A signature did not verify against the signer's stated key.
    BadSignature { index: usize },
    /// The signing device was not authorized at acceptance time.
    Unauthorized { index: usize },
    /// The root device cannot be un-paired.
    UnpairRoot { index: usize },
    /// The history contains no genesis, so there is no root.
    MissingGenesis,
    /// A genesis was presented for a device that already committed a transfer
    /// key. A device is defined by its genesis; replacing the commitment is
    /// invalid, so this is rejected rather than overwritten.
    ConflictingGenesis { index: usize },
    /// An event's signer has no committed transfer key in the history (no
    /// genesis), so its transfer-key signature cannot be verified.
    MissingCommitment { index: usize },
}

impl std::fmt::Display for FoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownParent { index } => {
                write!(
                    f,
                    "event {index} references a parent hash not in the history"
                )
            }
            Self::BadSignature { index } => write!(f, "event {index} has an invalid signature"),
            Self::Unauthorized { index } => {
                write!(
                    f,
                    "event {index} is signed by a device that is not authorized"
                )
            }
            Self::UnpairRoot { index } => write!(f, "event {index} attempts to un-pair the root"),
            Self::MissingGenesis => write!(f, "the history contains no genesis event"),
            Self::ConflictingGenesis { index } => write!(
                f,
                "event {index} is a genesis for a device that already committed a transfer key"
            ),
            Self::MissingCommitment { index } => write!(
                f,
                "event {index} is signed by a device with no committed transfer key"
            ),
        }
    }
}

impl std::error::Error for FoldError {}

/// The mutable state the fold builds: the authorization graph, the current root,
/// each device's committed transfer key, and the set of event hashes seen so far
/// (for chain-integrity checks).
struct AuthGraph {
    /// Undirected adjacency: device -> devices it authorized / was authorized by.
    edges: HashMap<DevicePublicKey, HashSet<DevicePublicKey>>,
    root: Option<DevicePublicKey>,
    commitments: HashMap<DevicePublicKey, TransferCommitment>,
    known_hashes: HashSet<EventHash>,
}

impl AuthGraph {
    fn new() -> Self {
        Self {
            edges: HashMap::new(),
            root: None,
            commitments: HashMap::new(),
            known_hashes: HashSet::new(),
        }
    }

    /// Every device reachable from the current root (the root included). Empty
    /// if there is no root yet.
    fn reachable(&self) -> HashSet<DevicePublicKey> {
        let mut visited = HashSet::new();
        let Some(root) = self.root.as_ref() else {
            return visited;
        };
        let mut stack = vec![root.clone()];
        while let Some(node) = stack.pop() {
            if visited.insert(node.clone()) {
                if let Some(neighbors) = self.edges.get(&node) {
                    stack.extend(neighbors.iter().cloned());
                }
            }
        }
        visited
    }

    /// Is `device` associated with the user (reachable from root)?
    fn is_authorized(&self, device: &DevicePublicKey) -> bool {
        self.reachable().contains(device)
    }

    fn add_edge(&mut self, a: &DevicePublicKey, b: &DevicePublicKey) {
        self.edges.entry(a.clone()).or_default().insert(b.clone());
        self.edges.entry(b.clone()).or_default().insert(a.clone());
    }

    /// Remove a device and every edge incident to it, isolating its former
    /// neighbors if this was their only path to the root.
    fn remove_device(&mut self, device: &DevicePublicKey) {
        self.edges.remove(device);
        for neighbors in self.edges.values_mut() {
            neighbors.remove(device);
        }
    }
}

/// Fold a history (in acceptance order) into the current [`ChainState`].
///
/// Returns [`FoldError`] naming the first event that fails chain integrity,
/// signature, or acceptance-time authorization.
pub fn fold(events: &[IdentityEvent]) -> Result<ChainState, FoldError> {
    let mut graph = AuthGraph::new();
    for (index, event) in events.iter().enumerate() {
        apply(&mut graph, event, index)?;
    }
    let root = graph.root.clone().ok_or(FoldError::MissingGenesis)?;
    Ok(ChainState {
        root,
        authorized: graph.reachable(),
    })
}

/// Validate one event against the current graph and apply its effects.
fn apply(graph: &mut AuthGraph, event: &IdentityEvent, index: usize) -> Result<(), FoldError> {
    // Chain integrity: every referenced parent must already be known.
    for parent in event.parent_hashes() {
        if !graph.known_hashes.contains(parent) {
            return Err(FoldError::UnknownParent { index });
        }
    }

    match event {
        IdentityEvent::Genesis {
            device_key,
            transfer_commitment,
        } => {
            // A device is defined by its genesis. A second genesis for a device
            // that already committed a transfer key is rejected, not allowed to
            // overwrite the commitment — otherwise an authorized device could
            // re-issue a genesis carrying its own transfer key and impersonate
            // the device once transfer proofs are enforced.
            if graph.commitments.contains_key(device_key) {
                return Err(FoldError::ConflictingGenesis { index });
            }
            graph
                .commitments
                .insert(device_key.clone(), transfer_commitment.clone());
            // The first genesis bootstraps the root; later ones only add devices
            // (a lone device is its own root until a pairing says otherwise).
            if graph.root.is_none() {
                graph.root = Some(device_key.clone());
            }
        }
        IdentityEvent::Pairing {
            device_a,
            device_b,
            root,
            signature_a,
            signature_b,
            transfer_signature_a,
            transfer_signature_b,
            ..
        } => {
            let signing = event
                .signing_bytes()
                .expect("a pairing always has signing bytes");
            if !harmony_crypto::verify(device_a, &signing, signature_a) {
                return Err(FoldError::BadSignature { index });
            }
            if !harmony_crypto::verify(device_b, &signing, signature_b) {
                return Err(FoldError::BadSignature { index });
            }
            // At least one pairing device must already be authorized: a pairing
            // is how a *new* device joins, so one side is necessarily new, but
            // the event must be vouched for by a device the user already trusts.
            if !graph.is_authorized(device_a) && !graph.is_authorized(device_b) {
                return Err(FoldError::Unauthorized { index });
            }
            // Both devices must also prove they know the device secret, via a
            // transfer-key signature over the same bytes.
            verify_transfer(graph, device_a, &signing, transfer_signature_a, index)?;
            verify_transfer(graph, device_b, &signing, transfer_signature_b, index)?;
            graph.add_edge(device_a, device_b);
            graph.root = Some(root.clone());
        }
        IdentityEvent::Unpair {
            target,
            signer,
            signature,
            transfer_signature,
            ..
        } => {
            let signing = event
                .signing_bytes()
                .expect("an un-pair always has signing bytes");
            if !harmony_crypto::verify(signer, &signing, signature) {
                return Err(FoldError::BadSignature { index });
            }
            if !graph.is_authorized(signer) {
                return Err(FoldError::Unauthorized { index });
            }
            verify_transfer(graph, signer, &signing, transfer_signature, index)?;
            if graph.root.as_ref() == Some(target) {
                return Err(FoldError::UnpairRoot { index });
            }
            graph.remove_device(target);
        }
        IdentityEvent::RootTransfer {
            new_root,
            signer,
            signature,
            transfer_signature,
            ..
        } => {
            let signing = event
                .signing_bytes()
                .expect("a root transfer always has signing bytes");
            if !harmony_crypto::verify(signer, &signing, signature) {
                return Err(FoldError::BadSignature { index });
            }
            // Only the current root may move the root.
            if graph.root.as_ref() != Some(signer) {
                return Err(FoldError::Unauthorized { index });
            }
            verify_transfer(graph, signer, &signing, transfer_signature, index)?;
            graph.root = Some(new_root.clone());
        }
    }

    graph.known_hashes.insert(event.event_hash());
    Ok(())
}

/// Verify a transfer-key signature against the signer's genesis-committed
/// transfer key. The commitment must already be in the graph (the signer's
/// genesis was accepted earlier); a signer with no committed transfer key cannot
/// prove secret knowledge, so this is rejected.
fn verify_transfer(
    graph: &AuthGraph,
    device: &DevicePublicKey,
    signing: &[u8],
    transfer_signature: &[u8],
    index: usize,
) -> Result<(), FoldError> {
    let commitment = graph
        .commitments
        .get(device)
        .ok_or(FoldError::MissingCommitment { index })?;
    if !harmony_crypto::verify(commitment, signing, transfer_signature) {
        return Err(FoldError::BadSignature { index });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use harmony_crypto::{generate_signing_key, public_key_bytes, sign};

    use super::*;

    /// A device stand-in: its device signing key, its transfer signing key, and
    /// the encoded public keys for both.
    struct Device {
        key: harmony_crypto::DeviceSigningKey,
        public: DevicePublicKey,
        transfer_key: harmony_crypto::DeviceSigningKey,
        transfer_public: DevicePublicKey,
    }

    impl Device {
        fn new() -> Self {
            let key = generate_signing_key();
            let public = public_key_bytes(&key);
            let transfer_key = generate_signing_key();
            let transfer_public = public_key_bytes(&transfer_key);
            Self {
                key,
                public,
                transfer_key,
                transfer_public,
            }
        }
    }

    fn genesis(device: &Device) -> IdentityEvent {
        IdentityEvent::Genesis {
            device_key: device.public.clone(),
            transfer_commitment: device.transfer_public.clone(),
        }
    }

    /// Build a pairing merge-commit joining `a` and `b`, with `root` named and
    /// `h1`/`h2` as the two parent hashes (already in the history), co-signed by
    /// both devices. Hashes are taken by reference so callers keep ownership.
    fn pairing(
        a: &Device,
        b: &Device,
        root: &DevicePublicKey,
        h1: &EventHash,
        h2: &EventHash,
    ) -> IdentityEvent {
        let signing = IdentityEvent::Pairing {
            parents: [h1.clone(), h2.clone()],
            device_a: a.public.clone(),
            device_b: b.public.clone(),
            root: root.clone(),
            signature_a: vec![],
            signature_b: vec![],
            transfer_signature_a: vec![],
            transfer_signature_b: vec![],
        }
        .signing_bytes()
        .expect("a pairing always has signing bytes");
        IdentityEvent::Pairing {
            parents: [h1.clone(), h2.clone()],
            device_a: a.public.clone(),
            device_b: b.public.clone(),
            root: root.clone(),
            signature_a: sign(&a.key, &signing),
            signature_b: sign(&b.key, &signing),
            transfer_signature_a: sign(&a.transfer_key, &signing),
            transfer_signature_b: sign(&b.transfer_key, &signing),
        }
    }

    fn unpair(signer: &Device, target: &DevicePublicKey, parent: &EventHash) -> IdentityEvent {
        let signing = IdentityEvent::Unpair {
            parent: parent.clone(),
            target: target.clone(),
            signer: signer.public.clone(),
            signature: vec![],
            transfer_signature: vec![],
        }
        .signing_bytes()
        .expect("an un-pair always has signing bytes");
        IdentityEvent::Unpair {
            parent: parent.clone(),
            target: target.clone(),
            signer: signer.public.clone(),
            signature: sign(&signer.key, &signing),
            transfer_signature: sign(&signer.transfer_key, &signing),
        }
    }

    fn root_transfer(
        signer: &Device,
        new_root: &DevicePublicKey,
        parent: &EventHash,
    ) -> IdentityEvent {
        let signing = IdentityEvent::RootTransfer {
            parent: parent.clone(),
            new_root: new_root.clone(),
            signer: signer.public.clone(),
            signature: vec![],
            transfer_signature: vec![],
        }
        .signing_bytes()
        .expect("a root transfer always has signing bytes");
        IdentityEvent::RootTransfer {
            parent: parent.clone(),
            new_root: new_root.clone(),
            signer: signer.public.clone(),
            signature: sign(&signer.key, &signing),
            transfer_signature: sign(&signer.transfer_key, &signing),
        }
    }

    fn set(items: &[&DevicePublicKey]) -> HashSet<DevicePublicKey> {
        items.iter().map(|k| (*k).clone()).collect()
    }

    #[test]
    fn a_lone_genesis_is_its_own_root() {
        let d1 = Device::new();
        let state = fold(&[genesis(&d1)]).unwrap();
        assert_eq!(state.root, d1.public);
        assert_eq!(state.authorized, set(&[&d1.public]));
    }

    #[test]
    fn a_pairing_with_an_unknown_parent_is_rejected() {
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        // A pairing whose parent hash was never seen.
        let bogus = vec![7; 32];
        let pair = pairing(&d1, &d2, &d1.public, &bogus, &bogus);
        let err = fold(&[g1, pair]).unwrap_err();
        assert_eq!(err, FoldError::UnknownParent { index: 1 });
    }

    #[test]
    fn pairing_connects_a_new_device_and_keeps_the_root() {
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let pair = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());

        let state = fold(&[g1, g2, pair]).unwrap();
        assert_eq!(state.root, d1.public);
        assert_eq!(state.authorized, set(&[&d1.public, &d2.public]));
    }

    #[test]
    fn a_pairing_signed_only_by_unauthorized_devices_is_rejected() {
        // Two brand-new devices that have never been authorized cannot pair
        // themselves in: neither is reachable from a root.
        let d1 = Device::new();
        let d2 = Device::new();
        let stranger1 = Device::new();
        let stranger2 = Device::new();

        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let pair = pairing(
            &stranger1,
            &stranger2,
            &stranger1.public,
            &g1.event_hash(),
            &g2.event_hash(),
        );
        let err = fold(&[g1, g2, pair]).unwrap_err();
        assert_eq!(err, FoldError::Unauthorized { index: 2 });
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let mut pair = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        if let IdentityEvent::Pairing { signature_b, .. } = &mut pair {
            signature_b[0] ^= 0xff;
        }
        let err = fold(&[g1, g2, pair]).unwrap_err();
        assert_eq!(err, FoldError::BadSignature { index: 2 });
    }

    #[test]
    fn unpairing_is_transitive_through_reachability() {
        // d1 (root) - d2 - d3. Un-pairing d2 must isolate d3.
        let d1 = Device::new();
        let d2 = Device::new();
        let d3 = Device::new();

        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let g3 = genesis(&d3);
        let pair12 = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        let h_pair12 = pair12.event_hash();
        let pair23 = pairing(&d2, &d3, &d1.public, &h_pair12, &g3.event_hash());

        let state = fold(&[
            g1.clone(),
            g2.clone(),
            g3.clone(),
            pair12.clone(),
            pair23.clone(),
        ])
        .unwrap();
        assert_eq!(state.root, d1.public);
        assert_eq!(state.authorized, set(&[&d1.public, &d2.public, &d3.public]));

        // d1 un-pairs d2; d3 must fall out with it.
        let unpair = unpair(&d1, &d2.public, &h_pair12);
        let state = fold(&[g1, g2, g3, pair12, pair23, unpair]).unwrap();
        assert_eq!(state.root, d1.public);
        assert_eq!(
            state.authorized,
            set(&[&d1.public]),
            "d2 and d3 both isolated"
        );
    }

    #[test]
    fn a_later_edge_from_the_root_re_authorizes_an_isolated_device() {
        // d1 - d2 - d3, then un-pair d2 (d3 isolated), then d1 pairs d3 directly.
        let d1 = Device::new();
        let d2 = Device::new();
        let d3 = Device::new();

        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let g3 = genesis(&d3);
        let pair12 = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        let h_pair12 = pair12.event_hash();
        let pair23 = pairing(&d2, &d3, &d1.public, &h_pair12, &g3.event_hash());
        let unpair = unpair(&d1, &d2.public, &h_pair12);
        let h_unpair = unpair.event_hash();

        let state = fold(&[
            g1.clone(),
            g2.clone(),
            g3.clone(),
            pair12.clone(),
            pair23.clone(),
            unpair.clone(),
        ])
        .unwrap();
        assert_eq!(
            state.authorized,
            set(&[&d1.public]),
            "d3 isolated after un-pair"
        );

        // d1 re-pairs d3 directly; d3's head is still g3, d1's head is the un-pair.
        let repair = pairing(&d1, &d3, &d1.public, &h_unpair, &g3.event_hash());
        let state = fold(&[g1, g2, g3, pair12, pair23, unpair, repair]).unwrap();
        assert_eq!(
            state.authorized,
            set(&[&d1.public, &d3.public]),
            "d3 re-authorized by the direct edge; d2 stays cut"
        );
    }

    #[test]
    fn a_stale_event_from_an_unpaired_device_is_rejected() {
        // The acceptance-time-validity case: d2's pairing with d3 arrives *after*
        // d1 un-paired d2, so it comes from an unauthorized signer.
        let d1 = Device::new();
        let d2 = Device::new();
        let d3 = Device::new();

        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let g3 = genesis(&d3);
        let pair12 = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        let h_pair12 = pair12.event_hash();
        let pair23 = pairing(&d2, &d3, &d1.public, &h_pair12, &g3.event_hash());
        let unpair = unpair(&d1, &d2.public, &h_pair12);

        // History order: ..., unpair, then the stale pair23.
        let err = fold(&[g1, g2, g3, pair12, unpair, pair23]).unwrap_err();
        assert_eq!(err, FoldError::Unauthorized { index: 5 });
    }

    #[test]
    fn the_root_cannot_be_unpaired() {
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let pair12 = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        let h_pair12 = pair12.event_hash();

        // d2 (authorized, non-root) attempts to un-pair the root d1.
        let err = fold(&[g1, g2, pair12, unpair(&d2, &d1.public, &h_pair12)]).unwrap_err();
        assert_eq!(err, FoldError::UnpairRoot { index: 3 });
    }

    #[test]
    fn only_the_root_can_transfer_the_root() {
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let pair12 = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        let h_pair12 = pair12.event_hash();

        // d2 (authorized, non-root) attempts a root transfer.
        let err = fold(&[
            g1.clone(),
            g2.clone(),
            pair12.clone(),
            root_transfer(&d2, &d2.public, &h_pair12),
        ])
        .unwrap_err();
        assert_eq!(err, FoldError::Unauthorized { index: 3 });

        // The root transfers to d2; root moves.
        let state = fold(&[g1, g2, pair12, root_transfer(&d1, &d2.public, &h_pair12)]).unwrap();
        assert_eq!(state.root, d2.public);
        assert_eq!(state.authorized, set(&[&d1.public, &d2.public]));
    }

    #[test]
    fn a_diamond_authorization_keeps_a_device_authorized_when_one_path_is_cut() {
        // d1 - d2 and d1 - d3, and d2 - d4 plus d3 - d4 (d4 reachable two ways).
        // Un-pairing d2 must NOT isolate d4, because d1 - d3 - d4 remains.
        let d1 = Device::new();
        let d2 = Device::new();
        let d3 = Device::new();
        let d4 = Device::new();

        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let g3 = genesis(&d3);
        let g4 = genesis(&d4);

        let pair12 = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        let h12 = pair12.event_hash();
        let pair13 = pairing(&d1, &d3, &d1.public, &h12, &g3.event_hash());
        let h13 = pair13.event_hash();
        let pair24 = pairing(&d2, &d4, &d1.public, &h13, &g4.event_hash());
        let h24 = pair24.event_hash();
        let pair34 = pairing(&d3, &d4, &d1.public, &h24, &g4.event_hash());

        let state = fold(&[
            g1.clone(),
            g2.clone(),
            g3.clone(),
            g4.clone(),
            pair12.clone(),
            pair13.clone(),
            pair24.clone(),
            pair34.clone(),
        ])
        .unwrap();
        assert_eq!(
            state.authorized,
            set(&[&d1.public, &d2.public, &d3.public, &d4.public])
        );

        // Un-pair d2: d4 stays authorized via d1 - d3 - d4.
        let unpair2 = unpair(&d1, &d2.public, &h12);
        let state = fold(&[g1, g2, g3, g4, pair12, pair13, pair24, pair34, unpair2]).unwrap();
        assert_eq!(
            state.authorized,
            set(&[&d1.public, &d3.public, &d4.public]),
            "d4 survives via the d3 path; only d2 is cut"
        );
    }

    #[test]
    fn a_forged_transfer_signature_is_rejected() {
        // The unlocked-device thief: d2's device-key signature is valid (the
        // thief has the device key), but the transfer proof is forged by signing
        // with the *device* key instead of the transfer key. It will not verify
        // against d2's genesis-committed transfer key.
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let signing = IdentityEvent::Pairing {
            parents: [g1.event_hash(), g2.event_hash()],
            device_a: d1.public.clone(),
            device_b: d2.public.clone(),
            root: d1.public.clone(),
            signature_a: vec![],
            signature_b: vec![],
            transfer_signature_a: vec![],
            transfer_signature_b: vec![],
        }
        .signing_bytes()
        .expect("a pairing always has signing bytes");
        let pair = IdentityEvent::Pairing {
            parents: [g1.event_hash(), g2.event_hash()],
            device_a: d1.public.clone(),
            device_b: d2.public.clone(),
            root: d1.public.clone(),
            signature_a: sign(&d1.key, &signing),
            signature_b: sign(&d2.key, &signing),
            transfer_signature_a: sign(&d1.transfer_key, &signing),
            // Forgery: d2's device key, not its transfer key.
            transfer_signature_b: sign(&d2.key, &signing),
        };
        let err = fold(&[g1, g2, pair]).unwrap_err();
        assert_eq!(err, FoldError::BadSignature { index: 2 });
    }

    #[test]
    fn a_pairing_with_a_missing_transfer_signature_is_rejected() {
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let mut pair = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        if let IdentityEvent::Pairing {
            transfer_signature_b,
            ..
        } = &mut pair
        {
            *transfer_signature_b = vec![];
        }
        let err = fold(&[g1, g2, pair]).unwrap_err();
        assert_eq!(err, FoldError::BadSignature { index: 2 });
    }

    #[test]
    fn a_conflicting_genesis_is_rejected() {
        // A device is defined by its genesis: a second genesis for d1 carrying a
        // different transfer commitment must not overwrite the first.
        let d1 = Device::new();
        let g1 = genesis(&d1);
        let impostor = IdentityEvent::Genesis {
            device_key: d1.public.clone(),
            transfer_commitment: vec![0xbb; 32],
        };
        let err = fold(&[g1, impostor]).unwrap_err();
        assert_eq!(err, FoldError::ConflictingGenesis { index: 1 });
    }

    #[test]
    fn an_unpair_without_a_valid_transfer_signature_is_rejected() {
        // d1 un-pairs d2 but signs the transfer proof with its device key.
        let d1 = Device::new();
        let d2 = Device::new();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let pair12 = pairing(&d1, &d2, &d1.public, &g1.event_hash(), &g2.event_hash());
        let h_pair12 = pair12.event_hash();
        let signing = IdentityEvent::Unpair {
            parent: h_pair12.clone(),
            target: d2.public.clone(),
            signer: d1.public.clone(),
            signature: vec![],
            transfer_signature: vec![],
        }
        .signing_bytes()
        .expect("an un-pair always has signing bytes");
        let unpair = IdentityEvent::Unpair {
            parent: h_pair12,
            target: d2.public.clone(),
            signer: d1.public.clone(),
            signature: sign(&d1.key, &signing),
            // Forgery: device key, not transfer key.
            transfer_signature: sign(&d1.key, &signing),
        };
        let err = fold(&[g1, g2, pair12, unpair]).unwrap_err();
        assert_eq!(err, FoldError::BadSignature { index: 3 });
    }
}

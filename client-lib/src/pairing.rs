//! The pairing exchange: two devices co-sign a merge-commit joining their
//! histories.
//!
//! The exchange is three self-describing, domain-separated messages between an
//! **anchor** (the device already in the user's history) and a **joiner** (the
//! new device):
//!
//! 1. Joiner -> anchor: `Offer`   — the joiner's identity and head.
//! 2. Anchor -> joiner: `Accept`  — the anchor's identity, head, the chosen
//!    root, and the anchor's device-key + transfer-key signatures over the
//!    pairing.
//! 3. Joiner -> anchor: `Confirm` — the joiner's two signatures over the
//!    pairing.
//!
//! After (3) both sides hold the identical, fully co-signed [`IdentityEvent::
//! Pairing`] — and because each of the first two messages also carries the
//! sender's full identity chain, both sides can assemble the merged history the
//! fold accepts ([`PairingSession::merged_chain`]), so a paired device can
//! connect and be resolved to the user it joined. Each side is shown the other's
//! key fingerprint (from `process_*`) for out-of-band confirmation **before** it
//! signs; the signatures verify key possession, the fingerprint verifies key
//! identity (MITM protection).
//!
//! This module is pure: it produces and consumes byte blobs and never touches a
//! socket. Moving a blob between the two devices is the front end's job.

use harmony_identity::{fold, DevicePublicKey, EventHash, IdentityEvent, TransferCommitment};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::device::Device;

/// Which device becomes root after the pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootChoice {
    /// The anchor (already in the history) stays / becomes root. The default.
    Anchor,
    /// The joiner (the new device) becomes root.
    Joiner,
}

/// What a device learns about its counterparty when it processes their message.
/// The front end shows `fingerprint` for out-of-band confirmation before the
/// device signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// The counterparty's device public key.
    pub device_public: DevicePublicKey,
    /// A digest of the counterparty's full identity (device key + transfer
    /// commitment) for out-of-band comparison.
    pub fingerprint: Vec<u8>,
    /// The root the pairing would establish, once known. The joiner learns it
    /// from the `Accept`; the anchor chooses it, so it is `None` when the
    /// anchor first sees the joiner.
    pub root: Option<DevicePublicKey>,
}

/// Why a pairing step failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    /// The blob was malformed, carried the wrong domain tag, or was the wrong
    /// kind of message for this step.
    BadMessage,
    /// A signature in the message did not verify.
    BadSignature,
    /// The session was used out of order (wrong role or stage).
    WrongStage,
    /// The pairing is not complete yet.
    NotComplete,
    /// The DM keypair enrollment (wrapping or unwrapping) failed.
    DmEnrollment,
    /// The counterparty's identity chain was malformed, did not fold, did not
    /// match the head they declared, or was not rooted at their device key.
    BadPeerChain,
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMessage => write!(f, "the pairing message was malformed or of the wrong kind"),
            Self::BadSignature => write!(f, "a pairing signature did not verify"),
            Self::WrongStage => write!(f, "the pairing session was used out of order"),
            Self::NotComplete => write!(f, "the pairing is not complete yet"),
            Self::DmEnrollment => write!(f, "the DM keypair enrollment failed to wrap or unwrap"),
            Self::BadPeerChain => {
                write!(f, "the counterparty's identity chain was invalid")
            }
        }
    }
}

impl std::error::Error for PairingError {}

// The three protocol messages. Private: the blobs are opaque to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Offer {
    device_public: DevicePublicKey,
    transfer_commitment: TransferCommitment,
    head: EventHash,
    /// The joiner's ephemeral ML-KEM wrapping public key; the anchor wraps the
    /// user's DM keypair to it so the joiner can be enrolled into the user's DMs.
    dm_wrapping_public: Vec<u8>,
    /// The joiner's full identity chain (genesis + recorded history). Carried so
    /// both sides can assemble the merged history the fold accepts; every event
    /// is public (keys, signatures, hashes), so nothing secret crosses.
    chain: Vec<IdentityEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Accept {
    device_public: DevicePublicKey,
    transfer_commitment: TransferCommitment,
    head: EventHash,
    root: DevicePublicKey,
    signature: Vec<u8>,
    transfer_signature: Vec<u8>,
    /// The user's DM keypair, wrapped to the joiner's wrapping key (enrollment).
    dm_enrollment: crate::dm::DmEnrollment,
    /// The anchor's full identity chain (genesis + recorded history). Carried so
    /// the joiner can assemble the merged history the fold accepts; every event
    /// is public.
    chain: Vec<IdentityEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Confirm {
    signature: Vec<u8>,
    transfer_signature: Vec<u8>,
}

/// Domain-separation tags, so a blob produced for one step can never be read as
/// another (mirroring the identity kernel's signing contexts).
const OFFER_TAG: &[u8] = b"harmony-pairing/offer/v1";
const ACCEPT_TAG: &[u8] = b"harmony-pairing/accept/v1";
const CONFIRM_TAG: &[u8] = b"harmony-pairing/confirm/v1";

fn seal<T: Serialize>(tag: &[u8], msg: &T) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(tag.len() + 64);
    bytes.extend_from_slice(tag);
    bytes.extend(bincode::serialize(msg).expect("serializing a pairing message is infallible"));
    bytes
}

fn open<T: serde::de::DeserializeOwned>(tag: &[u8], bytes: &[u8]) -> Result<T, PairingError> {
    let payload = bytes.strip_prefix(tag).ok_or(PairingError::BadMessage)?;
    bincode::deserialize(payload).map_err(|_| PairingError::BadMessage)
}

/// A digest of the counterparty's full identity for out-of-band comparison.
fn fingerprint(
    device_public: &DevicePublicKey,
    transfer_commitment: &TransferCommitment,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(device_public);
    hasher.update(transfer_commitment);
    hasher.finalize().to_vec()
}

/// Verify the counterparty's identity chain before merging it into this device's
/// history: it must fold on its own, its last event must be the head they
/// declared, and it must begin with a genesis for the device key they declared.
/// This binds the chain to the peer and rejects a bogus, truncated, or foreign
/// history before it is trusted.
fn verify_peer_chain(
    chain: &[IdentityEvent],
    device_public: &DevicePublicKey,
    head: &EventHash,
) -> Result<(), PairingError> {
    fold(chain).map_err(|_| PairingError::BadPeerChain)?;
    let last = chain.last().ok_or(PairingError::BadPeerChain)?;
    let last_hash = last.event_hash();
    if &last_hash != head {
        return Err(PairingError::BadPeerChain);
    }
    match chain.first() {
        Some(IdentityEvent::Genesis { device_key, .. }) if device_key == device_public => Ok(()),
        _ => Err(PairingError::BadPeerChain),
    }
}

/// The pairing's signing bytes for a given set of parameters. Built through the
/// identity kernel's own [`IdentityEvent::signing_bytes`] so it can never drift
/// from what the fold verifies.
fn pairing_signing_bytes(
    parents: &[EventHash; 2],
    device_a: &DevicePublicKey,
    device_b: &DevicePublicKey,
    root: &DevicePublicKey,
) -> Vec<u8> {
    IdentityEvent::Pairing {
        parents: parents.clone(),
        device_a: device_a.clone(),
        device_b: device_b.clone(),
        root: root.clone(),
        signature_a: vec![],
        signature_b: vec![],
        transfer_signature_a: vec![],
        transfer_signature_b: vec![],
    }
    .signing_bytes()
    .expect("a pairing always has signing bytes")
}

/// Assemble the fully co-signed pairing event from the parameters and both
/// devices' signature pairs `(device_signature, transfer_signature)`.
fn assemble_pairing(
    parents: &[EventHash; 2],
    device_a: &DevicePublicKey,
    device_b: &DevicePublicKey,
    root: &DevicePublicKey,
    sig_a: &(Vec<u8>, Vec<u8>),
    sig_b: &(Vec<u8>, Vec<u8>),
) -> IdentityEvent {
    IdentityEvent::Pairing {
        parents: parents.clone(),
        device_a: device_a.clone(),
        device_b: device_b.clone(),
        root: root.clone(),
        signature_a: sig_a.0.clone(),
        signature_b: sig_b.0.clone(),
        transfer_signature_a: sig_a.1.clone(),
        transfer_signature_b: sig_b.1.clone(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Anchor,
    Joiner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Joiner: ready to create the offer. Anchor: awaiting the offer.
    Init,
    /// Joiner: offer sent, awaiting the accept. Anchor: offer processed, ready
    /// to create the accept.
    OfferDone,
    /// Joiner: accept processed, ready to create the confirm. Anchor: accept
    /// sent, awaiting the confirm.
    AcceptDone,
    /// The pairing is complete; both sides hold the co-signed event.
    Complete,
}

/// A device's half of a pairing exchange. Drive it by moving blobs between the
/// two sessions; the stage and role are enforced so a step cannot run out of
/// order.
pub struct PairingSession {
    device: Device,
    role: Role,
    root_choice: RootChoice,
    stage: Stage,
    peer_public: Option<DevicePublicKey>,
    peer_transfer: Option<TransferCommitment>,
    peer_head: Option<EventHash>,
    /// The counterparty's full identity chain, carried in their offer/accept and
    /// verified on receipt. Used to assemble the merged history.
    peer_chain: Option<Vec<IdentityEvent>>,
    root: Option<DevicePublicKey>,
    /// This device's `(device_signature, transfer_signature)` over the pairing.
    my_sigs: Option<(Vec<u8>, Vec<u8>)>,
    /// The counterparty's `(device_signature, transfer_signature)`.
    peer_sigs: Option<(Vec<u8>, Vec<u8>)>,
    /// Joiner: the ephemeral wrapping keypair generated for this enrollment; its
    /// secret half recovers the enrolled DM keypair from the accept.
    wrapping_keypair: Option<crate::dm::DmKeyPair>,
    /// Anchor: the joiner's wrapping public key (from its offer), to wrap the
    /// user's DM keypair to.
    peer_dm_wrapping_public: Option<Vec<u8>>,
    /// Joiner: the user's DM keypair, unwrapped from the accept (enrollment).
    enrolled_dm_keypair: Option<crate::dm::DmKeyPair>,
}

impl PairingSession {
    /// Start a session as the new device being added.
    pub fn joiner(device: Device) -> Self {
        Self::new(device, Role::Joiner, RootChoice::Anchor)
    }

    /// Start a session as the device already in the history. `root_choice`
    /// decides which device the pairing names as root.
    pub fn anchor(device: Device, root_choice: RootChoice) -> Self {
        Self::new(device, Role::Anchor, root_choice)
    }

    fn new(device: Device, role: Role, root_choice: RootChoice) -> Self {
        Self {
            device,
            role,
            root_choice,
            stage: Stage::Init,
            peer_public: None,
            peer_transfer: None,
            peer_head: None,
            peer_chain: None,
            root: None,
            my_sigs: None,
            peer_sigs: None,
            wrapping_keypair: None,
            peer_dm_wrapping_public: None,
            enrolled_dm_keypair: None,
        }
    }

    /// Joiner: create the `Offer` blob to send to the anchor.
    pub fn create_offer(&mut self) -> Result<Vec<u8>, PairingError> {
        self.require(Role::Joiner, Stage::Init)?;
        // An ephemeral wrapping keypair for this enrollment: the anchor wraps the
        // user's DM keypair to the public half; the secret half (held here)
        // recovers it from the accept.
        let wrapping = crate::dm::DmKeyPair::generate();
        let offer = Offer {
            device_public: self.device.public_key().clone(),
            transfer_commitment: self.device.transfer_public().clone(),
            head: self.device.head().clone(),
            dm_wrapping_public: wrapping.public_bytes(),
            chain: self.device.identity_chain(),
        };
        self.wrapping_keypair = Some(wrapping);
        self.stage = Stage::OfferDone;
        Ok(seal(OFFER_TAG, &offer))
    }

    /// Anchor: process the joiner's `Offer`. Returns the joiner's fingerprint
    /// for out-of-band confirmation; call [`PairingSession::create_accept`] only
    /// after the user has confirmed it.
    pub fn process_offer(&mut self, blob: &[u8]) -> Result<PeerInfo, PairingError> {
        self.require(Role::Anchor, Stage::Init)?;
        let offer: Offer = open(OFFER_TAG, blob)?;
        // Verify the joiner's chain before committing to it.
        verify_peer_chain(&offer.chain, &offer.device_public, &offer.head)?;
        let info = PeerInfo {
            device_public: offer.device_public.clone(),
            fingerprint: fingerprint(&offer.device_public, &offer.transfer_commitment),
            root: None,
        };
        self.peer_public = Some(offer.device_public);
        self.peer_transfer = Some(offer.transfer_commitment);
        self.peer_head = Some(offer.head);
        self.peer_chain = Some(offer.chain);
        self.peer_dm_wrapping_public = Some(offer.dm_wrapping_public);
        self.stage = Stage::OfferDone;
        Ok(info)
    }

    /// Anchor: create the `Accept` blob (identity, head, root, and the anchor's
    /// two signatures over the pairing) to send to the joiner.
    pub fn create_accept(&mut self) -> Result<Vec<u8>, PairingError> {
        self.require(Role::Anchor, Stage::OfferDone)?;
        let root = match self.root_choice {
            RootChoice::Anchor => self.device.public_key().clone(),
            RootChoice::Joiner => self
                .peer_public
                .as_ref()
                .ok_or(PairingError::WrongStage)?
                .clone(),
        };
        self.root = Some(root.clone());

        let (parents, device_a, device_b, root) = self.params()?;
        let signing = pairing_signing_bytes(&parents, &device_a, &device_b, &root);
        let (device_sig, transfer_sig) = self.device.sign_pairing(&signing);
        self.my_sigs = Some((device_sig.clone(), transfer_sig.clone()));

        // Enroll the joiner into the user's DMs: wrap this device's DM keypair
        // to the joiner's wrapping key.
        let wrapping_public = self
            .peer_dm_wrapping_public
            .as_ref()
            .ok_or(PairingError::WrongStage)?;
        let dm_enrollment = self
            .device
            .wrap_dm_keypair(wrapping_public)
            .map_err(|_| PairingError::DmEnrollment)?;

        let accept = Accept {
            device_public: self.device.public_key().clone(),
            transfer_commitment: self.device.transfer_public().clone(),
            head: self.device.head().clone(),
            root,
            signature: device_sig,
            transfer_signature: transfer_sig,
            dm_enrollment,
            chain: self.device.identity_chain(),
        };
        self.stage = Stage::AcceptDone;
        Ok(seal(ACCEPT_TAG, &accept))
    }

    /// Joiner: process the anchor's `Accept`. Verifies the anchor's signatures
    /// immediately and returns the anchor's fingerprint (and the proposed root)
    /// for out-of-band confirmation; call [`PairingSession::create_confirm`]
    /// only after the user has confirmed it.
    pub fn process_accept(&mut self, blob: &[u8]) -> Result<PeerInfo, PairingError> {
        self.require(Role::Joiner, Stage::OfferDone)?;
        let accept: Accept = open(ACCEPT_TAG, blob)?;
        // Verify the anchor's chain before committing to it.
        verify_peer_chain(&accept.chain, &accept.device_public, &accept.head)?;

        // Verify before committing any state: the anchor's device-key and
        // transfer-key signatures over the pairing we are about to join.
        let parents = [accept.head.clone(), self.device.head().clone()];
        let signing = pairing_signing_bytes(
            &parents,
            &accept.device_public,
            self.device.public_key(),
            &accept.root,
        );
        if !harmony_crypto::verify(&accept.device_public, &signing, &accept.signature) {
            return Err(PairingError::BadSignature);
        }
        if !harmony_crypto::verify(
            &accept.transfer_commitment,
            &signing,
            &accept.transfer_signature,
        ) {
            return Err(PairingError::BadSignature);
        }

        // Enroll: unwrap the user's DM keypair with our wrapping secret, before
        // committing any state.
        let wrapping = self
            .wrapping_keypair
            .as_ref()
            .ok_or(PairingError::WrongStage)?;
        let dm_keypair =
            crate::dm::unwrap_dm_keypair(&wrapping.secret_bytes(), &accept.dm_enrollment)
                .map_err(|_| PairingError::DmEnrollment)?;

        let info = PeerInfo {
            device_public: accept.device_public.clone(),
            fingerprint: fingerprint(&accept.device_public, &accept.transfer_commitment),
            root: Some(accept.root.clone()),
        };
        self.peer_public = Some(accept.device_public);
        self.peer_transfer = Some(accept.transfer_commitment);
        self.peer_head = Some(accept.head);
        self.peer_chain = Some(accept.chain);
        self.root = Some(accept.root);
        self.peer_sigs = Some((accept.signature, accept.transfer_signature));
        self.enrolled_dm_keypair = Some(dm_keypair);
        self.stage = Stage::AcceptDone;
        Ok(info)
    }

    /// Joiner: the user's DM keypair recovered during enrollment. Available
    /// after [`PairingSession::process_accept`]; the front end sets it on the
    /// device (via [`Device::set_dm_keypair`]) so the new device can decrypt the
    /// user's DMs.
    pub fn enrolled_dm_keypair(&self) -> Option<&crate::dm::DmKeyPair> {
        self.enrolled_dm_keypair.as_ref()
    }

    /// Joiner: create the `Confirm` blob (the joiner's two signatures over the
    /// pairing) to send back to the anchor.
    pub fn create_confirm(&mut self) -> Result<Vec<u8>, PairingError> {
        self.require(Role::Joiner, Stage::AcceptDone)?;
        let (parents, device_a, device_b, root) = self.params()?;
        let signing = pairing_signing_bytes(&parents, &device_a, &device_b, &root);
        let (device_sig, transfer_sig) = self.device.sign_pairing(&signing);
        self.my_sigs = Some((device_sig.clone(), transfer_sig.clone()));

        let confirm = Confirm {
            signature: device_sig,
            transfer_signature: transfer_sig,
        };
        self.stage = Stage::Complete;
        Ok(seal(CONFIRM_TAG, &confirm))
    }

    /// Anchor: process the joiner's `Confirm`. Verifies the joiner's signatures;
    /// the pairing is complete once this succeeds.
    pub fn process_confirm(&mut self, blob: &[u8]) -> Result<(), PairingError> {
        self.require(Role::Anchor, Stage::AcceptDone)?;
        let confirm: Confirm = open(CONFIRM_TAG, blob)?;

        let signing = self.signing_bytes()?;
        let peer_public = self.peer_public.as_ref().ok_or(PairingError::WrongStage)?;
        let peer_transfer = self
            .peer_transfer
            .as_ref()
            .ok_or(PairingError::WrongStage)?;
        if !harmony_crypto::verify(peer_public, &signing, &confirm.signature) {
            return Err(PairingError::BadSignature);
        }
        if !harmony_crypto::verify(peer_transfer, &signing, &confirm.transfer_signature) {
            return Err(PairingError::BadSignature);
        }

        self.peer_sigs = Some((confirm.signature, confirm.transfer_signature));
        self.stage = Stage::Complete;
        Ok(())
    }

    /// The fully co-signed pairing event. Available once the exchange is
    /// complete; both sides assemble a byte-identical event.
    pub fn pairing_event(&self) -> Result<IdentityEvent, PairingError> {
        if self.stage != Stage::Complete {
            return Err(PairingError::NotComplete);
        }
        let (parents, device_a, device_b, root) = self.params()?;
        let my = self.my_sigs.as_ref().ok_or(PairingError::NotComplete)?;
        let peer = self.peer_sigs.as_ref().ok_or(PairingError::NotComplete)?;
        let (sig_a, sig_b) = match self.role {
            Role::Anchor => (my, peer),
            Role::Joiner => (peer, my),
        };
        Ok(assemble_pairing(
            &parents, &device_a, &device_b, &root, sig_a, sig_b,
        ))
    }

    /// The full merged identity history after a completed pairing, in the order
    /// the fold accepts: the base (anchor) device's chain, then the joining
    /// device's chain, then the co-signed pairing event. Both sides derive the
    /// same chain, so either device can present it to the server and be resolved
    /// to the user.
    ///
    /// The anchor's chain leads because it is the established history: folding it
    /// first keeps the anchor authorized for its own earlier events. A
    /// genesis-first order would not — a joining device's genesis would become
    /// the authorization root, leaving the anchor's recorded pairings
    /// unauthorized (they predate the joiner and are not reachable from it).
    pub fn merged_chain(&self) -> Result<Vec<IdentityEvent>, PairingError> {
        if self.stage != Stage::Complete {
            return Err(PairingError::NotComplete);
        }
        let peer_chain = self.peer_chain.as_ref().ok_or(PairingError::WrongStage)?;
        let pairing = self.pairing_event()?;
        let own = self.device.identity_chain();
        let mut chain = Vec::with_capacity(own.len() + peer_chain.len() + 1);
        match self.role {
            // The anchor is the established device, so its chain leads.
            Role::Anchor => {
                chain.extend_from_slice(&own);
                chain.extend_from_slice(peer_chain);
            }
            // The joiner presents the anchor's (base) chain first, then its own.
            Role::Joiner => {
                chain.extend_from_slice(peer_chain);
                chain.extend_from_slice(&own);
            }
        }
        chain.push(pairing);
        Ok(chain)
    }

    /// The pairing parameters from the current state: the two heads (anchor's
    /// first), `device_a` = anchor, `device_b` = joiner, and the root.
    fn params(
        &self,
    ) -> Result<
        (
            [EventHash; 2],
            DevicePublicKey,
            DevicePublicKey,
            DevicePublicKey,
        ),
        PairingError,
    > {
        let peer_public = self.peer_public.as_ref().ok_or(PairingError::WrongStage)?;
        let peer_head = self.peer_head.as_ref().ok_or(PairingError::WrongStage)?;
        let root = self.root.as_ref().ok_or(PairingError::WrongStage)?;
        let (parents, device_a, device_b) = match self.role {
            Role::Anchor => (
                [self.device.head().clone(), peer_head.clone()],
                self.device.public_key().clone(),
                peer_public.clone(),
            ),
            Role::Joiner => (
                [peer_head.clone(), self.device.head().clone()],
                peer_public.clone(),
                self.device.public_key().clone(),
            ),
        };
        Ok((parents, device_a, device_b, root.clone()))
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, PairingError> {
        let (parents, device_a, device_b, root) = self.params()?;
        Ok(pairing_signing_bytes(&parents, &device_a, &device_b, &root))
    }

    fn require(&self, role: Role, stage: Stage) -> Result<(), PairingError> {
        if self.role != role || self.stage != stage {
            Err(PairingError::WrongStage)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::setup_device;
    use harmony_identity::fold;

    /// Run a full exchange and return the pairing both sides assembled, plus the
    /// two devices (so the caller can fold).
    fn run_pairing(root_choice: RootChoice) -> (IdentityEvent, Device, Device) {
        let anchor = setup_device(b"anchor secret");
        let joiner = setup_device(b"joiner secret");
        let pairing = {
            let mut a = PairingSession::anchor(anchor.clone(), root_choice);
            let mut j = PairingSession::joiner(joiner.clone());

            let offer = j.create_offer().expect("offer");
            a.process_offer(&offer).expect("process offer");
            let accept = a.create_accept().expect("accept");
            j.process_accept(&accept).expect("process accept");
            let confirm = j.create_confirm().expect("confirm");
            a.process_confirm(&confirm).expect("process confirm");

            let from_anchor = a.pairing_event().expect("anchor's event");
            let from_joiner = j.pairing_event().expect("joiner's event");
            assert_eq!(
                from_anchor, from_joiner,
                "both devices must assemble a byte-identical event"
            );
            from_anchor
        };
        (pairing, anchor, joiner)
    }

    #[test]
    fn pairing_joins_two_devices_and_the_fold_accepts() {
        let (pairing, anchor, joiner) = run_pairing(RootChoice::Anchor);
        let state = fold(&[anchor.genesis().clone(), joiner.genesis().clone(), pairing])
            .expect("the pairing folds");
        assert_eq!(state.root, *anchor.public_key());
        assert!(state.authorized.contains(anchor.public_key()));
        assert!(state.authorized.contains(joiner.public_key()));
    }

    /// Drive a full exchange between two sessions, returning both sessions so the
    /// caller can read `merged_chain` (not just the pairing event).
    fn run_pairing_sessions(
        anchor: &Device,
        joiner: &Device,
        root_choice: RootChoice,
    ) -> (PairingSession, PairingSession) {
        let mut a = PairingSession::anchor(anchor.clone(), root_choice);
        let mut j = PairingSession::joiner(joiner.clone());
        let offer = j.create_offer().expect("offer");
        a.process_offer(&offer).expect("process offer");
        let accept = a.create_accept().expect("accept");
        j.process_accept(&accept).expect("process accept");
        let confirm = j.create_confirm().expect("confirm");
        a.process_confirm(&confirm).expect("process confirm");
        (a, j)
    }

    #[test]
    fn the_merged_chain_is_identical_on_both_sides_and_folds() {
        let anchor = setup_device(b"anchor secret");
        let joiner = setup_device(b"joiner secret");
        let (from_anchor, from_joiner) = {
            let (a, j) = run_pairing_sessions(&anchor, &joiner, RootChoice::Anchor);
            (
                a.merged_chain().expect("anchor merged chain"),
                j.merged_chain().expect("joiner merged chain"),
            )
        };
        assert_eq!(
            from_anchor, from_joiner,
            "both devices must derive the same merged chain"
        );
        let state = fold(&from_anchor).expect("the merged chain folds");
        assert_eq!(state.root, *anchor.public_key());
        assert!(state.authorized.contains(anchor.public_key()));
        assert!(state.authorized.contains(joiner.public_key()));
    }

    #[test]
    fn a_third_device_merges_the_anchor_s_full_history() {
        let mut anchor = setup_device(b"anchor secret");
        let joiner1 = setup_device(b"joiner1 secret");

        // First pairing: the anchor and joiner1.
        let pairing1 = {
            let (a, j) = run_pairing_sessions(&anchor, &joiner1, RootChoice::Anchor);
            let _ = j;
            a.pairing_event().expect("pairing1")
        };

        // The anchor's history now carries joiner1 and the pairing, so its
        // identity chain is the merged history of the first pairing.
        anchor.record_event(joiner1.genesis());
        anchor.record_event(&pairing1);
        assert_eq!(
            anchor.identity_chain(),
            vec![
                anchor.genesis().clone(),
                joiner1.genesis().clone(),
                pairing1.clone()
            ],
            "the anchor presents the merged history after the first pairing"
        );

        // Second pairing: the anchor and a third device.
        let device3 = setup_device(b"device3 secret");
        let (a, j) = run_pairing_sessions(&anchor, &device3, RootChoice::Anchor);

        // Both sides derive the same merged chain, and it folds: the anchor's
        // established history leads, so its earlier pairing stays authorized. A
        // genesis-first order would strand that pairing (the third device's
        // genesis would be the authorization root, and the anchor would not be
        // reachable from it).
        let from_anchor = a.merged_chain().expect("anchor merged chain");
        let from_device3 = j.merged_chain().expect("device3 merged chain");
        assert_eq!(
            from_anchor, from_device3,
            "both devices must derive the same merged chain"
        );
        let state = fold(&from_anchor).expect("the merged chain folds");
        assert_eq!(state.root, *anchor.public_key());
        assert!(state.authorized.contains(anchor.public_key()));
        assert!(state.authorized.contains(joiner1.public_key()));
        assert!(state.authorized.contains(device3.public_key()));
    }

    #[test]
    fn the_root_choice_can_name_the_joiner() {
        let (pairing, anchor, joiner) = run_pairing(RootChoice::Joiner);
        let state = fold(&[anchor.genesis().clone(), joiner.genesis().clone(), pairing])
            .expect("the pairing folds");
        assert_eq!(state.root, *joiner.public_key());
        assert!(state.authorized.contains(anchor.public_key()));
        assert!(state.authorized.contains(joiner.public_key()));
    }

    #[test]
    fn a_message_of_the_wrong_kind_is_rejected() {
        let joiner = setup_device(b"joiner");
        let mut j = PairingSession::joiner(joiner.clone());
        let offer = j.create_offer().expect("offer");
        // The joiner is now awaiting an Accept; an Offer blob is the wrong kind.
        let err = j.process_accept(&offer).unwrap_err();
        assert_eq!(err, PairingError::BadMessage);
    }

    #[test]
    fn out_of_order_use_is_rejected() {
        let anchor = setup_device(b"anchor");
        let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
        // No offer has been processed, so the anchor cannot create an accept.
        let err = a.create_accept().unwrap_err();
        assert_eq!(err, PairingError::WrongStage);
    }

    #[test]
    fn a_tampered_confirm_is_rejected() {
        let anchor = setup_device(b"anchor");
        let joiner = setup_device(b"joiner");
        let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
        let mut j = PairingSession::joiner(joiner.clone());
        let offer = j.create_offer().expect("offer");
        a.process_offer(&offer).expect("process offer");
        let accept = a.create_accept().expect("accept");
        j.process_accept(&accept).expect("process accept");
        let mut confirm = j.create_confirm().expect("confirm");
        let last = confirm.len() - 1;
        confirm[last] ^= 0xff;
        let err = a.process_confirm(&confirm).unwrap_err();
        assert!(
            matches!(err, PairingError::BadMessage | PairingError::BadSignature),
            "expected a rejection, got {err:?}"
        );
    }

    #[test]
    fn a_paired_joiner_can_be_unpaired_by_the_anchor() {
        let mut anchor = setup_device(b"anchor secret");
        let joiner = setup_device(b"joiner secret");
        let pairing = {
            let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
            let mut j = PairingSession::joiner(joiner.clone());
            let offer = j.create_offer().expect("offer");
            a.process_offer(&offer).expect("process offer");
            let accept = a.create_accept().expect("accept");
            j.process_accept(&accept).expect("process accept");
            let confirm = j.create_confirm().expect("confirm");
            a.process_confirm(&confirm).expect("process confirm");
            a.pairing_event().expect("pairing")
        };

        // The pairing is now both devices' latest event.
        anchor.record_event(&pairing);

        // The anchor (root) un-pairs the joiner, chaining off the pairing.
        let unpair = anchor.sign_unpair(joiner.public_key().clone());
        let state = fold(&[
            anchor.genesis().clone(),
            joiner.genesis().clone(),
            pairing,
            unpair,
        ])
        .expect("the un-pair folds");
        assert_eq!(state.root, *anchor.public_key());
        assert!(state.authorized.contains(anchor.public_key()));
        assert!(
            !state.authorized.contains(joiner.public_key()),
            "the joiner is un-paired"
        );
    }

    #[test]
    fn enrollment_gives_the_joiner_the_users_dm_keypair() {
        let anchor = setup_device(b"anchor secret");
        let mut joiner = setup_device(b"joiner secret");

        // Drive the exchange, keeping the joiner's session to read the enrolled
        // keypair.
        let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
        let mut j = PairingSession::joiner(joiner.clone());
        let offer = j.create_offer().expect("offer");
        a.process_offer(&offer).expect("process offer");
        let accept = a.create_accept().expect("accept");
        j.process_accept(&accept).expect("process accept");
        let confirm = j.create_confirm().expect("confirm");
        a.process_confirm(&confirm).expect("process confirm");

        // The joiner enrolled the anchor's DM public key ...
        let enrolled = j
            .enrolled_dm_keypair()
            .expect("enrolled dm keypair")
            .clone();
        assert_eq!(enrolled.public_bytes(), anchor.dm_public_bytes());

        // ... and after adopting it, opens a DM sealed to the user's (the
        // anchor's) DM public key.
        joiner.set_dm_keypair(enrolled);
        let sender =
            crate::DmKeyAgreement::establish(&anchor.dm_public_bytes(), 1).expect("establish");
        let ka_env = sender.key_agreement_envelope().expect("ka envelope");
        let sealed = sender
            .seal(&[0; crate::DM_NONCE_LEN], b"secret meeting", b"")
            .expect("seal");
        let recovered = joiner.recover_dm_key_agreement(&ka_env).expect("recover");
        assert_eq!(
            recovered.open(&sealed, b"").expect("open"),
            b"secret meeting"
        );
    }
}

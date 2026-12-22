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
//! Pairing`]. Each side is shown the other's key fingerprint (from `process_*`)
//! for out-of-band confirmation **before** it signs; the signatures verify key
//! possession, the fingerprint verifies key identity (MITM protection).
//!
//! This module is pure: it produces and consumes byte blobs and never touches a
//! socket. Moving a blob between the two devices is the front end's job.

use harmony_identity::{DevicePublicKey, EventHash, IdentityEvent, TransferCommitment};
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
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMessage => write!(f, "the pairing message was malformed or of the wrong kind"),
            Self::BadSignature => write!(f, "a pairing signature did not verify"),
            Self::WrongStage => write!(f, "the pairing session was used out of order"),
            Self::NotComplete => write!(f, "the pairing is not complete yet"),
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Accept {
    device_public: DevicePublicKey,
    transfer_commitment: TransferCommitment,
    head: EventHash,
    root: DevicePublicKey,
    signature: Vec<u8>,
    transfer_signature: Vec<u8>,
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
pub struct PairingSession<'d> {
    device: &'d Device,
    role: Role,
    root_choice: RootChoice,
    stage: Stage,
    peer_public: Option<DevicePublicKey>,
    peer_transfer: Option<TransferCommitment>,
    peer_head: Option<EventHash>,
    root: Option<DevicePublicKey>,
    /// This device's `(device_signature, transfer_signature)` over the pairing.
    my_sigs: Option<(Vec<u8>, Vec<u8>)>,
    /// The counterparty's `(device_signature, transfer_signature)`.
    peer_sigs: Option<(Vec<u8>, Vec<u8>)>,
}

impl<'d> PairingSession<'d> {
    /// Start a session as the new device being added.
    pub fn joiner(device: &'d Device) -> Self {
        Self::new(device, Role::Joiner, RootChoice::Anchor)
    }

    /// Start a session as the device already in the history. `root_choice`
    /// decides which device the pairing names as root.
    pub fn anchor(device: &'d Device, root_choice: RootChoice) -> Self {
        Self::new(device, Role::Anchor, root_choice)
    }

    fn new(device: &'d Device, role: Role, root_choice: RootChoice) -> Self {
        Self {
            device,
            role,
            root_choice,
            stage: Stage::Init,
            peer_public: None,
            peer_transfer: None,
            peer_head: None,
            root: None,
            my_sigs: None,
            peer_sigs: None,
        }
    }

    /// Joiner: create the `Offer` blob to send to the anchor.
    pub fn create_offer(&mut self) -> Result<Vec<u8>, PairingError> {
        self.require(Role::Joiner, Stage::Init)?;
        let offer = Offer {
            device_public: self.device.public_key().clone(),
            transfer_commitment: self.device.transfer_public().clone(),
            head: self.device.head().clone(),
        };
        self.stage = Stage::OfferDone;
        Ok(seal(OFFER_TAG, &offer))
    }

    /// Anchor: process the joiner's `Offer`. Returns the joiner's fingerprint
    /// for out-of-band confirmation; call [`PairingSession::create_accept`] only
    /// after the user has confirmed it.
    pub fn process_offer(&mut self, blob: &[u8]) -> Result<PeerInfo, PairingError> {
        self.require(Role::Anchor, Stage::Init)?;
        let offer: Offer = open(OFFER_TAG, blob)?;
        let info = PeerInfo {
            device_public: offer.device_public.clone(),
            fingerprint: fingerprint(&offer.device_public, &offer.transfer_commitment),
            root: None,
        };
        self.peer_public = Some(offer.device_public);
        self.peer_transfer = Some(offer.transfer_commitment);
        self.peer_head = Some(offer.head);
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

        let accept = Accept {
            device_public: self.device.public_key().clone(),
            transfer_commitment: self.device.transfer_public().clone(),
            head: self.device.head().clone(),
            root,
            signature: device_sig,
            transfer_signature: transfer_sig,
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

        let info = PeerInfo {
            device_public: accept.device_public.clone(),
            fingerprint: fingerprint(&accept.device_public, &accept.transfer_commitment),
            root: Some(accept.root.clone()),
        };
        self.peer_public = Some(accept.device_public);
        self.peer_transfer = Some(accept.transfer_commitment);
        self.peer_head = Some(accept.head);
        self.root = Some(accept.root);
        self.peer_sigs = Some((accept.signature, accept.transfer_signature));
        self.stage = Stage::AcceptDone;
        Ok(info)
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
            let mut a = PairingSession::anchor(&anchor, root_choice);
            let mut j = PairingSession::joiner(&joiner);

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
        let mut j = PairingSession::joiner(&joiner);
        let offer = j.create_offer().expect("offer");
        // The joiner is now awaiting an Accept; an Offer blob is the wrong kind.
        let err = j.process_accept(&offer).unwrap_err();
        assert_eq!(err, PairingError::BadMessage);
    }

    #[test]
    fn out_of_order_use_is_rejected() {
        let anchor = setup_device(b"anchor");
        let mut a = PairingSession::anchor(&anchor, RootChoice::Anchor);
        // No offer has been processed, so the anchor cannot create an accept.
        let err = a.create_accept().unwrap_err();
        assert_eq!(err, PairingError::WrongStage);
    }

    #[test]
    fn a_tampered_confirm_is_rejected() {
        let anchor = setup_device(b"anchor");
        let joiner = setup_device(b"joiner");
        let mut a = PairingSession::anchor(&anchor, RootChoice::Anchor);
        let mut j = PairingSession::joiner(&joiner);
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
            let mut a = PairingSession::anchor(&anchor, RootChoice::Anchor);
            let mut j = PairingSession::joiner(&joiner);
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
}

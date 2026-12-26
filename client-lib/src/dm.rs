//! End-to-end encryption for direct messages (M6).
//!
//! A dm channel's `Message.content` holds an encoded [`DmEnvelope`]: either a
//! lightweight `Message` (a nonce + ciphertext under the DM's shared secret), a
//! one-time `KeyAgreement` carrying the ML-KEM encapsulated key so the recipient
//! can recover that shared secret, or a `SelfAgreement` — the sender's own
//! wrapped copy of the send secret so the sender's *other* devices can read and
//! send in the dm. The asymmetric encapsulation happens once per DM (per
//! direction); per-message work is symmetric. The key agreement and the
//! self-wrap ride along with the channel history — they are ordinary messages —
//! so loading a channel fetches them and individual messages stay lightweight.
//!
//! This module is pure (no I/O, no async), sitting on the `harmony-crypto` DM
//! primitives, so the E2EE logic is testable in isolation like the rest of
//! client-lib. The front end never touches key material or ciphertext directly:
//! it moves the encoded envelopes (opaque strings) between the connection and
//! this module.

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose, Engine as _};
/// Re-exported so the pairing exchange (and front ends) can name the user's DM
/// keypair type without depending on `harmony-crypto` directly.
pub use harmony_crypto::dm::DmKeyPair;
use harmony_crypto::dm::{
    dm_decapsulate, dm_decrypt, dm_encapsulate, dm_encrypt, SHARED_SECRET_LEN,
};

/// ChaCha20-Poly1305 nonce size used in DM envelopes (96 bits).
pub const DM_NONCE_LEN: usize = harmony_crypto::dm::NONCE_LEN;

/// Domain separator for the dm message AAD.
const DM_AAD_DOMAIN: &[u8] = b"harmony/dm-message/v1";

/// The additional authenticated data that binds a sealed dm message to its
/// channel: lifting a ciphertext into a different channel makes it fail to
/// open. The sender seals and the receiver opens under the same [`dm_aad`], so
/// the channel id is the binding context.
pub fn dm_aad(channel_id: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DM_AAD_DOMAIN.len() + 9);
    aad.extend_from_slice(DM_AAD_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(&channel_id.to_le_bytes());
    aad
}

/// The E2EE envelope stored (encoded) in a dm channel's `Message.content`.
///
/// Private: callers handle the encoded form (a `String`) opaquely through
/// [`DmKeyAgreement`] and [`dm_content_kind`], never the raw variant.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum DmEnvelope {
    /// A lightweight DM message: ciphertext under the DM's shared secret.
    Message {
        secret_id: u64,
        nonce: [u8; DM_NONCE_LEN],
        ciphertext: Vec<u8>,
    },
    /// A one-time key agreement: the ML-KEM encapsulated key the recipient
    /// decapsulates with their DM secret to recover the shared secret.
    KeyAgreement { secret_id: u64, ct: Vec<u8> },
    /// The sender's own wrapped copy of a send agreement, so the sender's other
    /// devices can read — and send in — the dm. `ct` is an ML-KEM encapsulation
    /// to the sender's own DM public key; `wrapped` is the agreement's shared
    /// secret encrypted under that self-derived secret.
    SelfAgreement {
        secret_id: u64,
        ct: Vec<u8>,
        nonce: [u8; DM_NONCE_LEN],
        wrapped: Vec<u8>,
    },
}

/// What a dm message's content envelope carries.
///
/// The recipient uses this to dispatch a freshly loaded channel: a
/// [`KeyAgreement`](DmContentKind::KeyAgreement) is recovered into a
/// [`DmKeyAgreement`], a [`Message`](DmContentKind::Message) is opened with an
/// already-recovered agreement, and a [`SelfAgreement`](DmContentKind::SelfAgreement)
/// is the sender's own wrapped copy, recovered by the sender's other devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmContentKind {
    KeyAgreement,
    Message,
    SelfAgreement,
}

/// Classify a dm message's content envelope without exposing its payload.
pub fn dm_content_kind(content: &str) -> Result<DmContentKind> {
    Ok(match decode_envelope(content)? {
        DmEnvelope::Message { .. } => DmContentKind::Message,
        DmEnvelope::KeyAgreement { .. } => DmContentKind::KeyAgreement,
        DmEnvelope::SelfAgreement { .. } => DmContentKind::SelfAgreement,
    })
}

/// Encode a DM envelope for storage in `Message.content` (base64 of bincode,
/// since `content` is a `String`).
fn encode_envelope(envelope: &DmEnvelope) -> Result<String> {
    let bytes = bincode::serialize(envelope)?;
    Ok(general_purpose::STANDARD.encode(bytes))
}

/// Decode a DM envelope from `Message.content`.
fn decode_envelope(content: &str) -> Result<DmEnvelope> {
    let bytes = general_purpose::STANDARD
        .decode(content)
        .map_err(|e| anyhow!("dm content is not valid base64: {e}"))?;
    Ok(bincode::deserialize::<DmEnvelope>(&bytes)?)
}

/// A DM key agreement: the sender's ML-KEM encapsulation to the recipient's
/// published DM key.
///
/// Established once per DM (per direction) and reused to seal every message.
/// The encapsulated key is shared to the recipient once — as a
/// [`DmEnvelope::KeyAgreement`], i.e. an ordinary dm message that rides the
/// channel history — and the shared secret encrypts the messages.
#[derive(Debug, Clone)]
pub struct DmKeyAgreement {
    secret_id: u64,
    ct: Vec<u8>,
    shared: [u8; SHARED_SECRET_LEN],
}

impl DmKeyAgreement {
    /// Sender side: establish a key agreement by encapsulating to the
    /// recipient's DM public key. Call once per DM and reuse the result.
    pub fn establish(recipient_public: &[u8], secret_id: u64) -> Result<Self> {
        let (ct, shared) = dm_encapsulate(recipient_public)?;
        Ok(Self {
            secret_id,
            ct,
            shared,
        })
    }

    /// Sender side: this agreement's key-agreement envelope. Send it to the
    /// recipient once (as its own dm message) so they can recover the secret.
    pub fn key_agreement_envelope(&self) -> Result<String> {
        encode_envelope(&DmEnvelope::KeyAgreement {
            secret_id: self.secret_id,
            ct: self.ct.clone(),
        })
    }

    /// Sender side: seal a message under this agreement's shared secret.
    ///
    /// `nonce` must be fresh and unique per message; `aad` is additional
    /// authenticated data (eg the channel id) bound into the tag but not
    /// encrypted, so a recipient rejects a message moved to another context.
    pub fn seal(&self, nonce: &[u8; DM_NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let ciphertext = dm_encrypt(&self.shared, nonce, aad, plaintext)?;
        encode_envelope(&DmEnvelope::Message {
            secret_id: self.secret_id,
            nonce: *nonce,
            ciphertext,
        })
    }

    /// Recipient side: recover the agreement from a key-agreement envelope
    /// using this device's DM secret (the 64-byte seed of its `DmKeyPair`).
    pub fn recover(dm_secret: &[u8], key_agreement: &str) -> Result<Self> {
        match decode_envelope(key_agreement)? {
            DmEnvelope::KeyAgreement { secret_id, ct } => {
                let shared = dm_decapsulate(dm_secret, &ct)?;
                Ok(Self {
                    secret_id,
                    ct,
                    shared,
                })
            }
            DmEnvelope::Message { .. } | DmEnvelope::SelfAgreement { .. } => {
                Err(anyhow!("expected a key-agreement envelope"))
            }
        }
    }

    /// Recipient side: open a sealed message under this agreement.
    pub fn open(&self, message: &str, aad: &[u8]) -> Result<Vec<u8>> {
        match decode_envelope(message)? {
            DmEnvelope::Message {
                secret_id,
                nonce,
                ciphertext,
            } => {
                if secret_id != self.secret_id {
                    return Err(anyhow!("message belongs to a different key agreement"));
                }
                Ok(dm_decrypt(&self.shared, &nonce, aad, &ciphertext)?)
            }
            DmEnvelope::KeyAgreement { .. } | DmEnvelope::SelfAgreement { .. } => {
                Err(anyhow!("expected a message envelope"))
            }
        }
    }

    /// Sender side: wrap this agreement's shared secret to the sender's own DM
    /// public key, as a `SelfAgreement` envelope. The sender's other devices —
    /// which hold the same DM secret — recover it and can then read, and send
    /// in, the dm. It rides the channel history as an ordinary (hidden) message,
    /// so a sender device that loads the channel recovers the agreement without
    /// any device-to-device exchange.
    pub fn self_envelope(&self, sender_dm_public: &[u8]) -> Result<String> {
        let (ct, self_secret) = dm_encapsulate(sender_dm_public)?;
        // The encapsulation is fresh per call, so the self-derived secret — and
        // thus the fixed nonce — is unique per wrap (mirrors enrollment).
        let nonce = [0u8; DM_NONCE_LEN];
        let wrapped = dm_encrypt(&self_secret, &nonce, SELF_AGREEMENT_DOMAIN, &self.shared)?;
        encode_envelope(&DmEnvelope::SelfAgreement {
            secret_id: self.secret_id,
            ct,
            nonce,
            wrapped,
        })
    }

    /// Device side: recover the send agreement from a `SelfAgreement` envelope
    /// using this device's DM secret. The result is a send-side agreement
    /// (shared secret + secret id) usable to seal and open; the recipient's
    /// encapsulated key is only needed to emit the key agreement once, so `ct`
    /// is left empty.
    pub fn recover_from_self(dm_secret: &[u8], self_envelope: &str) -> Result<Self> {
        match decode_envelope(self_envelope)? {
            DmEnvelope::SelfAgreement {
                secret_id,
                ct,
                nonce,
                wrapped,
            } => {
                let self_secret = dm_decapsulate(dm_secret, &ct)?;
                let shared = dm_decrypt(&self_secret, &nonce, SELF_AGREEMENT_DOMAIN, &wrapped)?;
                let shared: [u8; SHARED_SECRET_LEN] = shared
                    .try_into()
                    .map_err(|_| anyhow!("self-wrapped shared secret has the wrong length"))?;
                Ok(Self {
                    secret_id,
                    ct: Vec::new(),
                    shared,
                })
            }
            _ => Err(anyhow!("expected a self-agreement envelope")),
        }
    }
}

/// Domain separation for the enrollment wrap, distinct from the message and
/// key-auth domains so a wrapped enrollment blob can never be confused with (or
/// replayed as) other DM crypto.
const ENROLLMENT_DOMAIN: &[u8] = b"harmony/dm-enrollment/v1";

/// Domain separation for the sender's self-wrap of a send agreement, distinct
/// from the message, key-auth, and enrollment domains so a self-wrap blob can
/// never be confused with (or replayed as) other DM crypto.
const SELF_AGREEMENT_DOMAIN: &[u8] = b"harmony/dm-self-agreement/v1";

/// A user's DM keypair, wrapped for enrollment of a newly paired device.
///
/// The pairing blobs are authenticated but **not** encrypted, so the anchor
/// encapsulates to the joiner's ephemeral ML-KEM wrapping key and symmetrically
/// wraps the keypair; only the joiner — holding the wrapping secret — can
/// unwrap it. The public half rides along so the joiner reconstructs a whole
/// [`DmKeyPair`] (it is published anyway, not secret).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DmEnrollment {
    /// The ML-KEM encapsulated key for the joiner's wrapping public key.
    pub ct: Vec<u8>,
    /// The nonce for the symmetric wrap.
    pub nonce: [u8; DM_NONCE_LEN],
    /// The user's DM keypair (public ++ secret), wrapped under the wrapping secret.
    pub wrapped: Vec<u8>,
}

/// Wrap `keypair` to a recipient's ML-KEM wrapping public key (the anchor side
/// of enrollment). Each call encapsulates afresh, so the wrapping secret — and
/// thus the fixed nonce — is unique per enrollment.
pub fn wrap_dm_keypair(
    keypair: &DmKeyPair,
    recipient_wrapping_public: &[u8],
) -> Result<DmEnrollment> {
    let (ct, wrapping_shared) = dm_encapsulate(recipient_wrapping_public)?;
    let payload = bincode::serialize(&(keypair.public_bytes(), keypair.secret_bytes()))?;
    let nonce = [0u8; DM_NONCE_LEN];
    let wrapped = dm_encrypt(&wrapping_shared, &nonce, ENROLLMENT_DOMAIN, &payload)?;
    Ok(DmEnrollment { ct, nonce, wrapped })
}

/// Unwrap an enrolled DM keypair with the joiner's wrapping secret (the joiner
/// side of enrollment), reconstructing the user's [`DmKeyPair`].
pub fn unwrap_dm_keypair(wrapping_secret: &[u8], enrollment: &DmEnrollment) -> Result<DmKeyPair> {
    let wrapping_shared = dm_decapsulate(wrapping_secret, &enrollment.ct)?;
    let payload = dm_decrypt(
        &wrapping_shared,
        &enrollment.nonce,
        ENROLLMENT_DOMAIN,
        &enrollment.wrapped,
    )?;
    let (public, secret): (Vec<u8>, Vec<u8>) = bincode::deserialize(&payload)?;
    DmKeyPair::from_bytes(&public, &secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_crypto::dm::DmKeyPair;

    #[test]
    fn envelopes_round_trip() {
        let msg = DmEnvelope::Message {
            secret_id: 7,
            nonce: [1; DM_NONCE_LEN],
            ciphertext: vec![2; 20],
        };
        let encoded = encode_envelope(&msg).unwrap();
        assert_eq!(decode_envelope(&encoded).unwrap(), msg);

        let ka = DmEnvelope::KeyAgreement {
            secret_id: 8,
            ct: vec![3; 50],
        };
        let encoded = encode_envelope(&ka).unwrap();
        assert_eq!(decode_envelope(&encoded).unwrap(), ka);
    }

    #[test]
    fn content_kind_is_classified() {
        let bob = DmKeyPair::generate();
        let ka = DmKeyAgreement::establish(&bob.public_bytes(), 1).unwrap();
        assert_eq!(
            dm_content_kind(&ka.key_agreement_envelope().unwrap()).unwrap(),
            DmContentKind::KeyAgreement
        );
        let sealed = ka.seal(&[9; DM_NONCE_LEN], b"hi", b"").unwrap();
        assert_eq!(dm_content_kind(&sealed).unwrap(), DmContentKind::Message);
    }

    #[test]
    fn key_agreement_and_message_round_trip() {
        let bob = DmKeyPair::generate();
        // Alice establishes an agreement to Bob's public key.
        let alice_ka = DmKeyAgreement::establish(&bob.public_bytes(), 1).unwrap();
        let ka_env = alice_ka.key_agreement_envelope().unwrap();

        // Bob recovers the agreement with his secret; the secrets match.
        let bob_ka = DmKeyAgreement::recover(&bob.secret_bytes(), &ka_env).unwrap();
        assert_eq!(bob_ka.shared, alice_ka.shared);

        // Alice seals, Bob opens.
        let sealed = alice_ka
            .seal(&[9; DM_NONCE_LEN], b"hello, private", b"ctx")
            .unwrap();
        let opened = bob_ka.open(&sealed, b"ctx").unwrap();
        assert_eq!(opened, b"hello, private");
    }

    #[test]
    fn wrong_secret_cannot_open_messages() {
        let bob = DmKeyPair::generate();
        let mallory = DmKeyPair::generate();
        let alice_ka = DmKeyAgreement::establish(&bob.public_bytes(), 1).unwrap();
        let ka_env = alice_ka.key_agreement_envelope().unwrap();
        let sealed = alice_ka.seal(&[9; DM_NONCE_LEN], b"secret", b"").unwrap();

        // Mallory recovers a (wrong) shared secret from the envelope — ML-KEM
        // decapsulation is total — but cannot open Alice's message under it.
        let mallory_ka = DmKeyAgreement::recover(&mallory.secret_bytes(), &ka_env).unwrap();
        assert!(mallory_ka.open(&sealed, b"").is_err());
    }

    #[test]
    fn message_from_another_agreement_is_rejected() {
        let bob = DmKeyPair::generate();
        let ka1 = DmKeyAgreement::establish(&bob.public_bytes(), 1).unwrap();
        let ka2 = DmKeyAgreement::establish(&bob.public_bytes(), 2).unwrap();
        let sealed = ka1.seal(&[9; DM_NONCE_LEN], b"hello", b"").unwrap();
        // ka2 has a different secret_id, so ka1's message must be rejected.
        assert!(ka2.open(&sealed, b"").is_err());
    }

    #[test]
    fn tampered_message_is_rejected() {
        let bob = DmKeyPair::generate();
        let ka = DmKeyAgreement::establish(&bob.public_bytes(), 1).unwrap();
        let mut sealed = ka.seal(&[9; DM_NONCE_LEN], b"hello", b"").unwrap();
        // Flip a base64 character in the middle of the envelope.
        let mid = sealed.len() / 2;
        let replacement = if sealed.as_bytes()[mid] == b'A' {
            'B'
        } else {
            'A'
        };
        sealed.replace_range(mid..mid + 1, &replacement.to_string());
        assert!(ka.open(&sealed, b"").is_err());
    }

    #[test]
    fn a_message_is_bound_to_its_channel() {
        let bob = DmKeyPair::generate();
        let alice_ka = DmKeyAgreement::establish(&bob.public_bytes(), 1).unwrap();
        let ka_env = alice_ka.key_agreement_envelope().unwrap();
        // Sealed under channel 5's AAD ...
        let sealed = alice_ka
            .seal(&[9; DM_NONCE_LEN], b"hi", &dm_aad(5))
            .unwrap();
        let bob_ka = DmKeyAgreement::recover(&bob.secret_bytes(), &ka_env).unwrap();
        // ... opens under channel 5 ...
        assert_eq!(bob_ka.open(&sealed, &dm_aad(5)).unwrap(), b"hi");
        // ... but the same ciphertext fails to open under a different channel.
        assert!(bob_ka.open(&sealed, &dm_aad(6)).is_err());
    }

    #[test]
    fn enrollment_wrap_unwrap_round_trips() {
        let user = DmKeyPair::generate();
        let joiner_wrapping = DmKeyPair::generate();
        let enrollment = wrap_dm_keypair(&user, &joiner_wrapping.public_bytes()).expect("wrap");
        // The joiner unwraps with its wrapping secret ...
        let recovered =
            unwrap_dm_keypair(&joiner_wrapping.secret_bytes(), &enrollment).expect("unwrap");
        // ... and recovers the user's whole DM keypair.
        assert_eq!(recovered.public_bytes(), user.public_bytes());
        assert_eq!(recovered.secret_bytes(), user.secret_bytes());
    }

    #[test]
    fn enrollment_with_the_wrong_wrapping_secret_fails() {
        let user = DmKeyPair::generate();
        let joiner_wrapping = DmKeyPair::generate();
        let mallory_wrapping = DmKeyPair::generate();
        let enrollment = wrap_dm_keypair(&user, &joiner_wrapping.public_bytes()).expect("wrap");
        // Mallory has the enrollment blob but not the joiner's wrapping secret.
        assert!(unwrap_dm_keypair(&mallory_wrapping.secret_bytes(), &enrollment).is_err());
    }

    #[test]
    fn self_wrap_round_trips() {
        let user = DmKeyPair::generate();
        let recipient = DmKeyPair::generate();
        let agreement = DmKeyAgreement::establish(&recipient.public_bytes(), 1).unwrap();
        let self_env = agreement.self_envelope(&user.public_bytes()).unwrap();
        assert_eq!(
            dm_content_kind(&self_env).unwrap(),
            DmContentKind::SelfAgreement
        );
        // The sender's device (same DM secret) recovers the agreement ...
        let recovered = DmKeyAgreement::recover_from_self(&user.secret_bytes(), &self_env).unwrap();
        assert_eq!(recovered.shared, agreement.shared);
        // ... opens a message sealed under it ...
        let sealed = agreement
            .seal(&[9; DM_NONCE_LEN], b"sent secret", b"")
            .unwrap();
        assert_eq!(recovered.open(&sealed, b"").unwrap(), b"sent secret");
        // ... and seals a message the original agreement opens.
        let sealed2 = recovered.seal(&[8; DM_NONCE_LEN], b"again", b"").unwrap();
        assert_eq!(agreement.open(&sealed2, b"").unwrap(), b"again");
    }

    #[test]
    fn self_wrap_with_the_wrong_dm_secret_fails() {
        let user = DmKeyPair::generate();
        let mallory = DmKeyPair::generate();
        let recipient = DmKeyPair::generate();
        let agreement = DmKeyAgreement::establish(&recipient.public_bytes(), 1).unwrap();
        let self_env = agreement.self_envelope(&user.public_bytes()).unwrap();
        // Mallory has the self-wrap but not the user's DM secret.
        assert!(DmKeyAgreement::recover_from_self(&mallory.secret_bytes(), &self_env).is_err());
    }

    #[test]
    fn a_non_self_envelope_is_rejected_by_recover_from_self() {
        let recipient = DmKeyPair::generate();
        let agreement = DmKeyAgreement::establish(&recipient.public_bytes(), 1).unwrap();
        let sealed = agreement.seal(&[9; DM_NONCE_LEN], b"x", b"").unwrap();
        assert!(DmKeyAgreement::recover_from_self(&[0u8; 64], &sealed).is_err());
    }
}

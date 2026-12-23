//! End-to-end DM crypto (M6): post-quantum key establishment plus a fast
//! symmetric AEAD for message content.
//!
//! Each user has one ML-KEM keypair (the "DM key"). The public half is
//! published to the keyserver (`dm_keys`); the secret half stays on the user's
//! devices and is shared to newly paired devices through the pairing exchange.
//! To send a DM, the sender encapsulates a shared secret to the recipient's
//! public key — authenticated by the device's ML-DSA key (see
//! [`verify_dm_public_key`]) — then encrypts each message with ChaCha20-Poly1305
//! under that secret. The server stores only ciphertext, so the operator can
//! route DMs but not read them.
//!
//! This module is pure (no IO, no async, no app deps): the security-critical
//! logic lives here, per the project's isolation rule.

use anyhow::{anyhow, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key as AeadKey, Nonce,
};
use ml_kem::{
    array::Array,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    DecapsulationKey, EncapsulationKey, MlKem768,
};

/// The ML-KEM variant used for DM keys.
///
/// ML-KEM-768 (NIST category 2), chosen to sit alongside the signing keys
/// (ML-DSA-44, also category 2) with a security margin suited to "no easy
/// snooping" rather than maximal assurance. Single point of change: `MlKem512`
/// (~128-bit, smaller keys) or `MlKem1024` to adjust — the serialized sizes
/// below follow from it.
pub type DmKem = MlKem768;

/// Shared-secret size: 32 bytes for every ML-KEM variant (FIPS 203).
pub const SHARED_SECRET_LEN: usize = 32;
/// ChaCha20-Poly1305 nonce size (96 bits).
pub const NONCE_LEN: usize = 12;

/// Domain-separation prefix for DM-public-key authentication signatures, so a
/// signature over a DM key can't be confused with (or replayed as) a signature
/// over any other device-auth bytes.
const DM_KEY_AUTH_DOMAIN: &[u8] = b"harmony/dm-public-key/v1";

/// A user's DM keypair (ML-KEM).
///
/// The public half is published to the keyserver; the secret half is stored on
/// the device and shared to the user's other devices via pairing. Both
/// serialize to bytes at the boundary (fixed-size arrays underneath).
#[derive(Clone)]
pub struct DmKeyPair {
    encapsulation: EncapsulationKey<DmKem>,
    decapsulation: DecapsulationKey<DmKem>,
}

impl DmKeyPair {
    /// A fresh keypair from the OS RNG.
    pub fn generate() -> Self {
        let (decapsulation, encapsulation) = DmKem::generate_keypair();
        Self {
            encapsulation,
            decapsulation,
        }
    }

    /// The public half as serialized bytes (for the keyserver / wire).
    pub fn public_bytes(&self) -> Vec<u8> {
        Vec::from(self.encapsulation.to_bytes())
    }

    /// The secret half as serialized bytes (the 64-byte seed, for device
    /// storage).
    pub fn secret_bytes(&self) -> Vec<u8> {
        Vec::from(self.decapsulation.to_bytes())
    }

    /// Reconstruct from the bytes produced by [`public_bytes`](Self::public_bytes)
    /// and [`secret_bytes`](Self::secret_bytes).
    pub fn from_bytes(public: &[u8], secret: &[u8]) -> Result<Self> {
        let encapsulation = EncapsulationKey::<DmKem>::new(
            &Array::try_from(public).map_err(|_| anyhow!("DM public key has the wrong length"))?,
        )
        .map_err(|_| anyhow!("DM public key failed validation"))?;
        let decapsulation = DecapsulationKey::<DmKem>::from_seed(
            Array::try_from(secret).map_err(|_| anyhow!("DM secret key has the wrong length"))?,
        );
        Ok(Self {
            encapsulation,
            decapsulation,
        })
    }
}

/// Encapsulate a shared secret to a recipient's DM public key.
///
/// Returns the encapsulated key — which must reach the recipient so they can
/// decapsulate it — and the 32-byte shared secret. The sender keeps the
/// encapsulated key alongside the DM and derives the message key from the
/// secret; the asymmetric work happens once per DM, not per message.
pub fn dm_encapsulate(recipient_public: &[u8]) -> Result<(Vec<u8>, [u8; SHARED_SECRET_LEN])> {
    let encapsulation = EncapsulationKey::<DmKem>::new(
        &Array::try_from(recipient_public)
            .map_err(|_| anyhow!("DM public key has the wrong length"))?,
    )
    .map_err(|_| anyhow!("DM public key failed validation"))?;
    let (ct, shared) = encapsulation.encapsulate();
    Ok((Vec::from(ct), shared.into()))
}

/// Decapsulate a shared secret with the recipient's secret key and the
/// encapsulated key that arrived with the DM.
pub fn dm_decapsulate(secret: &[u8], encapsulated: &[u8]) -> Result<[u8; SHARED_SECRET_LEN]> {
    let decapsulation = DecapsulationKey::<DmKem>::from_seed(
        Array::try_from(secret).map_err(|_| anyhow!("DM secret key has the wrong length"))?,
    );
    let ct = Array::try_from(encapsulated)
        .map_err(|_| anyhow!("encapsulated key has the wrong length"))?;
    let shared = decapsulation.decapsulate(&ct);
    Ok(shared.into())
}

/// Encrypt DM message content under a shared secret.
///
/// `aad` is additional authenticated data (eg the DM's shared-secret id): it is
/// bound into the tag but not encrypted, so a recipient rejects a message whose
/// context doesn't match. The `nonce` must be fresh and unique per
/// (secret, message) — the caller supplies random bytes each time.
pub fn dm_encrypt(
    shared_secret: &[u8; SHARED_SECRET_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let key = AeadKey::from(*shared_secret);
    let cipher = ChaCha20Poly1305::new(&key);
    let nonce_arr = Nonce::from(*nonce);
    cipher
        .encrypt(
            &nonce_arr,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("DM encryption failed"))
}

/// Decrypt DM message content; fails if the secret, nonce, aad, or ciphertext
/// was tampered with.
pub fn dm_decrypt(
    shared_secret: &[u8; SHARED_SECRET_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let key = AeadKey::from(*shared_secret);
    let cipher = ChaCha20Poly1305::new(&key);
    let nonce_arr = Nonce::from(*nonce);
    cipher
        .decrypt(
            &nonce_arr,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("DM decryption failed: bad key, nonce, or tampered content"))
}

/// A fresh random nonce for sealing a dm message.
///
/// Nonces must be unique per (secret, message); 96 random bits make a collision
/// negligible for any realistic message count, so no per-key counter state is
/// needed.
pub fn random_nonce() -> Result<[u8; NONCE_LEN]> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| anyhow!("OS RNG unavailable for the DM nonce"))?;
    Ok(nonce)
}

/// Sign a DM public key with the owner's device key (domain-separated), so a
/// keyserver substituting the KEM key would also have to forge the ML-DSA
/// signature. The signature travels with the published key.
pub fn sign_dm_public_key(device_key: &crate::DeviceSigningKey, dm_public: &[u8]) -> Vec<u8> {
    let mut message = DM_KEY_AUTH_DOMAIN.to_vec();
    message.extend_from_slice(dm_public);
    crate::sign(device_key, &message)
}

/// Verify a DM public key's authentication signature against the signer's
/// device public key. Returns false on any malformed input.
pub fn verify_dm_public_key(device_public: &[u8], dm_public: &[u8], signature: &[u8]) -> bool {
    let mut message = DM_KEY_AUTH_DOMAIN.to_vec();
    message.extend_from_slice(dm_public);
    crate::verify(device_public, &message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_serialization_round_trips() {
        let kp = DmKeyPair::generate();
        let restored = DmKeyPair::from_bytes(&kp.public_bytes(), &kp.secret_bytes())
            .expect("round-trip from bytes");
        assert_eq!(kp.public_bytes(), restored.public_bytes());
        assert_eq!(kp.secret_bytes(), restored.secret_bytes());
    }

    #[test]
    fn from_bytes_rejects_wrong_length() {
        assert!(DmKeyPair::from_bytes(&[0u8; 10], &[0u8; 64]).is_err());
        assert!(DmKeyPair::from_bytes(&[0u8; 1184], &[0u8; 10]).is_err());
    }

    #[test]
    fn encapsulate_and_decapsulate_agree() {
        let kp = DmKeyPair::generate();
        let (ct, sent) = dm_encapsulate(&kp.public_bytes()).expect("encapsulate");
        let recv = dm_decapsulate(&kp.secret_bytes(), &ct).expect("decapsulate");
        assert_eq!(
            sent, recv,
            "shared secret must match across encapsulate/decapsulate"
        );
        assert_eq!(sent.len(), SHARED_SECRET_LEN);
    }

    #[test]
    fn decapsulation_with_the_wrong_key_yields_a_different_secret() {
        let alice = DmKeyPair::generate();
        let mallory = DmKeyPair::generate();
        let (ct, alice_sent) = dm_encapsulate(&alice.public_bytes()).expect("encapsulate");
        // Mallory has the encapsulated key but not Alice's secret key.
        let mallory_recv = dm_decapsulate(&mallory.secret_bytes(), &ct).expect("decapsulate");
        assert_ne!(
            alice_sent, mallory_recv,
            "wrong secret key must not recover the secret"
        );
    }

    #[test]
    fn aead_round_trip() {
        let kp = DmKeyPair::generate();
        let (_, secret) = dm_encapsulate(&kp.public_bytes()).expect("encapsulate");
        let nonce = [7u8; NONCE_LEN];
        let aad = b"dm-secret-id-1";
        let plaintext = b"hello, private world";
        let ct = dm_encrypt(&secret, &nonce, aad, plaintext).expect("encrypt");
        let pt = dm_decrypt(&secret, &nonce, aad, &ct).expect("decrypt");
        assert_eq!(pt.as_slice(), plaintext);
    }

    #[test]
    fn aead_rejects_tampered_ciphertext() {
        let secret = [1u8; SHARED_SECRET_LEN];
        let nonce = [2u8; NONCE_LEN];
        let ct = dm_encrypt(&secret, &nonce, b"", b"secret").expect("encrypt");
        let mut tampered = ct.clone();
        tampered[0] ^= 0xff;
        assert!(dm_decrypt(&secret, &nonce, b"", &tampered).is_err());
    }

    #[test]
    fn aead_binds_the_aad() {
        let secret = [3u8; SHARED_SECRET_LEN];
        let nonce = [4u8; NONCE_LEN];
        let ct = dm_encrypt(&secret, &nonce, b"context-a", b"payload").expect("encrypt");
        assert!(dm_decrypt(&secret, &nonce, b"context-b", &ct).is_err());
    }

    #[test]
    fn aead_rejects_the_wrong_key() {
        let nonce = [5u8; NONCE_LEN];
        let ct =
            dm_encrypt(&[6u8; SHARED_SECRET_LEN], &nonce, b"", "x".as_bytes()).expect("encrypt");
        assert!(dm_decrypt(&[9u8; SHARED_SECRET_LEN], &nonce, b"", &ct).is_err());
    }

    #[test]
    fn dm_key_authentication_binds_key_to_device() {
        let device = crate::generate_signing_key();
        let device_public = crate::public_key_bytes(&device);
        let kp = DmKeyPair::generate();
        let dm_public = kp.public_bytes();

        let sig = sign_dm_public_key(&device, &dm_public);
        assert!(verify_dm_public_key(&device_public, &dm_public, &sig));

        // A different device key, a tampered DM key, or a tampered signature all
        // fail verification.
        let other = crate::generate_signing_key();
        assert!(!verify_dm_public_key(
            &crate::public_key_bytes(&other),
            &dm_public,
            &sig
        ));
        let mut wrong_key = dm_public.clone();
        wrong_key[0] ^= 0xff;
        assert!(!verify_dm_public_key(&device_public, &wrong_key, &sig));
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0xff;
        assert!(!verify_dm_public_key(&device_public, &dm_public, &bad_sig));
    }
}

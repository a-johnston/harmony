//! Device identity crypto: Ed25519 keypairs for signing and auth.
//!
//! The server only ever sees public keys and signatures; private key material
//! stays on the device (see DESIGN.md -> Device secret). Public keys are the
//! 32 raw bytes carried on the wire as `harmony_protocol::DevicePublicKey`.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

/// Generate a fresh device signing key from the OS RNG.
pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

/// Public key bytes for wire transport.
pub fn public_key_bytes(signing_key: &SigningKey) -> [u8; PUBLIC_KEY_LEN] {
    signing_key.verifying_key().to_bytes()
}

/// Sign a message (eg an auth challenge nonce), returning the raw 64-byte
/// signature.
pub fn sign(signing_key: &SigningKey, message: &[u8]) -> Vec<u8> {
    signing_key.sign(message).to_bytes().to_vec()
}

/// Verify a signature against a public key. Returns false on any malformed
/// input rather than panicking.
pub fn verify(public_key: &[u8; PUBLIC_KEY_LEN], message: &[u8], signature: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
        return false;
    };
    verifying_key.verify(message, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_round_trip() {
        let signing_key = generate_signing_key();
        let public_key = public_key_bytes(&signing_key);
        let message = b"auth challenge nonce";
        let signature = sign(&signing_key, message);
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert!(verify(&public_key, message, &signature));
    }

    #[test]
    fn verify_rejects_wrong_message() {
        let signing_key = generate_signing_key();
        let public_key = public_key_bytes(&signing_key);
        let signature = sign(&signing_key, b"message");
        assert!(!verify(&public_key, b"different", &signature));
    }

    #[test]
    fn verify_rejects_malformed_signature() {
        let signing_key = generate_signing_key();
        let public_key = public_key_bytes(&signing_key);
        assert!(!verify(&public_key, b"message", &[0u8; 10]));
    }
}

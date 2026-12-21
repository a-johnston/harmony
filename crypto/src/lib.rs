//! Device identity crypto: ML-DSA (FIPS 204) keypairs for signing and auth.
//!
//! Device keys use ML-DSA-44 (NIST category 2, ~128-bit security — the level
//! Ed25519 was expected to provide). This is a deliberate migration off
//! Ed25519 / 256-bit ECC following the Dec 2026 NSA advisory, which treats
//! 256-bit elliptic curves (P-256, Curve25519/X25519/Ed25519) as likely broken
//! or significantly weakened by classical (AI-driven) cryptanalysis. ML-DSA is
//! lattice-based and unaffected.
//!
//! The parameter set is the single point of change: bump `MlDsa44` to
//! `MlDsa65` / `MlDsa87` (and the size consts below) to raise the security
//! level. The server only ever sees public keys and signatures; private key
//! material stays on the device (see DESIGN.md -> Device secret).

use ml_dsa::{
    EncodedVerifyingKey, Generate, Keypair, MlDsa44, Signature, Signer, Verifier, VerifyingKey,
};

/// Device signing key (ML-DSA-44).
pub type DeviceSigningKey = ml_dsa::SigningKey<MlDsa44>;

/// Encoded public-key size for ML-DSA-44, in bytes.
pub const PUBLIC_KEY_LEN: usize = 1312;
/// Encoded signature size for ML-DSA-44, in bytes.
pub const SIGNATURE_LEN: usize = 2420;

/// Generate a fresh device signing key from the OS RNG.
pub fn generate_signing_key() -> DeviceSigningKey {
    DeviceSigningKey::generate()
}

/// Encoded public key bytes for wire transport.
pub fn public_key_bytes(signing_key: &DeviceSigningKey) -> Vec<u8> {
    signing_key.verifying_key().encode().to_vec()
}

/// Sign a message (eg an auth challenge nonce), returning the encoded signature.
pub fn sign(signing_key: &DeviceSigningKey, message: &[u8]) -> Vec<u8> {
    signing_key
        .try_sign(message)
        .expect("ML-DSA signing is infallible for a valid key")
        .encode()
        .to_vec()
}

/// Verify a signature against an encoded public key. Returns false on any
/// malformed input rather than panicking.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(encoded_pk) = EncodedVerifyingKey::<MlDsa44>::try_from(public_key) else {
        return false;
    };
    let verifying_key = VerifyingKey::<MlDsa44>::decode(&encoded_pk);
    let Ok(sig) = Signature::<MlDsa44>::try_from(signature) else {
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
        assert_eq!(public_key.len(), PUBLIC_KEY_LEN);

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

    #[test]
    fn verify_rejects_malformed_public_key() {
        let signing_key = generate_signing_key();
        let signature = sign(&signing_key, b"message");
        assert!(!verify(&[0u8; 10], b"message", &signature));
    }
}

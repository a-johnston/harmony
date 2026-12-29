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

pub mod dm;
pub mod secret_box;
pub mod turn;

use argon2::{Algorithm, Argon2, Params, Version};
use ml_dsa::{
    EncodedVerifyingKey, Generate, Keypair, MlDsa44, Seed, Signature, Signer, Verifier,
    VerifyingKey,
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

/// Argon2id parameters for transfer-key derivation.
///
/// Memory-hard on purpose: the device secret is user-entered and may be low
/// entropy, so the KDF must make brute-forcing it expensive. These match the
/// OWASP Argon2id baseline. They are part of the derivation, so changing them
/// changes every derived transfer key (and therefore its genesis commitment).
/// Safe to tune only while nothing is deployed.
const TRANSFER_KDF_M_COST: u32 = 19 * 1024; // memory, KiB (19 MiB)
const TRANSFER_KDF_T_COST: u32 = 2; // iterations
const TRANSFER_KDF_P_COST: u32 = 1; // parallelism
/// An ML-DSA seed is 32 bytes across all parameter sets (FIPS 204); the KDF
/// output feeds it directly.
const TRANSFER_SEED_LEN: usize = 32;

/// Deterministically derive a signing key from a 32-byte ML-DSA seed.
///
/// The low-level primitive behind [`transfer_key_from_secret`]. Prefer that for
/// device transfer keys so the seed comes from a memory-hard KDF over the
/// user's secret rather than an arbitrary value.
pub fn signing_key_from_seed(seed: &[u8; TRANSFER_SEED_LEN]) -> DeviceSigningKey {
    DeviceSigningKey::from_seed(&Seed::from(*seed))
}

/// The 32-byte seed of a signing key — its private key material. Persist it to
/// store a key and rebuild it later with [`signing_key_from_seed`]; `generate`
/// draws a random seed and `from_seed` rebuilds from it, so every key (device
/// or transfer) round-trips through its seed.
pub fn signing_key_seed(signing_key: &DeviceSigningKey) -> Vec<u8> {
    signing_key.to_seed().as_slice().to_vec()
}

/// Derive a device's transfer signing key from its secret and device key.
///
/// `transfer_seed = Argon2id(secret, salt = device_key)`, then an ML-DSA-44
/// keypair is generated deterministically from that seed. The device commits the
/// resulting public key in its genesis (`transfer_commitment`); the secret is
/// never stored or transmitted. Binding the salt to the device key means one
/// secret reused across devices still yields a distinct transfer key per device.
pub fn transfer_key_from_secret(secret: &[u8], device_key: &[u8]) -> DeviceSigningKey {
    let params = Params::new(
        TRANSFER_KDF_M_COST,
        TRANSFER_KDF_T_COST,
        TRANSFER_KDF_P_COST,
        Some(TRANSFER_SEED_LEN),
    )
    .expect("transfer-key KDF parameters are in range");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut seed = [0u8; TRANSFER_SEED_LEN];
    argon2
        .hash_password_into(secret, device_key, &mut seed)
        .expect("Argon2id into a fixed 32-byte buffer cannot fail");
    signing_key_from_seed(&seed)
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

    #[test]
    fn transfer_key_derivation_is_deterministic() {
        let secret = b"a per-device secret";
        let device_key = vec![7u8; PUBLIC_KEY_LEN];
        let k1 = transfer_key_from_secret(secret, &device_key);
        let k2 = transfer_key_from_secret(secret, &device_key);
        assert_eq!(
            public_key_bytes(&k1),
            public_key_bytes(&k2),
            "same secret + device key => same transfer key"
        );
    }

    #[test]
    fn transfer_key_is_bound_to_the_device_key() {
        let secret = b"a per-device secret";
        let d1 = vec![7u8; PUBLIC_KEY_LEN];
        let d2 = vec![8u8; PUBLIC_KEY_LEN];
        assert_ne!(
            public_key_bytes(&transfer_key_from_secret(secret, &d1)),
            public_key_bytes(&transfer_key_from_secret(secret, &d2)),
            "same secret, different device key => different transfer key"
        );
    }

    #[test]
    fn transfer_key_signs_and_verifies() {
        let secret = b"a per-device secret";
        let device_key = vec![7u8; PUBLIC_KEY_LEN];
        let transfer = transfer_key_from_secret(secret, &device_key);
        let public = public_key_bytes(&transfer);
        let msg = b"pairing signing bytes";
        let sig = sign(&transfer, msg);
        assert!(verify(&public, msg, &sig));
        assert!(!verify(&public, b"tampered", &sig));
    }

    #[test]
    fn signing_key_from_seed_is_deterministic() {
        let seed = [42u8; TRANSFER_SEED_LEN];
        let sk = signing_key_from_seed(&seed);
        assert_eq!(sk.to_seed(), Seed::from(seed));
        let msg = b"hello";
        let sig = sign(&sk, msg);
        assert!(verify(&public_key_bytes(&sk), msg, &sig));
    }
}

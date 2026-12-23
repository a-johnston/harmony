//! Passphrase sealing for the device recovery blob.
//!
//! The recovery blob the client exports can optionally be encrypted under a
//! user-chosen passphrase, so a backup file or transfer blob never carries raw
//! key material in the clear. This module is the pure crypto for that: Argon2id
//! stretches the passphrase into a key, and ChaCha20-Poly1305 (the same AEAD as
//! DMs) seals the bytes.
//!
//! Pure — no IO, no async, no app deps — per the project's isolation rule.

use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key as AeadKey, Nonce,
};

/// Salt size (bytes) fed to the Argon2id passphrase KDF. Random per seal.
const SALT_LEN: usize = 16;
/// ChaCha20-Poly1305 nonce size (bytes); matches the DM AEAD (96 bits).
const NONCE_LEN: usize = 12;
/// Derived key size (bytes) for ChaCha20-Poly1305.
const KEY_LEN: usize = 32;
/// Argon2id memory cost (KiB). Mirrors the transfer-key KDF; raise it if the
/// threat model calls for a harder stretch.
const KDF_M_COST: u32 = 19 * 1024;
/// Argon2id time cost (iterations).
const KDF_T_COST: u32 = 2;
/// Argon2id parallelism.
const KDF_P_COST: u32 = 1;
/// Domain separation: bound into the AEAD tag so a sealed recovery blob can't
/// be confused with (or replayed into) any other use of these primitives.
const DOMAIN: &[u8] = b"harmony/recovery-blob/v1";

/// Stretch `passphrase` into a [`KEY_LEN`]-byte key with Argon2id, salted by
/// `salt`.
fn derive_key(passphrase: &[u8], salt: &[u8]) -> [u8; KEY_LEN] {
    let params = Params::new(KDF_M_COST, KDF_T_COST, KDF_P_COST, Some(KEY_LEN))
        .expect("passphrase KDF parameters are in range");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase, salt, &mut key)
        .expect("Argon2id into a fixed-size buffer cannot fail");
    key
}

/// Seal `plaintext` under `passphrase`, returning `[salt | nonce | ciphertext]`.
///
/// A fresh random salt and nonce are generated per call, so sealing the same
/// plaintext twice produces different blobs (and both open correctly). The
/// passphrase may be empty, but an empty passphrase provides no protection.
pub fn seal_with_passphrase(plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| anyhow!("OS RNG unavailable for the salt"))?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| anyhow!("OS RNG unavailable for the nonce"))?;

    let key = derive_key(passphrase, &salt);
    let cipher = ChaCha20Poly1305::new(&AeadKey::from(key));
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: DOMAIN,
            },
        )
        .map_err(|_| anyhow!("passphrase sealing failed"))?;

    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a blob produced by [`seal_with_passphrase`].
///
/// Fails if the passphrase is wrong or the blob was tampered with — the AEAD
/// tag catches both, so a wrong passphrase is indistinguishable from corruption.
pub fn open_with_passphrase(sealed: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < SALT_LEN + NONCE_LEN {
        return Err(anyhow!("sealed blob is too short to hold a salt and nonce"));
    }
    let (salt, rest) = sealed.split_at(SALT_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);

    let key = derive_key(passphrase, salt);
    let cipher = ChaCha20Poly1305::new(&AeadKey::from(key));
    let nonce_arr = Nonce::from(
        <[u8; NONCE_LEN]>::try_from(nonce)
            .map_err(|_| anyhow!("sealed blob has a malformed nonce"))?,
    );
    cipher
        .decrypt(
            &nonce_arr,
            Payload {
                msg: ciphertext,
                aad: DOMAIN,
            },
        )
        .map_err(|_| anyhow!("incorrect passphrase or tampered blob"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_blob_round_trips_under_the_same_passphrase() {
        let plaintext = b"the device's most secret bytes, under a passphrase";
        let passphrase = b"correct horse battery staple";
        let sealed = seal_with_passphrase(plaintext, passphrase).expect("seal");
        let opened = open_with_passphrase(&sealed, passphrase).expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn sealing_twice_uses_a_fresh_salt_and_nonce() {
        let pt = b"same plaintext";
        let pp = b"same passphrase";
        let a = seal_with_passphrase(pt, pp).expect("seal");
        let b = seal_with_passphrase(pt, pp).expect("seal");
        assert_ne!(a, b, "random salt+nonce must make each seal unique");
        assert_eq!(open_with_passphrase(&a, pp).expect("open a"), pt);
        assert_eq!(open_with_passphrase(&b, pp).expect("open b"), pt);
    }

    #[test]
    fn a_wrong_passphrase_is_rejected() {
        let sealed = seal_with_passphrase(b"secret", b"right-pass").expect("seal");
        assert!(open_with_passphrase(&sealed, b"wrong-pass").is_err());
    }

    #[test]
    fn tampering_with_the_ciphertext_is_rejected() {
        let mut sealed = seal_with_passphrase(b"secret", b"pw").expect("seal");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        assert!(open_with_passphrase(&sealed, b"pw").is_err());
    }

    #[test]
    fn a_truncated_blob_is_rejected() {
        let sealed = seal_with_passphrase(b"secret", b"pw").expect("seal");
        assert!(open_with_passphrase(&sealed[..SALT_LEN], b"pw").is_err());
    }
}

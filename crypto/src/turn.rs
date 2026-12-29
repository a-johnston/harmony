//! Ephemeral TURN credentials — coturn's `use-auth-secret` (TURN REST API).
//!
//! coturn's secret-based auth expects a username of `"<expiry>:<username>"`
//! (expiry in Unix seconds, the value `time(NULL)` returns) and a password of
//! `base64(hmac-sha1(secret, username))`; it rejects a credential once its
//! expiry has passed. The rest of TURN authentication (the long-term-
//! credential challenge/response) is the client's job — this module only mints
//! the username/password pair.
//!
//! HMAC-SHA1 is mandated by the spec coturn implements. Unlike raw SHA1
//! (broken for collisions), HMAC-SHA1 remains sound for this purpose.

use base64::{engine::general_purpose, Engine as _};
use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

/// Mint an ephemeral TURN credential pair for `username`, valid until
/// `expiry` (Unix seconds).
///
/// Returns the temporary username (`"<expiry>:<username>"`) together with the
/// base64 HMAC-SHA1 credential coturn's `use-auth-secret` expects as the
/// password. The TURN server and the client must share `secret`; the
/// credential is only valid until `expiry`.
pub fn ephemeral_turn_credentials(secret: &[u8], username: &str, expiry: u64) -> (String, String) {
    let temp_username = format!("{expiry}:{username}");
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(temp_username.as_bytes());
    let credential = general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    (temp_username, credential)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference vectors computed independently (Python `hmac`/`sha1`/`base64`)
    /// from coturn's documented derivation, so these pin the algorithm: a
    /// wrong hash, a missing base64 step, or a different username shape all
    /// fail here.
    #[test]
    fn mints_the_coturn_rest_api_pair() {
        let (username, credential) =
            ephemeral_turn_credentials(b"test-secret", "alice", 1_700_000_000);
        assert_eq!(username, "1700000000:alice");
        assert_eq!(credential, "RWcENWOonFtFc5brOGv0s1jhDhE=");

        let (username, credential) =
            ephemeral_turn_credentials(b"s3cr3t-key-longer", "user-42", 1_893_456_000);
        assert_eq!(username, "1893456000:user-42");
        assert_eq!(credential, "l2vWVf8xK9REkO4r3q1UPIxNi0g=");

        let (username, credential) = ephemeral_turn_credentials(b"x", "bob", 1);
        assert_eq!(username, "1:bob");
        assert_eq!(credential, "yiyZM23/jxb/qc8bDAtL621Y110=");
    }
}

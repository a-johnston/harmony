//! The deployment's TURN relay, behind a small trait so the server isn't
//! coupled to any one implementation's credential scheme. The coturn provider
//! mints short-lived per-session credentials (coturn's `use-auth-secret`); a
//! different provider — say one using static credentials — would implement the
//! same trait.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use harmony_crypto::turn::ephemeral_turn_credentials;
use harmony_protocol::TurnServer;

/// A TURN relay deployment the server hands to clients so hard-NAT peers can
/// relay media.
pub trait TurnProvider: Send + Sync {
    /// Fresh ICE servers for one new connection. Each call mints credentials
    /// scoped to this session; the server calls this once per connection.
    fn ice_servers(&self) -> Vec<TurnServer>;
}

/// A coturn relay in `use-auth-secret` mode: every connection is issued a
/// unique, short-lived credential minted from the shared secret coturn is
/// configured with. The account id inside the credential is random per
/// connection, so the relay's logs carry no user or device identity.
pub struct CoturnProvider {
    url: String,
    secret: Vec<u8>,
    ttl: Duration,
}

impl CoturnProvider {
    pub fn new(url: String, secret: Vec<u8>, ttl: Duration) -> Self {
        Self { url, secret, ttl }
    }
}

impl TurnProvider for CoturnProvider {
    fn ice_servers(&self) -> Vec<TurnServer> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before Unix epoch")
            .as_secs();
        let expiry = now + self.ttl.as_secs();
        let mut account_bytes = [0u8; 8];
        getrandom::fill(&mut account_bytes).expect("OS RNG unavailable");
        let account = u64::from_be_bytes(account_bytes).to_string();
        let (username, credential) = ephemeral_turn_credentials(&self.secret, &account, expiry);
        vec![TurnServer {
            url: self.url.clone(),
            username: Some(username),
            credential: Some(credential),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coturn_provider_mints_unique_well_formed_credentials() {
        let provider = CoturnProvider::new(
            "turn:relay.example.test:3478".into(),
            b"s3cr3t".to_vec(),
            Duration::from_secs(3600),
        );
        let first = provider.ice_servers().remove(0);
        assert_eq!(first.url, "turn:relay.example.test:3478");
        let username = first.username.clone().expect("username");
        let credential = first.credential.clone().expect("credential");

        // The username is "<expiry>:<account>", both numeric.
        let (expiry, account) = username.split_once(':').expect("expiry:account");
        let expiry: u64 = expiry.parse().expect("expiry is numeric");
        let _: u64 = account.parse().expect("account is numeric");

        // The expiry is roughly now + ttl.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            expiry >= now && expiry <= now + 3600 + 5,
            "expiry ~ now + ttl"
        );

        // base64 of a 20-byte HMAC-SHA1 tag is 28 characters.
        assert_eq!(credential.len(), 28, "base64 of a 20-byte tag");

        // A second connection mints a different credential and account.
        let second = provider.ice_servers().remove(0);
        assert_ne!(second.username, first.username);
        assert_ne!(second.credential, first.credential);
    }

    #[test]
    fn minted_credential_is_the_coturn_derivation() {
        let secret = b"e2e-turn-secret";
        let provider = CoturnProvider::new(
            "turn:relay.example.test:3478".into(),
            secret.to_vec(),
            Duration::from_secs(3600),
        );
        let server = provider.ice_servers().remove(0);
        let username = server.username.expect("username");
        let credential = server.credential.expect("credential");
        // Re-derive from the username's own parts: the provider must have used
        // the configured secret and the account id it minted.
        let (expiry, account) = username.split_once(':').expect("expiry:account");
        let (username2, credential2) =
            ephemeral_turn_credentials(secret, account, expiry.parse().expect("expiry"));
        assert_eq!(username2, username);
        assert_eq!(
            credential2, credential,
            "the credential is the coturn derivation"
        );
    }
}

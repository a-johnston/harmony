//! Device identity: setup from a secret, and signing of identity events.

use harmony_identity::{DevicePublicKey, EventHash, IdentityEvent, TransferCommitment};

/// Format version of the recovery-blob envelope ([`Device::to_recovery_blob`]).
/// Bumped if the layout changes in an incompatible way.
const RECOVERY_BLOB_VERSION: u8 = 1;

/// A device's identity: its signing keys, public keys, genesis, and current head.
///
/// The device key and transfer key are held in memory for signing; the secret
/// itself is never stored by this library. Persistence and secure storage of
/// the keys are the caller's responsibility.
#[derive(Clone)]
pub struct Device {
    /// The device's ML-DSA signing key (private).
    signing_key: harmony_crypto::DeviceSigningKey,
    /// The device's public key — the identity kernel's `device_key`.
    public_key: DevicePublicKey,
    /// The device's transfer signing key (private), derived from the secret.
    transfer_key: harmony_crypto::DeviceSigningKey,
    /// The transfer key's public half, committed in the genesis.
    transfer_public: TransferCommitment,
    /// The device's unsigned genesis event.
    genesis: IdentityEvent,
    /// The device's current head: the event its next commit extends.
    head: EventHash,
    /// The device's subsequent identity events (pairings, un-pairs, root
    /// transfers), in the order they were recorded, not including the genesis.
    /// Presented to the server as the device's identity chain on connect.
    history: Vec<IdentityEvent>,
    /// The chain this device presents to the server, set after a pairing. For an
    /// unpaired device this is `None` and the device presents its own genesis
    /// chain; after pairing it is the full merged history (base chain first), in
    /// the order the fold accepts, so the device resolves to the user it joined.
    presentation: Option<Vec<IdentityEvent>>,
    /// The device's DM key pair (ML-KEM-768). The public half is published to
    /// the keyserver so others can encrypt DMs to this user; the secret half
    /// recovers DM key agreements so this device can read them.
    dm_keypair: harmony_crypto::dm::DmKeyPair,
}

impl Device {
    /// The device's public key.
    pub fn public_key(&self) -> &DevicePublicKey {
        &self.public_key
    }

    /// The device's transfer-key commitment (the public half of its transfer key).
    pub fn transfer_public(&self) -> &TransferCommitment {
        &self.transfer_public
    }

    /// This device's DM public key (the ML-KEM encapsulation key). Publish it
    /// to the keyserver so others can encrypt DMs to this user.
    pub fn dm_public_bytes(&self) -> Vec<u8> {
        self.dm_keypair.public_bytes()
    }

    /// Sign this device's DM public key with the device key (domain-separated),
    /// so a keyserver substituting the KEM key would also have to forge the
    /// ML-DSA signature. The signature travels with the published key.
    pub fn sign_dm_public_key(&self) -> Vec<u8> {
        harmony_crypto::dm::sign_dm_public_key(&self.signing_key, &self.dm_keypair.public_bytes())
    }

    /// Recover a DM key agreement from its envelope using this device's DM
    /// secret, so the device can open DMs sealed to it. The secret stays inside
    /// the device; the caller gets back a [`DmKeyAgreement`] to open messages.
    pub fn recover_dm_key_agreement(
        &self,
        key_agreement: &str,
    ) -> anyhow::Result<crate::dm::DmKeyAgreement> {
        crate::dm::DmKeyAgreement::recover(&self.dm_keypair.secret_bytes(), key_agreement)
    }

    /// Recover a send agreement from a self-wrap envelope using this device's
    /// DM secret, so the device can read — and send in — DMs the user sent. The
    /// secret stays inside the device; the caller gets back a
    /// [`DmKeyAgreement`] to seal/open with.
    pub fn recover_dm_send_agreement(
        &self,
        self_envelope: &str,
    ) -> anyhow::Result<crate::dm::DmKeyAgreement> {
        crate::dm::DmKeyAgreement::recover_from_self(&self.dm_keypair.secret_bytes(), self_envelope)
    }

    /// Wrap this device's DM keypair to a recipient's ML-KEM wrapping public key,
    /// enrolling a newly paired device into the user's DMs. The recipient
    /// unwraps it with its wrapping secret (see [`crate::dm::unwrap_dm_keypair`]).
    pub fn wrap_dm_keypair(
        &self,
        recipient_wrapping_public: &[u8],
    ) -> anyhow::Result<crate::dm::DmEnrollment> {
        crate::dm::wrap_dm_keypair(&self.dm_keypair, recipient_wrapping_public)
    }

    /// Replace this device's DM keypair. After enrollment, a newly paired device
    /// adopts the user's DM keypair (so it can decrypt the user's DMs) in place
    /// of the one [`setup_device`] generated.
    pub fn set_dm_keypair(&mut self, keypair: harmony_crypto::dm::DmKeyPair) {
        self.dm_keypair = keypair;
    }

    /// The device's genesis event.
    pub fn genesis(&self) -> &IdentityEvent {
        &self.genesis
    }

    /// The device's current head — the event its next commit extends.
    pub fn head(&self) -> &EventHash {
        &self.head
    }

    /// Sign an auth-handshake challenge nonce with the device key. The server
    /// verifies this against the device's public key to prove possession.
    pub fn sign_challenge(&self, nonce: &[u8]) -> Vec<u8> {
        harmony_crypto::sign(&self.signing_key, nonce)
    }

    /// Sign an un-pair of `target`, chained off the device's current head.
    ///
    /// The fold still enforces that the signer is authorized and the target is
    /// not the root; this only produces a correctly-signed event.
    pub fn sign_unpair(&self, target: DevicePublicKey) -> IdentityEvent {
        let parent = self.head.clone();
        let signing = IdentityEvent::Unpair {
            parent: parent.clone(),
            target: target.clone(),
            signer: self.public_key.clone(),
            signature: vec![],
            transfer_signature: vec![],
        }
        .signing_bytes()
        .expect("an un-pair always has signing bytes");
        IdentityEvent::Unpair {
            parent,
            target,
            signer: self.public_key.clone(),
            signature: harmony_crypto::sign(&self.signing_key, &signing),
            transfer_signature: harmony_crypto::sign(&self.transfer_key, &signing),
        }
    }

    /// Un-pair `target`: sign an un-pair event chained off the current head,
    /// record it so the local chain advances and it is presented on the next
    /// connect (the on-reconnect fallback if the live push fails), and return it
    /// so the caller can push it to the server for the live revocation.
    pub fn unpair(&mut self, target: DevicePublicKey) -> IdentityEvent {
        let event = self.sign_unpair(target);
        self.record_event(&event);
        event
    }

    /// Sign a root transfer to `new_root`, chained off the device's current head.
    ///
    /// The fold enforces that only the current root may do this.
    pub fn sign_root_transfer(&self, new_root: DevicePublicKey) -> IdentityEvent {
        let parent = self.head.clone();
        let signing = IdentityEvent::RootTransfer {
            parent: parent.clone(),
            new_root: new_root.clone(),
            signer: self.public_key.clone(),
            signature: vec![],
            transfer_signature: vec![],
        }
        .signing_bytes()
        .expect("a root transfer always has signing bytes");
        IdentityEvent::RootTransfer {
            parent,
            new_root,
            signer: self.public_key.clone(),
            signature: harmony_crypto::sign(&self.signing_key, &signing),
            transfer_signature: harmony_crypto::sign(&self.transfer_key, &signing),
        }
    }

    /// This device's two signatures over a pairing merge-commit's signing bytes:
    /// its device-key signature, then its transfer-key signature.
    pub fn sign_pairing(&self, signing: &[u8]) -> (Vec<u8>, Vec<u8>) {
        (
            harmony_crypto::sign(&self.signing_key, signing),
            harmony_crypto::sign(&self.transfer_key, signing),
        )
    }

    /// Record that `event` is now the device's latest event, advancing the head
    /// and appending it to the device's history.
    ///
    /// Call this once an event the device produced (or accepted) is part of its
    /// history, so the next commit chains off it and the event is presented to
    /// the server on connect.
    pub fn record_event(&mut self, event: &IdentityEvent) {
        self.head = event.event_hash();
        self.history.push(event.clone());
        // If this device presents a merged history, keep it in step so a later
        // event (an un-pair, say) stays part of what is presented.
        if let Some(chain) = &mut self.presentation {
            chain.push(event.clone());
        }
    }

    /// After a pairing completes, adopt the merged identity chain (from
    /// [`crate::pairing::PairingSession::merged_chain`]) as what this device
    /// presents. The head becomes the merged chain's last event, so later commits
    /// chain off it.
    pub fn set_presentation_chain(&mut self, chain: Vec<IdentityEvent>) {
        if let Some(last) = chain.last() {
            self.head = last.event_hash();
        }
        self.presentation = Some(chain);
    }

    /// The device's full identity chain: its genesis followed by its recorded
    /// events, in order. This is what the device presents to the server as its
    /// identity chain when it connects.
    pub fn identity_chain(&self) -> Vec<IdentityEvent> {
        if let Some(chain) = &self.presentation {
            return chain.clone();
        }
        let mut chain = Vec::with_capacity(self.history.len() + 1);
        chain.push(self.genesis.clone());
        chain.extend(self.history.iter().cloned());
        chain
    }

    /// Serialize this device — including its raw private key material — to bytes
    /// for persistence and recovery export. Rebuild with [`Device::from_bytes`].
    ///
    /// The output contains private keys (the signing and transfer seeds and the
    /// DM secret), so the caller is responsible for storing it safely.
    pub fn to_bytes(&self) -> Vec<u8> {
        let persisted = PersistedDevice {
            signing_seed: harmony_crypto::signing_key_seed(&self.signing_key),
            transfer_seed: harmony_crypto::signing_key_seed(&self.transfer_key),
            public_key: self.public_key.clone(),
            transfer_public: self.transfer_public.clone(),
            genesis: self.genesis.clone(),
            head: self.head.clone(),
            history: self.history.clone(),
            presentation: self.presentation.clone(),
            dm_public: self.dm_keypair.public_bytes(),
            dm_secret: self.dm_keypair.secret_bytes(),
        };
        bincode::serialize(&persisted).expect("a PersistedDevice is always serializable")
    }

    /// Rebuild a [`Device`] from bytes produced by [`Device::to_bytes`], failing
    /// only if the bytes are malformed or a key has the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let persisted: PersistedDevice = bincode::deserialize(bytes)?;
        let signing_seed: [u8; 32] = persisted
            .signing_seed
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing seed must be 32 bytes"))?;
        let transfer_seed: [u8; 32] = persisted
            .transfer_seed
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("transfer seed must be 32 bytes"))?;
        Ok(Device {
            signing_key: harmony_crypto::signing_key_from_seed(&signing_seed),
            public_key: persisted.public_key,
            transfer_key: harmony_crypto::signing_key_from_seed(&transfer_seed),
            transfer_public: persisted.transfer_public,
            genesis: persisted.genesis,
            head: persisted.head,
            history: persisted.history,
            presentation: persisted.presentation,
            dm_keypair: harmony_crypto::dm::DmKeyPair::from_bytes(
                &persisted.dm_public,
                &persisted.dm_secret,
            )?,
        })
    }

    /// Export a self-contained recovery blob for backup or device transfer.
    ///
    /// With `passphrase`, the device bytes are sealed (Argon2id + AEAD) so the
    /// blob carries no key material in the clear; without one, the bytes are
    /// stored as-is. The blob is self-describing — [`Device::from_recovery_blob`]
    /// detects whether a passphrase is required — so an encrypted blob can't be
    /// silently imported as a plaintext one.
    pub fn to_recovery_blob(&self, passphrase: Option<&[u8]>) -> anyhow::Result<Vec<u8>> {
        let bytes = self.to_bytes();
        let mut blob = Vec::with_capacity(2 + bytes.len());
        blob.push(RECOVERY_BLOB_VERSION);
        match passphrase {
            Some(pp) => {
                blob.push(1);
                blob.extend_from_slice(&harmony_crypto::secret_box::seal_with_passphrase(
                    &bytes, pp,
                )?);
            }
            None => {
                blob.push(0);
                blob.extend_from_slice(&bytes);
            }
        }
        Ok(blob)
    }

    /// Restore a device from a blob produced by [`Device::to_recovery_blob`].
    ///
    /// Fails if the blob is passphrase-protected and no passphrase was given,
    /// if the passphrase is wrong, or if the blob is malformed or from an
    /// unsupported version.
    pub fn from_recovery_blob(blob: &[u8], passphrase: Option<&[u8]>) -> anyhow::Result<Self> {
        if blob.len() < 2 {
            return Err(anyhow::anyhow!("recovery blob is too short"));
        }
        let version = blob[0];
        let encrypted = blob[1];
        let payload = &blob[2..];
        if version != RECOVERY_BLOB_VERSION {
            return Err(anyhow::anyhow!(
                "unsupported recovery-blob version {version} (expected {RECOVERY_BLOB_VERSION})"
            ));
        }
        let bytes = match encrypted {
            0 => payload.to_vec(),
            1 => {
                let pp = passphrase.ok_or_else(|| {
                    anyhow::anyhow!(
                        "this recovery blob is passphrase-protected; supply the passphrase"
                    )
                })?;
                harmony_crypto::secret_box::open_with_passphrase(payload, pp)?
            }
            other => {
                return Err(anyhow::anyhow!(
                    "unknown recovery-blob encryption flag {other}"
                ));
            }
        };
        Device::from_bytes(&bytes)
    }
}

/// The persisted / exportable form of a [`Device`]: every private key reduced
/// to its seed (or, for the DM keypair, its public and secret bytes), plus the
/// public commitments, the identity chain, and the head. bincode over this is
/// the byte form [`Device::to_bytes`] writes and [`Device::from_bytes`] reads.
#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedDevice {
    signing_seed: Vec<u8>,
    transfer_seed: Vec<u8>,
    public_key: Vec<u8>,
    transfer_public: Vec<u8>,
    genesis: IdentityEvent,
    head: Vec<u8>,
    history: Vec<IdentityEvent>,
    presentation: Option<Vec<IdentityEvent>>,
    dm_public: Vec<u8>,
    dm_secret: Vec<u8>,
}

/// Set up a new device from its secret.
///
/// Generates a fresh ML-DSA-44 device key, derives the transfer key as
/// `Argon2id(secret, device_key)`, and builds the unsigned genesis committing
/// the transfer public key. The secret is used here and never stored.
pub fn setup_device(secret: &[u8]) -> Device {
    let signing_key = harmony_crypto::generate_signing_key();
    let public_key = harmony_crypto::public_key_bytes(&signing_key);
    let transfer_key = harmony_crypto::transfer_key_from_secret(secret, &public_key);
    let transfer_public = harmony_crypto::public_key_bytes(&transfer_key);
    let genesis = IdentityEvent::Genesis {
        device_key: public_key.clone(),
        transfer_commitment: transfer_public.clone(),
    };
    let head = genesis.event_hash();
    let dm_keypair = harmony_crypto::dm::DmKeyPair::generate();
    Device {
        signing_key,
        public_key,
        transfer_key,
        transfer_public,
        genesis,
        head,
        history: Vec::new(),
        presentation: None,
        dm_keypair,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harmony_identity::fold;

    #[test]
    fn a_device_round_trips_through_its_bytes() {
        let mut device = setup_device(b"a device secret");
        let event = device.sign_unpair(vec![9u8; harmony_crypto::PUBLIC_KEY_LEN]);
        device.record_event(&event);

        let bytes = device.to_bytes();
        let restored = Device::from_bytes(&bytes).expect("a device round-trips");

        assert_eq!(restored.public_key(), device.public_key());
        assert_eq!(restored.transfer_public(), device.transfer_public());
        assert_eq!(restored.dm_public_bytes(), device.dm_public_bytes());
        assert_eq!(restored.head(), device.head());
        assert_eq!(restored.identity_chain(), device.identity_chain());
        let nonce = [3u8; 32];
        assert!(harmony_crypto::verify(
            restored.public_key(),
            &nonce,
            &restored.sign_challenge(&nonce)
        ));
    }

    #[test]
    fn from_bytes_rejects_malformed_input() {
        assert!(Device::from_bytes(&[0u8; 4]).is_err());
    }

    #[test]
    fn setup_device_produces_a_genesis_the_fold_accepts() {
        let device = setup_device(b"a device secret");
        let state = fold(&[device.genesis().clone()]).expect("a lone genesis folds");
        assert_eq!(state.root, *device.public_key());
        assert!(state.authorized.contains(device.public_key()));
    }

    #[test]
    fn genesis_commits_to_the_derived_transfer_key() {
        let device = setup_device(b"a device secret");
        match device.genesis() {
            IdentityEvent::Genesis {
                device_key,
                transfer_commitment,
            } => {
                assert_eq!(device_key, device.public_key());
                assert_eq!(transfer_commitment, device.transfer_public());
            }
            other => panic!("expected a genesis, got {other:?}"),
        }
    }

    #[test]
    fn the_transfer_key_is_derived_from_the_secret_and_device_key() {
        // Same secret, two setups: the device keys are random, so the transfer
        // keys (bound to the device key) differ.
        let d1 = setup_device(b"same secret");
        let d2 = setup_device(b"same secret");
        assert_ne!(d1.public_key(), d2.public_key());
        assert_ne!(
            d1.transfer_public(),
            d2.transfer_public(),
            "transfer key is bound to the random device key"
        );
    }

    #[test]
    fn the_head_starts_at_the_genesis() {
        let device = setup_device(b"a device secret");
        assert_eq!(device.head(), &device.genesis().event_hash());
    }

    #[test]
    fn sign_unpair_is_signed_by_both_keys_over_the_current_head() {
        let device = setup_device(b"a device secret");
        let target = vec![9u8; harmony_crypto::PUBLIC_KEY_LEN];
        let unpair = device.sign_unpair(target.clone());
        match &unpair {
            IdentityEvent::Unpair {
                parent,
                target: t,
                signer,
                signature,
                transfer_signature,
            } => {
                assert_eq!(parent, device.head());
                assert_eq!(t, &target);
                assert_eq!(signer, device.public_key());
                let signing = IdentityEvent::Unpair {
                    parent: parent.clone(),
                    target: t.clone(),
                    signer: signer.clone(),
                    signature: vec![],
                    transfer_signature: vec![],
                }
                .signing_bytes()
                .expect("an un-pair always has signing bytes");
                assert!(harmony_crypto::verify(
                    device.public_key(),
                    &signing,
                    signature
                ));
                assert!(harmony_crypto::verify(
                    device.transfer_public(),
                    &signing,
                    transfer_signature
                ));
            }
            other => panic!("expected an un-pair, got {other:?}"),
        }
    }

    #[test]
    fn sign_root_transfer_is_signed_by_both_keys_over_the_current_head() {
        let device = setup_device(b"a device secret");
        let new_root = vec![7u8; harmony_crypto::PUBLIC_KEY_LEN];
        let transfer = device.sign_root_transfer(new_root.clone());
        match &transfer {
            IdentityEvent::RootTransfer {
                parent,
                new_root: nr,
                signer,
                signature,
                transfer_signature,
            } => {
                assert_eq!(parent, device.head());
                assert_eq!(nr, &new_root);
                assert_eq!(signer, device.public_key());
                let signing = IdentityEvent::RootTransfer {
                    parent: parent.clone(),
                    new_root: nr.clone(),
                    signer: signer.clone(),
                    signature: vec![],
                    transfer_signature: vec![],
                }
                .signing_bytes()
                .expect("a root transfer always has signing bytes");
                assert!(harmony_crypto::verify(
                    device.public_key(),
                    &signing,
                    signature
                ));
                assert!(harmony_crypto::verify(
                    device.transfer_public(),
                    &signing,
                    transfer_signature
                ));
            }
            other => panic!("expected a root transfer, got {other:?}"),
        }
    }

    #[test]
    fn identity_chain_is_genesis_plus_recorded_events() {
        let mut device = setup_device(b"a device secret");
        assert_eq!(device.identity_chain(), vec![device.genesis().clone()]);

        let event = device.sign_unpair(vec![9u8; harmony_crypto::PUBLIC_KEY_LEN]);
        device.record_event(&event);
        let chain = device.identity_chain();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0], *device.genesis());
        assert_eq!(chain[1], event);
    }

    #[test]
    fn sign_challenge_produces_a_verifiable_signature() {
        let device = setup_device(b"a device secret");
        let nonce = [7u8; 32];
        let signature = device.sign_challenge(&nonce);
        assert!(harmony_crypto::verify(
            device.public_key(),
            &nonce,
            &signature
        ));
    }

    #[test]
    fn the_dm_keypair_is_generated_and_its_public_key_signs() {
        let device = setup_device(b"a device secret");
        let dm_public = device.dm_public_bytes();
        assert!(!dm_public.is_empty());
        let signature = device.sign_dm_public_key();
        assert!(harmony_crypto::dm::verify_dm_public_key(
            device.public_key(),
            &dm_public,
            &signature
        ));
    }

    #[test]
    fn a_device_round_trips_through_a_plaintext_recovery_blob() {
        let device = setup_device(b"a device secret");
        let blob = device
            .to_recovery_blob(None)
            .expect("export plaintext blob");
        assert_eq!(blob[0], RECOVERY_BLOB_VERSION);
        assert_eq!(blob[1], 0, "no passphrase means the plaintext flag");
        let restored = Device::from_recovery_blob(&blob, None).expect("import");
        assert_eq!(restored.public_key(), device.public_key());
        assert_eq!(restored.head(), device.head());
        assert_eq!(restored.dm_public_bytes(), device.dm_public_bytes());
    }

    #[test]
    fn a_device_round_trips_through_an_encrypted_recovery_blob() {
        let device = setup_device(b"a device secret");
        let blob = device
            .to_recovery_blob(Some(b"recovery passphrase"))
            .expect("export encrypted blob");
        assert_eq!(blob[1], 1, "a passphrase sets the encrypted flag");
        // Missing or wrong passphrase must fail; the right one restores it.
        assert!(Device::from_recovery_blob(&blob, None).is_err());
        assert!(Device::from_recovery_blob(&blob, Some(b"wrong")).is_err());
        let restored =
            Device::from_recovery_blob(&blob, Some(b"recovery passphrase")).expect("import");
        assert_eq!(restored.public_key(), device.public_key());
        assert_eq!(restored.dm_public_bytes(), device.dm_public_bytes());
    }

    #[test]
    fn a_malformed_or_unknown_recovery_blob_is_rejected() {
        assert!(Device::from_recovery_blob(&[], None).is_err());
        assert!(Device::from_recovery_blob(&[1], None).is_err());
        // Unknown version.
        assert!(Device::from_recovery_blob(&[9, 0], None).is_err());
        // Known version, unknown encryption flag.
        assert!(Device::from_recovery_blob(&[1, 7], None).is_err());
    }
}

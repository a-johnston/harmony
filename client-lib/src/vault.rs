//! The identities a physical device hosts, and which one it presents.
//!
//! One app install (or browser profile) can host several **identities** —
//! each a key pair plus an authorization chain — and presents exactly one at
//! a time. Identities come in two kinds by origin:
//!
//! - **local** — the one created on this device at setup; the device's own
//!   account. Exactly one per vault, and the source of the key material every
//!   paired identity forks.
//! - **paired** — picked up via pairing: the device takes on the merged chain
//!   of an identity it does not root, presenting it with the device's own key
//!   (which the pairing authorized into that identity's chain).
//!
//! The vault is pure state and selection: it holds the identities, tracks
//! which is presented, and serializes the whole lot (seeds included) for the
//! persistence and recovery layers. It does no I/O — storing it is the
//! caller's job (see `client-net`'s store).

use anyhow::{Context, Result};
use harmony_identity::{fold, DevicePublicKey, IdentityEvent};

use crate::device::Device;

/// Format version of the persisted vault bytes ([`IdentityVault::to_bytes`]).
/// Bumped if the layout changes in an incompatible way.
const VAULT_VERSION: u8 = 1;

/// Format version of the recovery-blob envelope ([`IdentityVault::to_recovery_blob`]).
/// Bumped if the layout changes in an incompatible way.
const RECOVERY_BLOB_VERSION: u8 = 1;

/// What an identity is, by origin.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum IdentityRole {
    /// The identity created on this device at setup — its own account. The
    /// device's key material roots it; every paired identity forks the same
    /// key material. Exactly one per vault.
    Local,
    /// An identity picked up via pairing: the device presents the merged chain
    /// of an identity rooted at another device, signing with its own key.
    Paired,
}

/// One identity hosted by the device: its key material and chain (a
/// [`Device`]), the root of the identity it presents, and its origin.
///
/// The `root` is the identity's root device key — the device's own key for a
/// local identity, the anchor's for a paired one. It is what the picker
/// labels an identity by, and it is recorded at add time rather than derived
/// on demand so a root migration elsewhere does not change the label's meaning
/// (origin, not current root, is what local/paired describe).
#[derive(Clone)]
pub struct VaultEntry {
    device: Device,
    root: DevicePublicKey,
    role: IdentityRole,
}

impl VaultEntry {
    /// The identity's device: key material, chain, and DM keypair. This is
    /// what a connection presents and signs with.
    pub fn device(&self) -> &Device {
        &self.device
    }

    /// The identity's device, mutably — for recording events or adopting a
    /// presentation chain.
    pub fn device_mut(&mut self) -> &mut Device {
        &mut self.device
    }

    /// The root device key of the identity this entry presents.
    pub fn root(&self) -> &DevicePublicKey {
        &self.root
    }

    /// The identity's origin: local (created here) or paired (picked up).
    pub fn role(&self) -> IdentityRole {
        self.role
    }

    /// Is this the device's own local identity?
    pub fn is_local(&self) -> bool {
        self.role == IdentityRole::Local
    }
}

/// The identities a physical device hosts, and which one it presents.
///
/// Exactly one identity is **selected**: the one its [`Device`] is presented
/// and signed with on connect. Selecting another identity switches what every
/// connection presents — selection is global (one identity across all
/// servers), since a device being different users on different servers at once
/// is odd and the niche case is two devices/profiles.
///
/// Invariants the vault maintains: the local identity is always present (it
/// is the source of the key material), it is always at index 0, and
/// `selected` is always in range. [`IdentityVault::remove_paired`] refuses to
/// remove the local identity, keeping both invariants.
#[derive(Clone)]
pub struct IdentityVault {
    entries: Vec<VaultEntry>,
    selected: usize,
}

impl IdentityVault {
    /// A fresh vault hosting one local identity, presented.
    pub fn new_local(device: Device) -> Self {
        let root = device.public_key().clone();
        Self {
            entries: vec![VaultEntry {
                device,
                root,
                role: IdentityRole::Local,
            }],
            selected: 0,
        }
    }

    /// How many identities the vault hosts.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the vault hosts no identities. Always false under the vault's
    /// invariants — a vault always hosts its local identity — but the pairing
    /// `len()` asks for.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every identity, in vault order (the local identity first).
    pub fn entries(&self) -> &[VaultEntry] {
        &self.entries
    }

    /// The identity at `index`, if in range.
    pub fn entry(&self, index: usize) -> Option<&VaultEntry> {
        self.entries.get(index)
    }

    /// The local identity — the one created on this device at setup. Always
    /// present, and the pairing exchange always uses it: a pairing extends the
    /// device's own identity, rooted at the device's own key.
    pub fn local(&self) -> &VaultEntry {
        &self.entries[self.local_index()]
    }

    /// The local identity, mutably.
    pub fn local_mut(&mut self) -> &mut VaultEntry {
        let index = self.local_index();
        &mut self.entries[index]
    }

    /// The local identity's index — the vault invariant puts it first.
    fn local_index(&self) -> usize {
        debug_assert!(
            self.entries
                .first()
                .is_some_and(|e| e.role == IdentityRole::Local),
            "the local identity is always first"
        );
        0
    }

    /// The index of the presented identity.
    pub fn selected_index(&self) -> usize {
        self.selected
    }

    /// The presented identity's device — what connections present and sign
    /// with. Panics if no identity is selected, which the vault's invariants
    /// make unreachable.
    pub fn selected(&self) -> &Device {
        debug_assert!(self.selected < self.entries.len(), "selection in range");
        &self.entries[self.selected].device
    }

    /// The presented identity's device, mutably — for recording events
    /// (an un-pair, say) against what is currently presented.
    pub fn selected_mut(&mut self) -> &mut Device {
        debug_assert!(self.selected < self.entries.len(), "selection in range");
        &mut self.entries[self.selected].device
    }

    /// Present the identity at `index` instead. Returns whether `index` was
    /// in range; an out-of-range index leaves the selection untouched.
    pub fn select(&mut self, index: usize) -> bool {
        if index < self.entries.len() {
            self.selected = index;
            true
        } else {
            false
        }
    }

    /// Add a paired identity: a fork of the local identity's key material
    /// presenting `chain` (the merged history from a completed pairing),
    /// rooted wherever that chain roots.
    ///
    /// The chain is folded first — an invalid chain is rejected rather than
    /// stored, and its fold supplies the identity's root. `dm_keypair`, when
    /// given, replaces the fork's DM keypair: a paired identity adopts the DM
    /// keypair of the identity it joined (the enrollment the pairing exchange
    /// carried), so it can read — and send in — that user's DMs. The new
    /// identity is appended; the selection is untouched (the caller decides
    /// whether to switch to it). Returns its index.
    pub fn add_paired(
        &mut self,
        chain: Vec<IdentityEvent>,
        dm_keypair: Option<harmony_crypto::dm::DmKeyPair>,
    ) -> Result<usize> {
        let state = fold(&chain).context("fold the merged identity chain")?;
        let mut device = self.entries[self.local_index()].device.clone();
        device.set_presentation_chain(chain);
        if let Some(dm) = dm_keypair {
            device.set_dm_keypair(dm);
        }
        self.entries.push(VaultEntry {
            device,
            root: state.root,
            role: IdentityRole::Paired,
        });
        Ok(self.entries.len() - 1)
    }

    /// Drop the paired identity at `index`, keeping the selection valid. The
    /// local identity cannot be dropped — the vault's key material is forked
    /// from it — and an out-of-range index is a no-op. Returns whether a
    /// paired identity was removed.
    pub fn remove_paired(&mut self, index: usize) -> bool {
        let removable =
            matches!(self.entries.get(index), Some(e) if e.role == IdentityRole::Paired);
        if !removable {
            return false;
        }
        self.entries.remove(index);
        if self.selected > index {
            self.selected -= 1;
        } else if self.selected >= self.entries.len() {
            self.selected = self.entries.len() - 1;
        }
        true
    }

    /// Serialize the whole vault — every identity, with its key material — to
    /// bytes for persistence. Rebuild with [`IdentityVault::from_bytes`].
    ///
    /// The output contains private keys (the signing and transfer seeds and
    /// the DM secrets of every identity), so the caller is responsible for
    /// storing it safely.
    pub fn to_bytes(&self) -> Vec<u8> {
        let persisted = PersistedVault {
            version: VAULT_VERSION,
            selected: self.selected,
            entries: self
                .entries
                .iter()
                .map(|e| PersistedEntry {
                    device: e.device.to_bytes(),
                    root: e.root.clone(),
                    role: e.role,
                })
                .collect(),
        };
        bincode::serialize(&persisted).expect("a PersistedVault is always serializable")
    }

    /// Rebuild a [`IdentityVault`] from bytes produced by
    /// [`IdentityVault::to_bytes`], failing only if the bytes are malformed,
    /// from an unsupported version, or violate the vault invariants (no local
    /// identity). A stored selection past the end of the entries is clamped
    /// into range rather than bricking the load.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let persisted: PersistedVault = bincode::deserialize(bytes)?;
        if persisted.version != VAULT_VERSION {
            anyhow::bail!(
                "unsupported vault version {} (expected {VAULT_VERSION})",
                persisted.version
            );
        }
        let mut entries = Vec::with_capacity(persisted.entries.len());
        for entry in persisted.entries {
            let device = Device::from_bytes(&entry.device)?;
            entries.push(VaultEntry {
                device,
                root: entry.root,
                role: entry.role,
            });
        }
        if !matches!(entries.first(), Some(e) if e.role == IdentityRole::Local) {
            anyhow::bail!("a vault hosts its local identity first");
        }
        let selected = persisted.selected.min(entries.len() - 1);
        Ok(Self { entries, selected })
    }

    /// Export a self-contained recovery blob for backup or device transfer:
    /// the whole vault, every identity.
    ///
    /// With `passphrase`, the vault bytes are sealed (Argon2id + AEAD) so the
    /// blob carries no key material in the clear; without one, the bytes are
    /// stored as-is. The blob is self-describing — [`IdentityVault::from_recovery_blob`]
    /// detects whether a passphrase is required — so an encrypted blob can't
    /// be silently imported as a plaintext one.
    pub fn to_recovery_blob(&self, passphrase: Option<&[u8]>) -> Result<Vec<u8>> {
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

    /// Restore a vault from a blob produced by [`IdentityVault::to_recovery_blob`].
    ///
    /// Fails if the blob is passphrase-protected and no passphrase was given,
    /// if the passphrase is wrong, or if the blob is malformed or from an
    /// unsupported version.
    pub fn from_recovery_blob(blob: &[u8], passphrase: Option<&[u8]>) -> Result<Self> {
        if blob.len() < 2 {
            anyhow::bail!("recovery blob is too short");
        }
        let version = blob[0];
        let encrypted = blob[1];
        let payload = &blob[2..];
        if version != RECOVERY_BLOB_VERSION {
            anyhow::bail!(
                "unsupported recovery-blob version {version} (expected {RECOVERY_BLOB_VERSION})"
            );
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
                anyhow::bail!("unknown recovery-blob encryption flag {other}");
            }
        };
        IdentityVault::from_bytes(&bytes)
    }
}

/// The persisted form of an [`IdentityVault`]: a version, the selection, and
/// one entry per identity. bincode over this is the byte form
/// [`IdentityVault::to_bytes`] writes and [`IdentityVault::from_bytes`] reads.
#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedVault {
    version: u8,
    selected: usize,
    entries: Vec<PersistedEntry>,
}

/// The persisted form of one [`VaultEntry`]. Each identity's device is
/// serialized whole (its own copy of the shared key seeds included — the
/// seeds are immutable after setup, so the duplication is inert), which keeps
/// the vault format a thin layer over [`Device`]'s existing byte form.
#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedEntry {
    device: Vec<u8>,
    root: Vec<u8>,
    role: IdentityRole,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::setup_device;
    use crate::pairing::{PairingSession, RootChoice};
    use harmony_identity::fold;

    /// Run a full pairing exchange and return the joiner's device, the
    /// anchor's device, the joiner's merged chain, and the DM keypair the
    /// joiner enrolled during the exchange (if any).
    fn paired_exchange() -> (
        Device,
        Device,
        Vec<IdentityEvent>,
        Option<harmony_crypto::dm::DmKeyPair>,
    ) {
        let anchor = setup_device(b"anchor secret");
        let joiner = setup_device(b"joiner secret");
        let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
        let mut j = PairingSession::joiner(joiner.clone());

        let offer = j.create_offer().expect("offer");
        a.process_offer(&offer).expect("process offer");
        let accept = a.create_accept().expect("accept");
        j.process_accept(&accept).expect("process accept");
        let confirm = j.create_confirm().expect("confirm");
        a.process_confirm(&confirm).expect("process confirm");

        let merged = j.merged_chain().expect("joiner merged chain");
        let dm = j.enrolled_dm_keypair().cloned();
        (joiner, anchor, merged, dm)
    }

    #[test]
    fn a_fresh_vault_hosts_one_local_identity() {
        let device = setup_device(b"a device secret");
        let own = device.public_key().clone();
        let vault = IdentityVault::new_local(device);

        assert_eq!(vault.len(), 1);
        assert_eq!(vault.selected_index(), 0);
        let entry = vault.entry(0).expect("the local entry");
        assert!(entry.is_local());
        assert_eq!(entry.role(), IdentityRole::Local);
        assert_eq!(entry.root(), &own);
        assert_eq!(vault.selected().public_key(), &own);
    }

    #[test]
    fn add_paired_adds_an_identity_rooted_at_the_peer() {
        let (_joiner, anchor, merged, _dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(setup_device(b"joiner secret"));
        let anchor_root = anchor.public_key().clone();

        let index = vault
            .add_paired(merged.clone(), None)
            .expect("a valid chain");
        assert_eq!(index, 1);
        assert_eq!(vault.len(), 2);
        assert_eq!(vault.selected_index(), 0, "the selection is untouched");

        let entry = vault.entry(1).expect("the paired entry");
        assert_eq!(entry.role(), IdentityRole::Paired);
        assert!(!entry.is_local());
        assert_eq!(entry.root(), &anchor_root);
        assert_eq!(
            entry.device().identity_chain(),
            merged,
            "the paired identity presents the merged chain"
        );
    }

    #[test]
    fn select_switches_between_identities() {
        let (_joiner, anchor, merged, _dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(setup_device(b"a device secret"));
        let local_key = vault.selected().public_key().clone();
        let local_chain = vault.selected().identity_chain();
        let anchor_root = anchor.public_key().clone();
        vault.add_paired(merged, None).expect("a valid chain");

        assert!(vault.select(1));
        assert_eq!(vault.selected_index(), 1);
        let entry = vault.entry(1).expect("the paired entry");
        assert_eq!(entry.role(), IdentityRole::Paired);
        assert_eq!(entry.root(), &anchor_root);
        assert_eq!(
            vault.selected().public_key(),
            &local_key,
            "every identity forks the device key — what differs is the chain"
        );
        assert_ne!(
            vault.selected().identity_chain(),
            local_chain,
            "the paired identity presents a different chain"
        );

        assert!(vault.select(0));
        assert_eq!(vault.selected_index(), 0);
        assert_eq!(vault.selected().public_key(), &local_key);
        assert_eq!(vault.selected().identity_chain(), local_chain);

        assert!(!vault.select(99), "an out-of-range index is refused");
        assert_eq!(vault.selected_index(), 0, "the selection is untouched");
    }

    #[test]
    fn the_paired_identity_adopts_the_enrolled_dm_keypair() {
        let (_joiner, _anchor, merged, dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(setup_device(b"a device secret"));
        let local_dm = vault.selected().dm_public_bytes();

        let index = vault.add_paired(merged, dm.clone()).expect("a valid chain");
        let entry = vault.entry(index).expect("the paired entry");
        match dm {
            Some(dm) => {
                assert_eq!(
                    entry.device().dm_public_bytes(),
                    dm.public_bytes(),
                    "the paired identity adopts the enrolled DM keypair"
                );
                assert_ne!(entry.device().dm_public_bytes(), local_dm);
            }
            None => {
                assert_eq!(
                    entry.device().dm_public_bytes(),
                    local_dm,
                    "without an enrollment the fork keeps its own DM keypair"
                );
            }
        }
    }

    #[test]
    fn remove_paired_drops_identities_but_not_the_local_one() {
        let (_joiner, _anchor, merged, _dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(setup_device(b"a device secret"));
        let first = vault
            .add_paired(merged.clone(), None)
            .expect("a valid chain");
        let second = vault.add_paired(merged, None).expect("a valid chain");
        assert_eq!((first, second), (1, 2));

        assert!(
            !vault.remove_paired(0),
            "the local identity cannot be dropped"
        );
        assert_eq!(vault.len(), 3);

        assert!(vault.remove_paired(2));
        assert_eq!(vault.len(), 2);
        assert!(!vault.remove_paired(9), "an out-of-range index is a no-op");

        // Selecting the last entry, then removing it, keeps the selection in
        // range rather than dangling.
        assert!(vault.select(1));
        assert!(vault.remove_paired(1));
        assert_eq!(vault.len(), 1);
        assert_eq!(vault.selected_index(), 0);
        assert_eq!(vault.entry(0).expect("local").role(), IdentityRole::Local);
    }

    #[test]
    fn add_paired_rejects_a_chain_that_does_not_fold() {
        let mut vault = IdentityVault::new_local(setup_device(b"a device secret"));
        // An empty chain has no genesis: the fold rejects it, and nothing is
        // stored.
        let err = vault.add_paired(Vec::new(), None).unwrap_err();
        assert!(
            err.to_string().contains("fold the merged identity chain"),
            "expected the fold context, got: {err:?}"
        );
        assert_eq!(vault.len(), 1, "a rejected chain is not stored");
    }

    #[test]
    fn the_vault_round_trips_through_its_bytes() {
        let (_joiner, _anchor, merged, dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(setup_device(b"a device secret"));
        let local_key = vault.selected().public_key().clone();
        vault.add_paired(merged, dm).expect("a valid chain");
        assert!(vault.select(1));

        let restored = IdentityVault::from_bytes(&vault.to_bytes()).expect("a vault round-trips");
        assert_eq!(restored.len(), 2);
        assert_eq!(restored.selected_index(), 1);
        assert_eq!(
            restored.entry(0).expect("local").root(),
            &local_key,
            "the local root survives"
        );
        assert_eq!(
            restored.entry(1).expect("paired").role(),
            IdentityRole::Paired
        );
        assert_eq!(
            restored.selected().identity_chain(),
            vault.selected().identity_chain()
        );
        // The restored key material still signs.
        let nonce = [3u8; 32];
        assert!(harmony_crypto::verify(
            restored.selected().public_key(),
            &nonce,
            &restored.selected().sign_challenge(&nonce)
        ));
    }

    #[test]
    fn from_bytes_rejects_a_vault_whose_local_identity_is_not_first() {
        // The vault invariant puts the local identity first (it is the key
        // material source). A hand-built blob violating it — a paired entry
        // first, or no local entry at all — is rejected at the boundary.
        let device = setup_device(b"a device secret");
        let paired_first = PersistedVault {
            version: VAULT_VERSION,
            selected: 0,
            entries: vec![
                PersistedEntry {
                    device: device.to_bytes(),
                    root: device.public_key().clone(),
                    role: IdentityRole::Paired,
                },
                PersistedEntry {
                    device: device.to_bytes(),
                    root: device.public_key().clone(),
                    role: IdentityRole::Local,
                },
            ],
        };
        let bytes = bincode::serialize(&paired_first).expect("serialize");
        assert!(IdentityVault::from_bytes(&bytes).is_err());

        let none_local = PersistedVault {
            version: VAULT_VERSION,
            selected: 0,
            entries: vec![PersistedEntry {
                device: device.to_bytes(),
                root: device.public_key().clone(),
                role: IdentityRole::Paired,
            }],
        };
        let bytes = bincode::serialize(&none_local).expect("serialize");
        assert!(IdentityVault::from_bytes(&bytes).is_err());
    }

    #[test]
    fn local_accessors_reach_the_local_identity() {
        let (_joiner, _anchor, merged, _dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(setup_device(b"a device secret"));
        let local_key = vault.local().device().public_key().clone();
        vault.add_paired(merged, None).expect("a valid chain");
        assert!(vault.select(1));

        // local() reaches the local identity even when another is selected.
        assert!(vault.local().is_local());
        assert_eq!(vault.local().device().public_key(), &local_key);

        // Recording against the local identity advances its head, not the
        // selected (paired) identity's.
        let paired_head = vault.selected().head().clone();
        let event = vault
            .local_mut()
            .device_mut()
            .sign_unpair(vec![9u8; harmony_crypto::PUBLIC_KEY_LEN]);
        vault.local_mut().device_mut().record_event(&event);
        assert_eq!(vault.local().device().head(), &event.event_hash());
        assert_eq!(vault.selected().head(), &paired_head);
    }

    #[test]
    fn the_vault_round_trips_through_recovery_blobs() {
        let (_joiner, _anchor, merged, _dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(setup_device(b"a device secret"));
        vault.add_paired(merged, None).expect("a valid chain");

        // Plaintext blob.
        let blob = vault.to_recovery_blob(None).expect("export plaintext");
        assert_eq!(blob[0], RECOVERY_BLOB_VERSION);
        assert_eq!(blob[1], 0, "no passphrase means the plaintext flag");
        let restored = IdentityVault::from_recovery_blob(&blob, None).expect("import");
        assert_eq!(restored.len(), vault.len());
        assert_eq!(restored.selected_index(), vault.selected_index());

        // Encrypted blob: missing or wrong passphrase fails; the right one
        // restores the whole vault.
        let blob = vault
            .to_recovery_blob(Some(b"recovery passphrase"))
            .expect("export encrypted");
        assert_eq!(blob[1], 1, "a passphrase sets the encrypted flag");
        assert!(IdentityVault::from_recovery_blob(&blob, None).is_err());
        assert!(IdentityVault::from_recovery_blob(&blob, Some(b"wrong")).is_err());
        let restored =
            IdentityVault::from_recovery_blob(&blob, Some(b"recovery passphrase")).expect("import");
        assert_eq!(restored.len(), vault.len());
        assert_eq!(
            restored.entry(1).expect("paired").role(),
            IdentityRole::Paired
        );
    }

    #[test]
    fn a_malformed_or_unknown_recovery_blob_is_rejected() {
        assert!(IdentityVault::from_recovery_blob(&[], None).is_err());
        assert!(IdentityVault::from_recovery_blob(&[1], None).is_err());
        // Unknown version.
        assert!(IdentityVault::from_recovery_blob(&[9, 0], None).is_err());
        // Known version, unknown encryption flag.
        assert!(IdentityVault::from_recovery_blob(&[1, 7], None).is_err());
    }

    #[test]
    fn the_paired_identity_chain_folds_with_the_local_one() {
        // The whole point of the merged chain: the paired identity's chain
        // folds, and roots at the peer — while the local identity still roots
        // at the device's own key.
        let (joiner, anchor, merged, _dm) = paired_exchange();
        let mut vault = IdentityVault::new_local(joiner);
        vault
            .add_paired(merged.clone(), None)
            .expect("a valid chain");

        let local_state = fold(&vault.entry(0).expect("local").device().identity_chain())
            .expect("the local chain folds");
        assert_eq!(local_state.root, *vault.selected().public_key());

        let paired_state = fold(&merged).expect("the merged chain folds");
        assert_eq!(paired_state.root, *anchor.public_key());
        assert!(
            paired_state
                .authorized
                .contains(vault.entry(0).expect("local").device().public_key()),
            "the device key is authorized in the identity it paired into"
        );
    }
}

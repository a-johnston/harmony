//! Client-side persistence: the identities a device hosts, and the
//! joined-server registry.
//!
//! The identity vault ([`load_vault`]) is the primary store: every identity
//! the device hosts, and which one it presents. The single-device store
//! ([`load_device`]) is its predecessor — a store with only a device
//! migrates into a one-identity vault on first vault load. All are stored the
//! same way: the desktop transport keeps them as files under the user's home
//! (`~/.harmony/vault.bin`, `~/.harmony/device.bin`, `~/.harmony/servers.bin`);
//! the web transport keeps them in `localStorage` (base64-encoded —
//! localStorage is string-keyed), under `harmony-vault`, `harmony-device`,
//! and `harmony-servers`.
//!
//! The device store holds raw key material (signing and transfer seeds, the DM
//! secret), so it is the client's most sensitive stored data. Neither store is
//! strongly encrypted at rest: a plaintext store trades exposure risk for a
//! chat-app UX that does not prompt for a passphrase on every launch (and web
//! `localStorage` cannot be protected from XSS anyway). The portable *recovery
//! blob* — export / import, where an optional passphrase encrypts the key
//! material — is the off-device path for the device; see the milestone ledger.
//! Key material never leaves the device through this module. The registry holds
//! no secrets — only server names and addresses.

use anyhow::Result;
use harmony_client_lib::{setup_device, Device, IdentityVault};

use crate::registry::ServerRegistry;
use crate::settings::Settings;

/// Storage item names. On desktop an item `name` is the file
/// `~/.harmony/{name}.bin`; on web it is the `localStorage` key `harmony-{name}`.
const DEVICE_ITEM: &str = "device";
const VAULT_ITEM: &str = "vault";
const REGISTRY_ITEM: &str = "servers";
const SETTINGS_ITEM: &str = "settings";

/// Load the persisted device, if one exists.
pub fn load_device() -> Result<Option<Device>> {
    platform::load_bytes(DEVICE_ITEM)?
        .map(|bytes| Device::from_bytes(&bytes))
        .transpose()
}

/// Persist `device` so the next launch reuses the same identity.
pub fn save_device(device: &Device) -> Result<()> {
    platform::save_bytes(DEVICE_ITEM, &device.to_bytes())
}

/// Load the persisted device, or create a fresh one from `secret` and persist
/// it. The secret only seeds the *first* device's transfer key; once stored,
/// the persisted device is authoritative (a reload reuses the same identity
/// instead of minting a new unrelated user).
pub fn load_or_create_device(secret: &[u8]) -> Result<Device> {
    if let Some(device) = load_device()? {
        return Ok(device);
    }
    let device = setup_device(secret);
    save_device(&device)?;
    Ok(device)
}

/// Load the persisted identity vault, if one exists.
pub fn load_vault() -> Result<Option<IdentityVault>> {
    platform::load_bytes(VAULT_ITEM)?
        .map(|bytes| IdentityVault::from_bytes(&bytes))
        .transpose()
}

/// Persist the identity vault so the next launch reuses the same identities
/// and selection.
pub fn save_vault(vault: &IdentityVault) -> Result<()> {
    platform::save_bytes(VAULT_ITEM, &vault.to_bytes())
}

/// Load the persisted identity vault, or create a fresh one from `secret` and
/// persist it.
///
/// A store that predates the vault — a single device, no vault — migrates:
/// the device becomes the vault's one local identity, presented. The old
/// device item is left in place (inert once the vault is the store the app
/// reads); nothing is deleted from under the user.
pub fn load_or_create_vault(secret: &[u8]) -> Result<IdentityVault> {
    if let Some(vault) = load_vault()? {
        return Ok(vault);
    }
    if let Some(device) = load_device()? {
        let vault = IdentityVault::new_local(device);
        save_vault(&vault)?;
        return Ok(vault);
    }
    let vault = IdentityVault::new_local(setup_device(secret));
    save_vault(&vault)?;
    Ok(vault)
}

/// Load the persisted joined-server registry, or an empty one if nothing has
/// been saved yet.
pub fn load_registry() -> Result<ServerRegistry> {
    Ok(platform::load_bytes(REGISTRY_ITEM)?
        .map(|bytes| ServerRegistry::from_bytes(&bytes))
        .transpose()?
        .unwrap_or_default())
}

/// Persist the joined-server registry so the next launch sees the same list.
pub fn save_registry(registry: &ServerRegistry) -> Result<()> {
    platform::save_bytes(REGISTRY_ITEM, &registry.to_bytes())
}

/// Load the persisted settings, or defaults when nothing has been saved — or
/// the stored blob cannot be read. Settings are non-critical, so a corrupt blob
/// falls back to defaults rather than bricking the launch.
pub fn load_settings() -> Result<Settings> {
    Ok(platform::load_bytes(SETTINGS_ITEM)?
        .and_then(|bytes| Settings::from_bytes(&bytes).ok())
        .unwrap_or_default())
}

/// Persist the settings so the next launch restores them.
pub fn save_settings(settings: &Settings) -> Result<()> {
    platform::save_bytes(SETTINGS_ITEM, &settings.to_bytes())
}

/// Desktop: item files under `~/.harmony`.
#[cfg(feature = "desktop")]
mod platform {
    use anyhow::{Context, Result};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Where a stored item lives: `~/.harmony/{name}.bin`.
    fn item_path(name: &str) -> Result<PathBuf> {
        let home =
            std::env::var("HOME").context("HOME is not set; cannot locate client storage")?;
        Ok(PathBuf::from(home)
            .join(".harmony")
            .join(format!("{name}.bin")))
    }

    pub fn load_bytes(name: &str) -> Result<Option<Vec<u8>>> {
        read_file(&item_path(name)?)
    }

    pub fn save_bytes(name: &str, bytes: &[u8]) -> Result<()> {
        write_file(bytes, &item_path(name)?)
    }

    fn read_file(path: &Path) -> Result<Option<Vec<u8>>> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read item file {}", path.display())),
        }
    }

    fn write_file(bytes: &[u8], path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        fs::write(path, bytes).with_context(|| format!("write item file {}", path.display()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::registry::ServerRegistry;

        #[test]
        fn an_item_file_round_trips() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("item.bin");
            let bytes = vec![1u8, 2, 3, 4, 5];
            write_file(&bytes, &path).expect("write");
            assert_eq!(
                read_file(&path).expect("read").as_deref(),
                Some(bytes.as_slice())
            );
        }

        #[test]
        fn a_missing_item_file_reads_as_none() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("absent.bin");
            assert!(read_file(&path).expect("read missing").is_none());
        }

        #[test]
        fn a_registry_round_trips_through_the_file_layer() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("servers.bin");
            let mut registry = ServerRegistry::new();
            registry.add("alpha", "127.0.0.1:9000");
            registry.add("beta", "127.0.0.1:9001");
            // The same composition save_registry / load_registry perform.
            write_file(&registry.to_bytes(), &path).expect("write");
            let bytes = read_file(&path).expect("read").expect("item was written");
            let loaded = ServerRegistry::from_bytes(&bytes).expect("deserialize");
            assert_eq!(loaded, registry);
        }
    }
}

/// Web: item blobs in `localStorage`, base64-encoded.
#[cfg(feature = "wasm")]
mod platform {
    use anyhow::{anyhow, Result};
    use base64::{engine::general_purpose, Engine as _};

    fn storage() -> Option<web_sys::Storage> {
        // `local_storage` is `Result<Option<Storage>, JsValue>` — localStorage
        // can be unavailable — so `.ok().flatten()` collapses to `Option<Storage>`.
        web_sys::window().and_then(|w| w.local_storage().ok().flatten())
    }

    /// The `localStorage` key an item is stored under.
    fn key(name: &str) -> String {
        format!("harmony-{name}")
    }

    pub fn load_bytes(name: &str) -> Result<Option<Vec<u8>>> {
        let Some(storage) = storage() else {
            return Ok(None);
        };
        let Some(b64) = storage.get_item(&key(name)).ok().flatten() else {
            return Ok(None);
        };
        let bytes = general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| anyhow!("stored blob {} is not valid base64: {e}", key(name)))?;
        Ok(Some(bytes))
    }

    pub fn save_bytes(name: &str, bytes: &[u8]) -> Result<()> {
        let storage = storage().ok_or_else(|| anyhow!("no web storage available"))?;
        let b64 = general_purpose::STANDARD.encode(bytes);
        storage
            .set_item(&key(name), &b64)
            .map_err(|e| anyhow!("localStorage write failed: {e:?}"))?;
        Ok(())
    }
}

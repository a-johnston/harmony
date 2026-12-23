//! Device persistence: keep a device's identity across restarts.
//!
//! A [`Device`] holds raw key material (its signing and transfer seeds and its
//! DM secret), so this is the client's most sensitive stored data. The desktop
//! transport keeps it in a file under the user's home; the web transport keeps
//! it in `localStorage` (base64-encoded — localStorage is string-keyed).
//!
//! Neither store is strongly encrypted at rest: a plaintext store trades
//! exposure risk for a chat-app UX that does not prompt for a passphrase on
//! every launch (and web `localStorage` cannot be protected from XSS anyway).
//! The portable *recovery blob* — export / import, where an optional passphrase
//! encrypts the key material — is the off-device path; see the milestone
//! ledger. Key material never leaves the device through this module.

use anyhow::Result;
use harmony_client_lib::{setup_device, Device};

/// The `localStorage` key the web device blob is stored under.
#[cfg(feature = "wasm")]
const DEVICE_KEY: &str = "harmony-device";

/// Load the persisted device, if one exists.
pub fn load_device() -> Result<Option<Device>> {
    platform::load_bytes()?
        .map(|bytes| Device::from_bytes(&bytes))
        .transpose()
}

/// Persist `device` so the next launch reuses the same identity.
pub fn save_device(device: &Device) -> Result<()> {
    platform::save_bytes(&device.to_bytes())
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

/// Desktop: a device file under `~/.harmony`.
#[cfg(feature = "desktop")]
mod platform {
    use anyhow::{Context, Result};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Where the desktop device file lives: `~/.harmony/device.bin`.
    fn device_path() -> Result<PathBuf> {
        let home =
            std::env::var("HOME").context("HOME is not set; cannot locate device storage")?;
        Ok(PathBuf::from(home).join(".harmony").join("device.bin"))
    }

    pub fn load_bytes() -> Result<Option<Vec<u8>>> {
        read_file(&device_path()?)
    }

    pub fn save_bytes(bytes: &[u8]) -> Result<()> {
        write_file(bytes, &device_path()?)
    }

    fn read_file(path: &Path) -> Result<Option<Vec<u8>>> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read device file {}", path.display())),
        }
    }

    fn write_file(bytes: &[u8], path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        fs::write(path, bytes).with_context(|| format!("write device file {}", path.display()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_device_file_round_trips() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("device.bin");
            let bytes = vec![1u8, 2, 3, 4, 5];
            write_file(&bytes, &path).expect("write");
            assert_eq!(
                read_file(&path).expect("read").as_deref(),
                Some(bytes.as_slice())
            );
        }

        #[test]
        fn a_missing_device_file_reads_as_none() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let path = tmp.path().join("absent.bin");
            assert!(read_file(&path).expect("read missing").is_none());
        }
    }
}

/// Web: the device blob in `localStorage`, base64-encoded.
#[cfg(feature = "wasm")]
mod platform {
    use anyhow::{anyhow, Result};
    use base64::{engine::general_purpose, Engine as _};

    fn storage() -> Option<web_sys::Storage> {
        // `local_storage` is `Result<Option<Storage>, JsValue>` — localStorage
        // can be unavailable — so `.ok().flatten()` collapses to `Option<Storage>`.
        web_sys::window().and_then(|w| w.local_storage().ok().flatten())
    }

    pub fn load_bytes() -> Result<Option<Vec<u8>>> {
        let Some(storage) = storage() else {
            return Ok(None);
        };
        let Some(b64) = storage.get_item(super::DEVICE_KEY).ok().flatten() else {
            return Ok(None);
        };
        let bytes = general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| anyhow!("stored device blob is not valid base64: {e}"))?;
        Ok(Some(bytes))
    }

    pub fn save_bytes(bytes: &[u8]) -> Result<()> {
        let storage = storage().ok_or_else(|| anyhow!("no web storage available"))?;
        let b64 = general_purpose::STANDARD.encode(bytes);
        storage
            .set_item(super::DEVICE_KEY, &b64)
            .map_err(|e| anyhow!("localStorage write failed: {e:?}"))?;
        Ok(())
    }
}

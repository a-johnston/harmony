//! Client-side settings: user-configurable app preferences kept across
//! restarts.
//!
//! Persisted the same way as the device and the server registry (see `store`):
//! desktop keeps them under `~/.harmony/settings.bin`, web in `localStorage`
//! (`harmony-settings`). They hold no secrets — appearance and similar
//! preferences.

use serde::{Deserialize, Serialize};

/// The colour theme the app renders with. [`Theme::System`] follows the OS
/// `prefers-color-scheme`; [`Theme::Light`] / [`Theme::Dark`] force the palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Theme {
    /// Follow the operating system's colour scheme.
    #[default]
    System,
    /// Always the light palette.
    Light,
    /// Always the dark palette.
    Dark,
}

/// User-configurable settings, persisted across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Settings {
    /// The colour theme.
    #[serde(default)]
    pub theme: Theme,
}

impl Settings {
    /// Serialise for storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("Settings is always serializable")
    }

    /// Rebuild from [`to_bytes`](Self::to_bytes) output.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(bincode::deserialize(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip() {
        let settings = Settings {
            theme: Theme::Light,
        };
        let restored = Settings::from_bytes(&settings.to_bytes()).expect("round trip");
        assert_eq!(restored, settings);
    }

    #[test]
    fn default_settings_use_the_system_theme() {
        assert_eq!(Settings::default().theme, Theme::System);
    }

    #[test]
    fn from_bytes_rejects_malformed_input() {
        assert!(Settings::from_bytes(&[0xff, 0xff, 0xff]).is_err());
    }
}

//! macOS microphone permission (TCC) handling for desktop voice.
//!
//! macOS gates microphone access per *responsible process* — for a binary run
//! from a terminal, that is the terminal app. When the permission is denied
//! (or was never answered), opening a capture stream yields silence at the
//! full sample rate with no error: the worst kind of failure, because the
//! pipeline looks healthy while nothing is heard. This module checks the
//! authorization state before capture starts and turns each state into either
//! "proceed" or a message that says what to do.
//!
//! The check is one synchronous Objective-C message —
//! `+[AVCaptureDevice authorizationStatusForMediaType:]` — sent through
//! `objc2`. The `notDetermined` state proceeds: opening the capture stream
//! triggers the system prompt on its own, so no separate request (and no
//! completion-block plumbing) is needed. Only macOS has TCC; other targets
//! report no state and proceed unchecked.

use anyhow::{anyhow, Result};

/// The TCC microphone authorization states, mirroring `AVAuthorizationStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicPermission {
    /// The user has not been asked yet. Opening capture triggers the system
    /// prompt, so this state proceeds.
    NotDetermined,
    /// A system or MDM restriction: no prompt will ever appear.
    Restricted,
    /// Denied — by the user or an earlier prompt. No prompt will appear
    /// either; the user must enable it in System Settings.
    Denied,
    /// Granted.
    Authorized,
}

impl MicPermission {
    /// Map a raw `AVAuthorizationStatus` value. An unknown future state
    /// degrades to [`MicPermission::NotDetermined`] (proceed), never to a
    /// false denial.
    fn from_raw(raw: i64) -> Self {
        match raw {
            0 => Self::NotDetermined,
            1 => Self::Restricted,
            2 => Self::Denied,
            3 => Self::Authorized,
            _ => Self::NotDetermined,
        }
    }

    /// Whether capture may start, with an actionable message when it may not.
    pub fn ensure_usable(&self) -> Result<()> {
        match self {
            Self::Authorized | Self::NotDetermined => Ok(()),
            Self::Restricted => Err(anyhow!(
                "microphone access is restricted on this Mac; ask your \
                 administrator (System Settings → Privacy & Security → \
                 Microphone)"
            )),
            Self::Denied => Err(anyhow!(
                "microphone permission is denied — enable it in System \
                 Settings → Privacy & Security → Microphone for the app \
                 running Harmony, then retry"
            )),
        }
    }
}

/// The microphone authorization state for this process, or `None` where there
/// is no TCC to check (every non-macOS target): capture proceeds unchecked
/// there.
pub fn microphone_permission() -> Option<MicPermission> {
    #[cfg(target_os = "macos")]
    {
        authorization_status_raw().map(MicPermission::from_raw)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// The single entry point the voice backend calls before opening capture:
/// proceed when usable, otherwise a message that says what to do.
pub fn ensure_microphone_usable() -> Result<()> {
    match microphone_permission() {
        Some(permission) => permission.ensure_usable(),
        None => Ok(()),
    }
}

/// `+[AVCaptureDevice authorizationStatusForMediaType:]`, as a raw
/// `AVAuthorizationStatus`. `None` when the class is not registered (which
/// should not happen once AVFoundation is linked): the caller then proceeds
/// unchecked rather than blocking voice on a failed diagnostic.
#[cfg(target_os = "macos")]
fn authorization_status_raw() -> Option<i64> {
    use objc2::msg_send;
    use objc2::runtime::{AnyClass, AnyObject};

    // AVMediaTypeAudio is the AVFoundation constant for the audio media type
    // (an `NSString *` global).
    #[link(name = "AVFoundation", kind = "framework")]
    extern "C" {
        static AVMediaTypeAudio: *const AnyObject;
    }

    let class = AnyClass::get(c"AVCaptureDevice")?;
    let media_type = unsafe { &*AVMediaTypeAudio };
    let status: i64 = unsafe { msg_send![class, authorizationStatusForMediaType: media_type] };
    Some(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_status_maps_to_the_expected_states() {
        assert_eq!(MicPermission::from_raw(0), MicPermission::NotDetermined);
        assert_eq!(MicPermission::from_raw(1), MicPermission::Restricted);
        assert_eq!(MicPermission::from_raw(2), MicPermission::Denied);
        assert_eq!(MicPermission::from_raw(3), MicPermission::Authorized);
    }

    #[test]
    fn only_denied_and_restricted_block_capture() {
        assert!(MicPermission::Authorized.ensure_usable().is_ok());
        // notDetermined proceeds: opening capture triggers the system prompt.
        assert!(MicPermission::NotDetermined.ensure_usable().is_ok());
        let denied = MicPermission::Denied.ensure_usable().unwrap_err();
        assert!(denied.to_string().contains("System Settings"));
        let restricted = MicPermission::Restricted.ensure_usable().unwrap_err();
        assert!(restricted.to_string().contains("restricted"));
    }

    /// The class lookup is permission-independent: AVFoundation is linked, so
    /// AVCaptureDevice is always registered on macOS.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_authorization_state_is_reachable_on_macos() {
        assert!(microphone_permission().is_some());
    }
}

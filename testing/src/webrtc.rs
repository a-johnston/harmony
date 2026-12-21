//! WebRTC peer-setup helpers for tests: build a `PeerConnection` over a media
//! engine, a standard event handler that signals ICE-gathering / connection /
//! remote-track events over channels, and VP8 codec wiring.
//!
//! Also hosts [`drive`], the harness that runs a test future on webrtc's
//! runtime under a timeout (the PoC's `drive_poc`, generalized for reuse).

use std::future::Future;
use std::time::Duration;

use anyhow::Result;

/// Default bound for a test future driven on webrtc's runtime. A hung
/// connection fails via this timeout rather than blocking the suite forever.
pub const DRIVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Drive `future` to completion on webrtc's runtime, failing via [`DRIVE_TIMEOUT`]
/// rather than hanging. The future's own `Result` is propagated (panicking on
/// `Err`), so test bodies can use `?`.
pub fn drive(future: impl Future<Output = Result<()>> + Send + 'static) {
    let runtime =
        webrtc::runtime::default_runtime().expect("webrtc runtime (runtime-tokio feature)");

    // `block_on` requires an `Output = ()` future, so the inner result is parked
    // in a slot and inspected after the block completes.
    let mut outcome = None;
    {
        let slot = &mut outcome;
        let rt = runtime.clone();
        runtime.block_on(Box::pin(async move {
            *slot = Some(webrtc::runtime::timeout(&*rt, DRIVE_TIMEOUT, future).await);
        }));
    }

    match outcome.expect("test future did not run") {
        Ok(res) => res.expect("test failed"),
        Err(_) => panic!("test timed out after {DRIVE_TIMEOUT:?}"),
    }
}

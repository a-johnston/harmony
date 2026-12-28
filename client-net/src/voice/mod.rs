//! Target-neutral voice session logic: the peer mesh, the offer/answer glare
//! rule, and signal dispatch that sit above the platform media layer.
//!
//! A voice channel is a small p2p mesh — one peer connection per channel
//! member, no media relay (DESIGN.md -> Voice and video). *Which* peers are
//! connected, *who* creates an offer when both sides add each other at once
//! (the deterministic "lower user id offers" rule), and *which* relayed signals
//! are honored are the same on every target. The mechanics that differ —
//! capturing the microphone, moving RTP, playing audio — live in a
//! [`VoiceBackend`]: the web target implements it over web-sys
//! `RTCPeerConnection`, the desktop target over webrtc-rs.
//!
//! Keeping that policy here (and not in either backend) is what lets the two
//! targets share one mesh without sharing a WebRTC implementation.

use std::collections::HashSet;

use anyhow::Result;
use async_trait::async_trait;
use harmony_protocol::{SignalPayload, UserId};

#[cfg(feature = "wasm")]
mod web;
#[cfg(feature = "wasm")]
pub use web::WebVoiceBackend;

#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "desktop")]
pub use desktop::DesktopVoiceBackend;

/// The platform-specific half of a voice session: local media capture plus one
/// connection per peer. The shared [`VoiceSession`] drives this for the mesh,
/// the glare rule and signal dispatch; the backend itself never decides *who*
/// offers or *which* signals to honor.
///
/// The mesh methods are async because the desktop backend drives webrtc-rs,
/// which is async end to end. The web backend's bodies stay synchronous (the
/// browser's callbacks fire on the JS event loop), so they simply gain `async`.
#[async_trait(?Send)]
pub trait VoiceBackend {
    /// Whether the local capture includes a camera.
    fn has_video(&self) -> bool;

    /// Toggle the local camera. The track stays negotiated; disabling it stops
    /// frames flowing without renegotiation. No-op without a camera.
    fn set_video_enabled(&self, on: bool);

    /// Tear the session down: close every peer connection and stop local
    /// capture and playback. Called when the user leaves voice, so the backend
    /// is inert before the pool drops it; dropping is only a safety net for
    /// paths that never call this.
    async fn shutdown(&mut self);

    /// Connect to `peer`: create the connection and carry the local media. The
    /// caller has already de-duplicated and skipped self.
    async fn add_peer(&mut self, peer: UserId) -> Result<()>;

    /// Create and send the offer for `peer`. The caller has already applied the
    /// glare rule, so this side owns the offer.
    async fn offer(&mut self, peer: UserId);

    /// Apply a relayed signal (SDP or a trickle-ICE candidate) from `peer`. The
    /// caller has already confirmed `peer` is in the mesh.
    async fn handle_signal(&mut self, peer: UserId, payload: &SignalPayload) -> Result<()>;

    /// Drop the connection to `peer` and its media sinks.
    async fn remove_peer(&mut self, peer: UserId);
}

/// A voice channel's media session: the mesh policy — who is connected, who
/// offers, which signals are honored — above a platform [`VoiceBackend`].
///
/// Created when a join is confirmed and dropped on leave, which closes every
/// peer connection through the backend.
pub struct VoiceSession {
    self_id: UserId,
    backend: Box<dyn VoiceBackend>,
    /// The peers this side has a connection to (the mesh).
    mesh: HashSet<UserId>,
}

impl VoiceSession {
    /// Wrap a prepared `backend` for user `self_id`. `self_id` breaks
    /// offer/answer glare deterministically (the lower id offers).
    pub fn new(self_id: UserId, backend: Box<dyn VoiceBackend>) -> Self {
        Self {
            self_id,
            backend,
            mesh: HashSet::new(),
        }
    }

    /// Connect to `peer` unless it is self or already in the mesh.
    pub async fn add_peer(&mut self, peer: UserId) -> Result<()> {
        if peer == self.self_id || self.mesh.contains(&peer) {
            return Ok(());
        }
        self.backend.add_peer(peer).await?;
        self.mesh.insert(peer);
        Ok(())
    }

    /// Offer for `peer` when this side owns it: the lower user id creates the
    /// offer, which avoids glare when both sides add each other at once.
    pub async fn offer_for(&mut self, peer: UserId) {
        if self.self_id < peer && self.mesh.contains(&peer) {
            self.backend.offer(peer).await;
        }
    }

    /// Offer for every peer this side owns (the initial mesh after a join).
    pub async fn start_offers(&mut self) {
        let peers: Vec<UserId> = self.mesh.iter().copied().collect();
        for peer in peers {
            self.offer_for(peer).await;
        }
    }

    /// Apply a signal from `peer`. Signals from peers not in the mesh (they
    /// left before the signal arrived) are ignored.
    pub async fn handle_signal(&mut self, peer: UserId, payload: &SignalPayload) -> Result<()> {
        if !self.mesh.contains(&peer) {
            return Ok(());
        }
        self.backend.handle_signal(peer, payload).await
    }

    /// Drop the connection to `peer`.
    pub async fn remove_peer(&mut self, peer: UserId) {
        if self.mesh.remove(&peer) {
            self.backend.remove_peer(peer).await;
        }
    }

    /// The peers currently connected to.
    pub fn peers(&self) -> impl Iterator<Item = UserId> + '_ {
        self.mesh.iter().copied()
    }

    /// Whether the local capture includes a camera.
    pub fn has_video(&self) -> bool {
        self.backend.has_video()
    }

    /// Toggle the local camera (a no-op when there is none).
    pub fn set_video_enabled(&self, on: bool) {
        self.backend.set_video_enabled(on);
    }

    /// Shut the session down: the backend closes its connections and stops
    /// local media. The pool removes the session afterwards.
    pub async fn shutdown(&mut self) {
        self.backend.shutdown().await;
    }
}

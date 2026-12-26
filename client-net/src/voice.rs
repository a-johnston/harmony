//! Browser-native WebRTC voice for the wasm target: the p2p mesh behind a
//! joined voice channel (DESIGN.md -> Voice and video).
//!
//! One [`RtcPeerConnection`] per peer in the channel — voice channels stay
//! small in practice, so a mesh scales fine and avoids running an audio
//! relay. The browser does DTLS / SRTP natively; this module only wires
//! capture, the connection mesh, and playback. SDP and trickle-ICE candidates
//! travel over the server's signal relay ([`SignalPayload`]); the
//! deterministic rule "the lower user id creates the offer" avoids glare
//! when both sides add each other at once.
//!
//! Wasm-only: `RtcPeerConnection` here is the browser's, reached through
//! `web-sys`. The desktop target has no webview-provided WebRTC yet, so the
//! pool's desktop twin exposes no-op voice methods instead.
//!
//! WebRTC callbacks are converted to JS functions with `into_js_value`; the
//! peer connection holds the reference, so the closure dies with the
//! connection (no leaked `forget` closures).

use std::collections::HashMap;
use std::rc::Rc;

use anyhow::{anyhow, Result};
use harmony_protocol::{SdpKind, SignalPayload, UserId};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::{spawn_local, JsFuture};
use web_sys::{
    HtmlAudioElement, MediaStream, MediaStreamConstraints, MediaStreamTrack, RtcConfiguration,
    RtcIceCandidateInit, RtcPeerConnection, RtcSdpType, RtcSessionDescription,
    RtcSessionDescriptionInit, RtcTrackEvent,
};

/// Public STUN server for server-reflexive candidates; TURN is the hard-NAT
/// fallback and lands with the network-polish work (DESIGN.md -> Voice and
/// video).
const STUN_URL: &str = "stun:stun.l.google.com:19302";

/// Routes an outgoing signal to a peer (the pool wires this to the
/// connection's signal relay).
type SignalSend = Rc<dyn Fn(UserId, SignalPayload)>;

/// One peer's connection plus its playback element.
struct Peer {
    pc: RtcPeerConnection,
    #[allow(dead_code)] // kept for a future per-peer mute control
    audio: HtmlAudioElement,
}

/// A voice channel's media session: the local capture plus one mesh peer per
/// channel member. Created when a join is confirmed and dropped on leave,
/// which closes every connection.
pub struct VoiceSession {
    self_id: UserId,
    local: MediaStream,
    on_signal: SignalSend,
    peers: HashMap<UserId, Peer>,
}

impl VoiceSession {
    /// Capture the microphone. `self_id` breaks offer/answer glare
    /// deterministically (the lower id offers); `on_signal` routes signaling.
    pub async fn new(self_id: UserId, on_signal: SignalSend) -> Result<Self> {
        let window = web_sys::window().ok_or_else(|| anyhow!("no window"))?;
        let devices = window
            .navigator()
            .media_devices()
            .map_err(|e| anyhow!("this browser has no media devices: {e:?}"))?;
        let constraints = MediaStreamConstraints::new();
        constraints.set_audio(&JsValue::TRUE);
        let promise = devices
            .get_user_media_with_constraints(&constraints)
            .map_err(|e| anyhow!("media capture failed: {e:?}"))?;
        let stream = JsFuture::from(promise)
            .await
            .map_err(|e| anyhow!("microphone unavailable: {e:?}"))?
            .dyn_into::<MediaStream>()
            .map_err(|_| anyhow!("media capture did not return a stream"))?;
        Ok(Self {
            self_id,
            local: stream,
            on_signal,
            peers: HashMap::new(),
        })
    }

    /// The captured local stream (diagnostics / a future self-view).
    pub fn local_stream(&self) -> &MediaStream {
        &self.local
    }

    /// The peers currently connected to.
    pub fn peers(&self) -> impl Iterator<Item = UserId> + '_ {
        self.peers.keys().copied()
    }

    /// Connect to `peer`: carry the local track, attach playback, and offer
    /// when this side owns the offer (lower user id).
    pub fn add_peer(&mut self, peer: UserId) -> Result<()> {
        if peer == self.self_id || self.peers.contains_key(&peer) {
            return Ok(());
        }
        let config = RtcConfiguration::new();
        let servers = js_sys::Array::new();
        let stun = js_sys::Object::new();
        js_sys::Reflect::set(
            &stun,
            &JsValue::from_str("urls"),
            &JsValue::from_str(STUN_URL),
        )
        .map_err(|e| anyhow!("stun config: {e:?}"))?;
        servers.push(&stun);
        config.set_ice_servers(&servers);
        let pc = RtcPeerConnection::new_with_configuration(&config)
            .map_err(|e| anyhow!("peer connection: {e:?}"))?;

        // The local microphone track rides every connection. The list getter
        // yields a raw `JsValue` (`undefined` when empty).
        if let Ok(track) = self
            .local
            .get_audio_tracks()
            .get(0)
            .dyn_into::<MediaStreamTrack>()
        {
            let _sender = pc.add_track(&track, &self.local, &js_sys::Array::new());
        }

        // Remote audio: a per-peer element, attached when the first track
        // arrives. Autoplay may need a user gesture — the join click usually
        // covers it; a stalled element still shows up for diagnostics.
        let audio = HtmlAudioElement::new().map_err(|e| anyhow!("audio element: {e:?}"))?;
        audio.set_autoplay(true);
        let audio_for_track = audio.clone();

        let on_track = Closure::wrap(Box::new(move |event: RtcTrackEvent| {
            if let Ok(stream) = event.streams().get(0).dyn_into::<MediaStream>() {
                audio_for_track.set_src_object(Some(&stream));
                let _ = audio_for_track.play();
            }
        }) as Box<dyn FnMut(RtcTrackEvent)>)
        .into_js_value()
        .dyn_into::<js_sys::Function>()
        .map_err(|_| anyhow!("ontrack callback"))?;
        // The peer connection holds the function reference; dropping the Rust
        // handle is safe (and the closure dies with the connection).
        pc.set_ontrack(Some(&on_track));

        let on_signal = Rc::clone(&self.on_signal);
        let on_ice = Closure::wrap(Box::new(move |event: web_sys::RtcPeerConnectionIceEvent| {
            if let Some(candidate) = event.candidate() {
                on_signal(
                    peer,
                    SignalPayload::IceCandidate {
                        candidate: candidate.candidate(),
                        sdp_mid: candidate.sdp_mid().unwrap_or_default(),
                        sdp_mline_index: candidate.sdp_m_line_index().unwrap_or(0) as u32,
                    },
                );
            }
        })
            as Box<dyn FnMut(web_sys::RtcPeerConnectionIceEvent)>)
        .into_js_value()
        .dyn_into::<js_sys::Function>()
        .map_err(|_| anyhow!("onicecandidate callback"))?;
        pc.set_onicecandidate(Some(&on_ice));

        self.peers.insert(peer, Peer { pc, audio });

        // Deterministic glare avoidance: the lower id offers.
        if self.self_id < peer {
            self.create_offer(peer);
        }
        Ok(())
    }

    /// Create an offer for `peer` and send it once the local description is
    /// set. Runs on the wasm executor; failures are silent (the peer's ICE
    /// timeout surfaces the problem).
    fn create_offer(&self, peer: UserId) {
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        let pc = p.pc.clone();
        let on_signal = Rc::clone(&self.on_signal);
        spawn_local(async move {
            let Ok(desc) = JsFuture::from(pc.create_offer()).await else {
                return;
            };
            let Some(desc) = desc.dyn_ref::<RtcSessionDescription>() else {
                return;
            };
            let sdp = desc.sdp();
            let init = RtcSessionDescriptionInit::new(RtcSdpType::Offer);
            init.set_sdp(&sdp);
            if JsFuture::from(pc.set_local_description(&init))
                .await
                .is_err()
            {
                return;
            }
            on_signal(
                peer,
                SignalPayload::Sdp {
                    kind: SdpKind::Offer,
                    sdp,
                },
            );
        });
    }

    /// Handle a signal from `peer`: an answer completes our offer, an offer
    /// gets answered, and candidates are added as they trickle in. Signals
    /// from unknown peers (left before the signal arrived) are ignored.
    pub fn handle_signal(&mut self, peer: UserId, payload: &SignalPayload) -> Result<()> {
        let Some(p) = self.peers.get(&peer) else {
            return Ok(());
        };
        let pc = p.pc.clone();
        match payload {
            SignalPayload::Sdp { kind, sdp } => {
                let on_signal = Rc::clone(&self.on_signal);
                let sdp = sdp.clone();
                let is_offer = *kind == SdpKind::Offer;
                spawn_local(async move {
                    let init = RtcSessionDescriptionInit::new(if is_offer {
                        RtcSdpType::Offer
                    } else {
                        RtcSdpType::Answer
                    });
                    init.set_sdp(&sdp);
                    if JsFuture::from(pc.set_remote_description(&init))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if !is_offer {
                        return;
                    }
                    // An offer: answer it and send the answer back.
                    let Ok(desc) = JsFuture::from(pc.create_answer()).await else {
                        return;
                    };
                    let Some(desc) = desc.dyn_ref::<RtcSessionDescription>() else {
                        return;
                    };
                    let answer = desc.sdp();
                    let init = RtcSessionDescriptionInit::new(RtcSdpType::Answer);
                    init.set_sdp(&answer);
                    if JsFuture::from(pc.set_local_description(&init))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    on_signal(
                        peer,
                        SignalPayload::Sdp {
                            kind: SdpKind::Answer,
                            sdp: answer,
                        },
                    );
                });
            }
            SignalPayload::IceCandidate {
                candidate,
                sdp_mid,
                sdp_mline_index,
            } => {
                let init = RtcIceCandidateInit::new(candidate);
                init.set_sdp_mid(Some(sdp_mid));
                init.set_sdp_m_line_index(Some(*sdp_mline_index as u16));
                // A rejected candidate is normal once a peer is gone; the
                // promise's rejection carries no actionable detail.
                let _ = pc.add_ice_candidate_with_opt_rtc_ice_candidate_init(Some(&init));
            }
        }
        Ok(())
    }

    /// Drop the connection to `peer` (and its playback element).
    pub fn remove_peer(&mut self, peer: UserId) {
        if let Some(p) = self.peers.remove(&peer) {
            p.pc.close();
        }
    }
}

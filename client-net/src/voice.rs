//! Browser-native WebRTC voice *and video* for the wasm target: the p2p mesh
//! behind a joined voice channel (DESIGN.md -> Voice and video).
//!
//! One [`RtcPeerConnection`] per peer in the channel — voice channels stay
//! small in practice, so a mesh scales fine and avoids running a media relay.
//! The browser does DTLS / SRTP natively; this module only wires capture, the
//! connection mesh, and playback. SDP and trickle-ICE candidates travel over
//! the server's signal relay ([`SignalPayload`]); the deterministic rule "the
//! lower user id creates the offer" avoids glare when both sides add each
//! other at once.
//!
//! Capture is microphone + camera together. If the camera is unavailable or
//! denied, the session falls back to audio-only so voice still works without a
//! camera. Each peer gets a `<video>` tile in a session-owned grid (plus a
//! muted self-view tile); a `<video>` element plays both the audio and video
//! tracks of a stream, so one tile per peer carries sound and picture. The
//! camera toggle flips the local video track's `enabled` flag — the track stays
//! negotiated, so toggling stops frames flowing without renegotiation.
//!
//! Wasm-only: `RtcPeerConnection` here is the browser's, reached through
//! `web-sys`. The desktop target has no webview-provided WebRTC yet, so the
//! pool's desktop twin exposes no-op voice methods instead.
//!
//! Callbacks come in two flavors here:
//!
//! * Event handlers (`ontrack`, `onicecandidate`, …) are converted to JS
//!   functions with `into_js_value`; the peer connection holds the
//!   reference, so the closure dies with the connection.
//! * The SDP negotiation (`createOffer` → `setLocalDescription` → emit)
//!   uses WebRTC's **legacy callback API**, chained entirely in JS-land.
//!   Awaiting the promise variants from Rust stalls: the promise resolves
//!   (verified in pure page JS) but the continuation never runs, because
//!   the wasm task queue under dioxus-web does not reliably re-poll
//!   futures parked on WebRTC promises. The callback variants fire
//!   directly on the JS event loop, sidestepping the executor entirely.
//!   Their boxed closures are leaked with `forget` — bounded (one set per
//!   negotiation) and freed when the page goes away.
//!
//! The video tiles live in a grid container the session appends to
//! `document.body` and removes on drop — deliberately outside the front end's
//! DOM, so dioxus reconciliation never touches the media elements or races
//! session startup.
//!
//! The mesh has no other observable state from the front end, so key steps
//! and ICE state changes go to the console — voice/video failures are
//! otherwise silent.

use std::collections::HashMap;
use std::rc::Rc;

use anyhow::{anyhow, Result};
use harmony_protocol::{SdpKind, SignalPayload, TurnServer, UserId};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::console;
use web_sys::{
    HtmlElement, HtmlVideoElement, MediaStream, MediaStreamConstraints, MediaStreamTrack,
    RtcConfiguration, RtcIceCandidateInit, RtcPeerConnection, RtcSdpType, RtcSessionDescription,
    RtcSessionDescriptionInit, RtcTrackEvent,
};

/// Public STUN server for server-reflexive candidates. Hard-NAT peers relay
/// through the deployment's TURN servers: the server pushes `TurnServers` on
/// connect and `add_peer` folds them into the ICE config.
const STUN_URL: &str = "stun:stun.l.google.com:19302";

/// Routes an outgoing signal to a peer (the pool wires this to the
/// connection's signal relay).
type SignalSend = Rc<dyn Fn(UserId, SignalPayload)>;

/// One peer's connection plus its video tile.
struct Peer {
    pc: RtcPeerConnection,
    video: HtmlVideoElement,
}

/// A voice channel's media session: the local capture plus one mesh peer per
/// channel member. Created when a join is confirmed and dropped on leave,
/// which closes every connection and removes the video tiles.
pub struct VoiceSession {
    self_id: UserId,
    local: MediaStream,
    on_signal: SignalSend,
    peers: HashMap<UserId, Peer>,
    /// The body-owned grid the tiles are appended to (removed on drop).
    grid: HtmlElement,
    /// The muted self-view tile playing the local capture.
    self_video: HtmlVideoElement,
    /// The deployment's TURN relay servers for this session's ICE, so hard-NAT
    /// peers can relay when STUN alone finds no path. Empty when there is none.
    turn: Vec<TurnServer>,
}

impl VoiceSession {
    /// Capture the microphone and camera. `self_id` breaks offer/answer glare
    /// deterministically (the lower id offers); `on_signal` routes signaling;
    /// `turn` are the deployment's TURN relays for ICE.
    pub async fn new(
        self_id: UserId,
        on_signal: SignalSend,
        turn: Vec<TurnServer>,
    ) -> Result<Self> {
        let window = web_sys::window().ok_or_else(|| anyhow!("no window"))?;
        let devices = window
            .navigator()
            .media_devices()
            .map_err(|e| anyhow!("this browser has no media devices: {e:?}"))?;

        // Microphone + camera together. If the camera is unavailable or
        // denied, fall back to audio-only so voice still works without a
        // camera.
        let av = MediaStreamConstraints::new();
        av.set_audio_bool(true);
        av.set_video_bool(true);
        let av_promise = devices
            .get_user_media_with_constraints(&av)
            .map_err(|e| anyhow!("media capture failed: {e:?}"))?;
        let local = match JsFuture::from(av_promise).await {
            Ok(v) => v
                .dyn_into::<MediaStream>()
                .map_err(|_| anyhow!("media capture did not return a stream"))?,
            Err(_) => {
                console::log_1(&"voice: camera unavailable, audio-only".into());
                let audio = MediaStreamConstraints::new();
                audio.set_audio_bool(true);
                let audio_promise = devices
                    .get_user_media_with_constraints(&audio)
                    .map_err(|e| anyhow!("media capture failed: {e:?}"))?;
                JsFuture::from(audio_promise)
                    .await
                    .map_err(|e| anyhow!("microphone unavailable: {e:?}"))?
                    .dyn_into::<MediaStream>()
                    .map_err(|_| anyhow!("media capture did not return a stream"))?
            }
        };
        let has_video = local.get_video_tracks().length() > 0;
        console::log_1(&format!("voice: capture ready (video: {has_video})").into());

        let document = window.document().ok_or_else(|| anyhow!("no document"))?;

        // The video grid: a body-owned container the session appends tiles to,
        // kept out of the front end's DOM so reconciliation never races or
        // wipes the media elements.
        let grid = document
            .create_element("div")
            .map_err(|e| anyhow!("video grid: {e:?}"))?
            .dyn_into::<HtmlElement>()
            .map_err(|_| anyhow!("video grid is not an element"))?;
        grid.set_class_name("voice-video-grid");
        document
            .body()
            .ok_or_else(|| anyhow!("no document body"))?
            .append_child(&grid)
            .map_err(|e| anyhow!("video grid: {e:?}"))?;

        // Self-view: the local capture, muted so it cannot feed back, as the
        // first tile in the grid.
        let self_video = document
            .create_element("video")
            .map_err(|e| anyhow!("self video element: {e:?}"))?
            .dyn_into::<HtmlVideoElement>()
            .map_err(|_| anyhow!("self video element cast"))?;
        self_video.set_autoplay(true);
        self_video.set_muted(true);
        self_video.set_class_name("voice-self-video");
        self_video.set_src_object(Some(&local));
        grid.append_child(&self_video)
            .map_err(|e| anyhow!("self video: {e:?}"))?;
        let _ = self_video.play();

        Ok(Self {
            self_id,
            local,
            on_signal,
            peers: HashMap::new(),
            grid,
            self_video,
            turn,
        })
    }

    /// The captured local stream (diagnostics).
    pub fn local_stream(&self) -> &MediaStream {
        &self.local
    }

    /// Whether the local capture includes a camera (false when the session
    /// fell back to audio-only).
    pub fn has_video(&self) -> bool {
        self.local.get_video_tracks().length() > 0
    }

    /// Toggle the local camera. The track stays negotiated; disabling it stops
    /// frames flowing (peers see the picture go static) without renegotiation.
    /// No-op when there is no camera.
    pub fn set_video_enabled(&self, on: bool) {
        if let Ok(track) = self
            .local
            .get_video_tracks()
            .get(0)
            .dyn_into::<MediaStreamTrack>()
        {
            track.set_enabled(on);
            console::log_1(&format!("voice: camera {}", if on { "on" } else { "off" }).into());
        }
    }

    /// The peers currently connected to.
    pub fn peers(&self) -> impl Iterator<Item = UserId> + '_ {
        self.peers.keys().copied()
    }

    /// Connect to `peer`: carry the local tracks and attach a video tile.
    /// Offers are driven separately ([`offer_for`](Self::offer_for)).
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
        // The deployment's TURN relays, so hard-NAT peers can relay when STUN
        // alone finds no path. Credentials are optional (an open relay omits
        // them).
        for turn in &self.turn {
            let ice = js_sys::Object::new();
            js_sys::Reflect::set(
                &ice,
                &JsValue::from_str("urls"),
                &JsValue::from_str(&turn.url),
            )
            .map_err(|e| anyhow!("turn config: {e:?}"))?;
            if let Some(username) = &turn.username {
                js_sys::Reflect::set(
                    &ice,
                    &JsValue::from_str("username"),
                    &JsValue::from_str(username),
                )
                .map_err(|e| anyhow!("turn config: {e:?}"))?;
            }
            if let Some(credential) = &turn.credential {
                js_sys::Reflect::set(
                    &ice,
                    &JsValue::from_str("credential"),
                    &JsValue::from_str(credential),
                )
                .map_err(|e| anyhow!("turn config: {e:?}"))?;
            }
            servers.push(&ice);
        }
        config.set_ice_servers(&servers);
        let pc = RtcPeerConnection::new_with_configuration(&config)
            .map_err(|e| anyhow!("peer connection: {e:?}"))?;

        // The local microphone and camera tracks ride every connection. The
        // list getters yield a raw `JsValue` (`undefined` when empty).
        if let Ok(track) = self
            .local
            .get_audio_tracks()
            .get(0)
            .dyn_into::<MediaStreamTrack>()
        {
            let _sender = pc.add_track(&track, &self.local, &js_sys::Array::new());
        } else {
            console::log_1(&"voice: WARNING — no local audio track to add".into());
        }
        if let Ok(track) = self
            .local
            .get_video_tracks()
            .get(0)
            .dyn_into::<MediaStreamTrack>()
        {
            let _sender = pc.add_track(&track, &self.local, &js_sys::Array::new());
        }

        // Remote audio+video: a per-peer `<video>` tile in the grid, with
        // `srcObject` set when the first track arrives. One tile carries both
        // the stream's audio and video. Autoplay may need a user gesture — the
        // join click usually covers it.
        let document = web_sys::window()
            .and_then(|w| w.document())
            .ok_or_else(|| anyhow!("no document"))?;
        let video = document
            .create_element("video")
            .map_err(|e| anyhow!("video element: {e:?}"))?
            .dyn_into::<HtmlVideoElement>()
            .map_err(|_| anyhow!("video element cast"))?;
        video.set_autoplay(true);
        video.set_class_name("voice-peer-video");
        let _ = self.grid.append_child(&video);
        let video_for_track = video.clone();

        let on_track = Closure::wrap(Box::new(move |event: RtcTrackEvent| {
            console::log_1(&format!("voice: peer {peer} track arrived").into());
            if let Ok(stream) = event.streams().get(0).dyn_into::<MediaStream>() {
                video_for_track.set_src_object(Some(&stream));
                let _ = video_for_track.play();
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

        // Connection-state diagnostics: the mesh has no other observable
        // state from the front end.
        let state_pc = pc.clone();
        let state_cb = Closure::wrap(Box::new(move || {
            console::log_1(
                &format!(
                    "voice: peer {peer} ice: {:?}",
                    state_pc.ice_connection_state()
                )
                .into(),
            );
        }) as Box<dyn FnMut()>);
        pc.set_oniceconnectionstatechange(Some(state_cb.as_ref().unchecked_ref()));
        state_cb.forget();

        self.peers.insert(peer, Peer { pc, video });
        console::log_1(&format!("voice: peer {peer} mesh set up").into());
        Ok(())
    }

    /// Create and send the offer for `peer` when this side owns it (lower
    /// user id).
    pub fn offer_for(&self, peer: UserId) {
        if self.self_id >= peer || !self.peers.contains_key(&peer) {
            return;
        }
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        console::log_1(&format!("voice: offering to {peer}").into());
        Self::offer_peer(p.pc.clone(), peer, Rc::clone(&self.on_signal));
    }

    /// Offer for every peer this side owns (the initial mesh after a join).
    pub fn start_offers(&self) {
        let peers: Vec<UserId> = self.peers.keys().copied().collect();
        for peer in peers {
            self.offer_for(peer);
        }
    }

    /// The offer flow, chained in legacy JS callbacks: `createOffer` →
    /// `setLocalDescription` → emit the SDP. See the module docs for why
    /// this avoids the promise-await path.
    fn offer_peer(pc: RtcPeerConnection, peer: UserId, on_signal: SignalSend) {
        let ok_pc = pc.clone();
        let ok = Closure::wrap(Box::new(move |desc: RtcSessionDescription| {
            let sdp = desc.sdp();
            let init = RtcSessionDescriptionInit::new(RtcSdpType::Offer);
            init.set_sdp(&sdp);
            let done_pc = ok_pc.clone();
            let done_signal = Rc::clone(&on_signal);
            let done = Closure::wrap(Box::new(move || {
                console::log_1(&format!("voice: offer sent to {peer}").into());
                done_signal(
                    peer,
                    SignalPayload::Sdp {
                        kind: SdpKind::Offer,
                        // FnMut: the SDP rides by clone (the callback fires once).
                        sdp: sdp.clone(),
                    },
                );
            }) as Box<dyn FnMut()>);
            let fail = Closure::wrap(Box::new(move |e: JsValue| {
                console::log_1(&format!("voice: set_local(offer) failed for {peer}: {e:?}").into());
            }) as Box<dyn FnMut(JsValue)>);
            // The dropped promise is fine: the callbacks carry the outcome.
            let _ = done_pc.set_local_description_with_success_callback_and_failure_callback(
                &init,
                done.as_ref().unchecked_ref(),
                fail.as_ref().unchecked_ref(),
            );
            done.forget();
            fail.forget();
        }) as Box<dyn FnMut(RtcSessionDescription)>);
        let fail = Closure::wrap(Box::new(move |e: JsValue| {
            console::log_1(&format!("voice: create_offer failed for {peer}: {e:?}").into());
        }) as Box<dyn FnMut(JsValue)>);
        let _ = pc.create_offer_with_callback_and_failure_callback(
            ok.as_ref().unchecked_ref(),
            fail.as_ref().unchecked_ref(),
        );
        ok.forget();
        fail.forget();
    }

    /// The answer flow for a received offer: `createAnswer` →
    /// `setLocalDescription` → emit the SDP. Legacy callbacks throughout
    /// (see [`offer_peer`](Self::offer_peer)).
    fn answer_offer(pc: RtcPeerConnection, peer: UserId, on_signal: SignalSend) {
        let ok_pc = pc.clone();
        let ok = Closure::wrap(Box::new(move |desc: RtcSessionDescription| {
            let answer = desc.sdp();
            let init = RtcSessionDescriptionInit::new(RtcSdpType::Answer);
            init.set_sdp(&answer);
            let done_pc = ok_pc.clone();
            let done_signal = Rc::clone(&on_signal);
            let done = Closure::wrap(Box::new(move || {
                console::log_1(&format!("voice: answer sent to {peer}").into());
                done_signal(
                    peer,
                    SignalPayload::Sdp {
                        kind: SdpKind::Answer,
                        // FnMut: the SDP rides by clone (the callback fires once).
                        sdp: answer.clone(),
                    },
                );
            }) as Box<dyn FnMut()>);
            let fail = Closure::wrap(Box::new(move |e: JsValue| {
                console::log_1(
                    &format!("voice: set_local(answer) failed for {peer}: {e:?}").into(),
                );
            }) as Box<dyn FnMut(JsValue)>);
            // The dropped promise is fine: the callbacks carry the outcome.
            let _ = done_pc.set_local_description_with_success_callback_and_failure_callback(
                &init,
                done.as_ref().unchecked_ref(),
                fail.as_ref().unchecked_ref(),
            );
            done.forget();
            fail.forget();
        }) as Box<dyn FnMut(RtcSessionDescription)>);
        let fail = Closure::wrap(Box::new(move |e: JsValue| {
            console::log_1(&format!("voice: create_answer failed for {peer}: {e:?}").into());
        }) as Box<dyn FnMut(JsValue)>);
        let _ = pc.create_answer_with_success_callback_and_failure_callback(
            ok.as_ref().unchecked_ref(),
            fail.as_ref().unchecked_ref(),
        );
        ok.forget();
        fail.forget();
    }

    /// Handle a signal from `peer`: an answer completes our offer, an offer
    /// gets answered, and candidates are added as they trickle in. Signals
    /// from unknown peers (left before the signal arrived) are ignored.
    pub fn handle_signal(&self, peer: UserId, payload: &SignalPayload) -> Result<()> {
        let Some(p) = self.peers.get(&peer) else {
            console::log_1(&format!("voice: signal from unknown peer {peer}").into());
            return Ok(());
        };
        let pc = p.pc.clone();
        match payload {
            SignalPayload::Sdp { kind, sdp } => {
                console::log_1(&format!("voice: signal from {peer}: sdp {kind:?}").into());
                let is_offer = *kind == SdpKind::Offer;
                let init = RtcSessionDescriptionInit::new(if is_offer {
                    RtcSdpType::Offer
                } else {
                    RtcSdpType::Answer
                });
                init.set_sdp(sdp);
                let ok_pc = pc.clone();
                let on_signal = Rc::clone(&self.on_signal);
                let ok = Closure::wrap(Box::new(move || {
                    if is_offer {
                        // FnMut: the negotiation pieces ride by clone (the
                        // callback fires once per setRemoteDescription).
                        Self::answer_offer(ok_pc.clone(), peer, Rc::clone(&on_signal));
                    } else {
                        console::log_1(&format!("voice: answer applied for {peer}").into());
                    }
                }) as Box<dyn FnMut()>);
                let fail = Closure::wrap(Box::new(move |e: JsValue| {
                    console::log_1(&format!("voice: set_remote failed for {peer}: {e:?}").into());
                }) as Box<dyn FnMut(JsValue)>);
                let _ = pc.set_remote_description_with_success_callback_and_failure_callback(
                    &init,
                    ok.as_ref().unchecked_ref(),
                    fail.as_ref().unchecked_ref(),
                );
                ok.forget();
                fail.forget();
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

    /// Drop the connection to `peer` (and its video tile).
    pub fn remove_peer(&mut self, peer: UserId) {
        if let Some(p) = self.peers.remove(&peer) {
            p.pc.close();
            if let Some(parent) = p.video.parent_node() {
                let _ = parent.remove_child(&p.video);
            }
        }
    }
}

impl Drop for VoiceSession {
    /// Closing the session closes every peer connection and removes the video
    /// tiles and the grid container from the DOM.
    fn drop(&mut self) {
        for p in self.peers.values() {
            p.pc.close();
            if let Some(parent) = p.video.parent_node() {
                let _ = parent.remove_child(&p.video);
            }
        }
        if let Some(parent) = self.self_video.parent_node() {
            let _ = parent.remove_child(&self.self_video);
        }
        if let Some(parent) = self.grid.parent_node() {
            let _ = parent.remove_child(&self.grid);
        }
    }
}

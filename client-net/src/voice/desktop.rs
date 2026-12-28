//! The desktop voice backend: webrtc-rs negotiation, the opus codec and
//! cpal capture/playback.
//!
//! One `PeerConnection` per peer in the channel, mirroring the web backend:
//! the mesh *policy* lives in the shared [`VoiceSession`], and this module
//! only carries the mechanics. Where the web backend delegates DTLS/SRTP and
//! media to the browser, the desktop does it itself — webrtc-rs moves the
//! RTP, the `opus` crate encodes/decodes, and cpal feeds the microphone and
//! the speaker.
//!
//! The audio paths cross thread boundaries, so the design is deliberately
//! lock-and-ring based:
//!
//! * The cpal input callback mixes the device's channels down to mono and
//!   feeds a ring buffer. A tokio task wakes every 20 ms, resamples the ring
//!   to 48 kHz, encodes one Opus frame per 20 ms of audio, and writes it to
//!   every peer whose offer/answer has settled.
//! * Each receiving peer's `on_track` spawns a decode loop: `track.poll()` →
//!   Opus decode → resample to the speaker's rate → a per-peer playback ring.
//!   The cpal output callback mixes the rings into the speaker, and a sequence
//!   gap triggers packet-loss concealment in the decode loop.
//!
//! Signaling rides the connection's relay through a [`VoiceSignalHandle`].
//! Candidates gathered before the offer/answer has been signalled are held at
//! a per-peer gate and released after it: the server relays in arrival order,
//! so the peer must never see a candidate for a connection it does not know
//! about yet. (The web backend gets the same ordering from the browser's own
//! gathering; here it is explicit.)
//!
//! Diagnostics go to stderr — a voice failure is otherwise silent, matching
//! the web backend's console logging.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use harmony_protocol::{SignalPayload, TurnServer, UserId};
use rtc::media::Sample;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::MIME_TYPE_OPUS;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{
    register_default_interceptors, MediaEngine, PeerConnection, PeerConnectionBuilder,
    PeerConnectionEventHandler, RTCConfigurationBuilder, RTCIceCandidateInit, RTCIceServer,
    RTCPeerConnectionIceEvent, RTCPeerConnectionState, Registry,
};
use webrtc::rtp_transceiver::RtpSender;
use webrtc::runtime::{default_runtime, Runtime};

use super::VoiceBackend;
use crate::desktop::VoiceSignalHandle;

/// Opus voice settings shared by the encoder, decoder and track codec.
const SAMPLE_RATE: u32 = 48_000;
/// 20 ms of mono audio at 48 kHz — the Opus frame cadence.
const FRAME_SAMPLES: usize = 960;
const FRAME_MS: u64 = 20;
/// The payload type offered for Opus; the negotiated one is read back from
/// the sender once the offer/answer completes.
const OPUS_PT: u8 = 111;
/// Public STUN server, mirroring the web backend.
const STUN_URL: &str = "stun:stun.l.google.com:19302";
/// The mic ring holds a second of audio; beyond that the oldest is dropped.
const MIC_RING_CAP: usize = SAMPLE_RATE as usize;
/// The playback ring holds a quarter second per peer; beyond that the oldest
/// is dropped (a falling-behind peer is better silent than late).
const PLAY_RING_CAP: usize = SAMPLE_RATE as usize / 4;
/// SSRCs only need to be unique within one connection, but a per-process
/// counter keeps them distinct across the mesh's connections too.
static SSRC_COUNTER: AtomicU32 = AtomicU32::new(0x4841_524D);

fn next_ssrc() -> u32 {
    SSRC_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// State shared with the cpal callbacks and the spawned tasks — everything
/// the audio threads touch, behind locks. The backend itself (which owns the
/// peer connections) is never reached from those threads.
#[derive(Default)]
struct SharedAudio {
    /// Captured microphone PCM (mono f32 at the device's rate).
    mic: Mutex<Vec<f32>>,
    /// Per-peer playback rings: the decode tasks push, the speaker callback
    /// mixes.
    playback: Mutex<HashMap<UserId, Arc<PlaybackRing>>>,
    /// Outgoing track sinks the capture task writes every frame.
    sinks: Mutex<HashMap<UserId, Arc<TrackSink>>>,
    /// Set when the session shuts down so the capture task stops.
    shutdown: AtomicBool,
    /// When set, the capture task drains the mic ring but sends nothing —
    /// a muted participant for one-sided acceptance runs.
    muted: AtomicBool,
    /// RMS of the most recent capture chunk (f32 bits) — a manual "is the
    /// mic picking me up?" indicator for the acceptance harness.
    mic_level: AtomicU32,
}

/// One peer's playback ring: the decode task pushes decoded PCM, the speaker
/// callback mixes it into the output.
#[derive(Default)]
struct PlaybackRing {
    buf: Mutex<VecDeque<f32>>,
    /// Cumulative samples pushed — the ring drains as fast as it fills, so a
    /// snapshot of `buf` is a weak flow indicator; this is not.
    total: Mutex<u64>,
}

impl PlaybackRing {
    /// Append decoded samples, dropping the oldest beyond the cap: a peer
    /// that falls behind is better silent than late.
    fn push(&self, samples: &[f32]) {
        let mut buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        buf.extend(samples.iter().copied());
        if buf.len() > PLAY_RING_CAP {
            let excess = buf.len() - PLAY_RING_CAP;
            buf.drain(..excess);
        }
        *self.total.lock().unwrap_or_else(|e| e.into_inner()) += samples.len() as u64;
    }

    /// Take up to `out.len()` samples, zero-filling the rest: the speaker
    /// callback mixes one sample per peer per frame, and a peer that is
    /// silent or not started yet contributes silence.
    fn take(&self, out: &mut [f32]) {
        let mut buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let n = out.len().min(buf.len());
        for (slot, sample) in out.iter_mut().zip(buf.drain(..n)) {
            *slot = sample;
        }
        for slot in out.iter_mut().skip(n) {
            *slot = 0.0;
        }
    }

    /// Samples currently buffered.
    fn buffered(&self) -> usize {
        self.buf.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// What the capture task needs to write one peer's audio: the track, its
/// SSRC, and the negotiated payload type (None until the offer/answer
/// settles).
struct TrackSink {
    track: Arc<TrackLocalStaticSample>,
    ssrc: u32,
    payload: Mutex<Option<u8>>,
}

/// A peer's connection plus the pieces the backend needs beyond it.
struct DesktopPeer {
    pc: Arc<dyn PeerConnection>,
    sender: Arc<dyn RtpSender>,
    /// Candidates gathered before the SDP is signalled wait here.
    gate: Arc<Mutex<Gate>>,
    sink: Arc<TrackSink>,
}

/// The per-peer ordering gate: ICE candidates gathered before the SDP has
/// been signalled are held until it has (see [`release_candidates`]).
#[derive(Default)]
struct Gate {
    sdp_sent: bool,
    pending: Vec<RTCIceCandidateInit>,
}

/// Linear-interpolation resampler with phase continuity across feeds. Used
/// in both audio directions: the microphone's native rate up to 48 kHz for
/// Opus, and 48 kHz back down to the speaker's rate for playback.
/// Voice-grade MVP — speech survives linear resampling; a proper source
/// converter can replace it behind this interface.
struct LinearResampler {
    /// Input samples consumed per output sample (`input_rate / output_rate`).
    ratio: f64,
    /// Pending input, at the input's rate.
    input: Vec<f32>,
    /// Fractional read position into `input`.
    pos: f64,
    /// Resampled output pending consumption.
    out: Vec<f32>,
}

impl LinearResampler {
    fn new(ratio: f64) -> Self {
        Self {
            ratio,
            input: Vec::new(),
            pos: 0.0,
            out: Vec::new(),
        }
    }

    /// Resample `samples` (input rate) into the output side.
    fn feed(&mut self, samples: &[f32]) {
        self.input.extend_from_slice(samples);
        // Linear interpolation between adjacent input samples; `pos` advances
        // by `ratio` per output sample, so a 44.1 kHz microphone yields ~0.92
        // input samples per 48 kHz output sample.
        while self.pos + 1.0 < self.input.len() as f64 {
            let i = self.pos as usize;
            let frac = (self.pos - i as f64) as f32;
            let (a, b) = (self.input[i], self.input[i + 1]);
            self.out.push(a + (b - a) * frac);
            self.pos += self.ratio;
        }
        // Drop the consumed prefix but keep the sample under `pos`, so the
        // next feed interpolates against it.
        let keep = (self.pos.floor() as usize).min(self.input.len());
        if keep > 0 {
            self.input.drain(..keep);
            self.pos -= keep as f64;
        }
    }

    /// Take one full output frame (the capture side: Opus needs exact
    /// 20 ms frames).
    fn frame(&mut self, out: &mut [f32]) -> bool {
        if self.out.len() < out.len() {
            return false;
        }
        out.copy_from_slice(&self.out[..out.len()]);
        self.out.drain(..out.len());
        true
    }

    /// Move everything resampled so far to the sink (the playback side: the
    /// ring just needs to stay fed — no fixed frame size).
    fn drain_to(&mut self, ring: &PlaybackRing) {
        if self.out.is_empty() {
            return;
        }
        let taken = std::mem::take(&mut self.out);
        ring.push(&taken);
    }
}

/// The capture task: every 20 ms, resample whatever the microphone captured,
/// encode one Opus frame per 20 ms of audio, and write it to every peer whose
/// offer/answer has settled. The cpal callback only feeds the ring — all the
/// webrtc and codec work happens here, on tokio.
fn spawn_capture_task(audio: Arc<SharedAudio>, device_rate: u32) {
    tokio::spawn(async move {
        let mut encoder =
            match opus::Encoder::new(SAMPLE_RATE, opus::Channels::Mono, opus::Application::Voip) {
                Ok(encoder) => encoder,
                Err(e) => {
                    eprintln!("voice: opus encoder unavailable: {e}");
                    return;
                }
            };
        let mut opus_buf = [0u8; 4000];
        let mut resampler = LinearResampler::new(device_rate as f64 / SAMPLE_RATE as f64);
        let mut frame = [0f32; FRAME_SAMPLES];
        let mut tick = tokio::time::interval(Duration::from_millis(FRAME_MS));
        loop {
            tick.tick().await;
            if audio.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let captured = {
                let mut ring = audio.mic.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *ring)
            };
            if !captured.is_empty() {
                // The level of the most recent capture chunk, for the manual
                // "is my voice reaching the mic?" check in the harness.
                let rms =
                    (captured.iter().map(|s| s * s).sum::<f32>() / captured.len() as f32).sqrt();
                audio.mic_level.store(rms.to_bits(), Ordering::Relaxed);
            }
            // A muted participant drains the ring (so its level indicator
            // stays live) but sends nothing — the one-sided acceptance run
            // mutes one side this way.
            if audio.muted.load(Ordering::Relaxed) {
                continue;
            }
            if !captured.is_empty() {
                resampler.feed(&captured);
            }
            // Encode and send every settled 20 ms frame; a late tick produces
            // several back to back, which is the intended catch-up.
            while resampler.frame(&mut frame) {
                let Ok(len) = encoder.encode_float(&frame, &mut opus_buf) else {
                    continue;
                };
                // Collect the write targets first: the sink locks must not be
                // held across the awaits below (the task future has to stay
                // Send, and a peer leaving mid-write must not deadlock).
                let targets: Vec<Arc<TrackSink>> = {
                    let sinks = audio.sinks.lock().unwrap_or_else(|e| e.into_inner());
                    sinks
                        .values()
                        .filter(|sink| {
                            sink.payload
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_some()
                        })
                        .map(Arc::clone)
                        .collect()
                };
                for sink in targets {
                    let Some(pt) = *sink.payload.lock().unwrap_or_else(|e| e.into_inner()) else {
                        continue;
                    };
                    let sample = Sample {
                        data: Bytes::from(opus_buf[..len].to_vec()),
                        duration: Duration::from_millis(FRAME_MS),
                        ..Sample::new(Instant::now())
                    };
                    // A write only fails once the peer connection is gone;
                    // the next sweep drops the stale sink.
                    let _ = sink
                        .track
                        .sample_writer(sink.ssrc, pt)
                        .write_sample(&sample)
                        .await;
                }
            }
        }
    });
}

/// One peer's receive path: pull RTP off the track, decode Opus to PCM (with
/// packet-loss concealment across sequence gaps), resample to the speaker's
/// rate, and keep the peer's playback ring fed. Ends when the track ends —
/// closing the peer connection does that.
async fn decode_to_ring(track: Arc<dyn TrackRemote>, ring: Arc<PlaybackRing>, out_rate: u32) {
    let mut decoder = match opus::Decoder::new(SAMPLE_RATE, opus::Channels::Mono) {
        Ok(decoder) => decoder,
        Err(e) => {
            eprintln!("voice: opus decoder unavailable: {e}");
            return;
        }
    };
    // The largest Opus frame is 120 ms; at 48 kHz mono that is 5760 samples.
    let mut pcm = [0f32; 5760];
    let mut resampler = LinearResampler::new(out_rate as f64 / SAMPLE_RATE as f64);
    let mut last_seq: Option<u16> = None;
    while let Some(event) = track.poll().await {
        let TrackRemoteEvent::OnRtpPacket(pkt) = event else {
            continue;
        };
        let seq = pkt.header.sequence_number;
        if let Some(prev) = last_seq {
            let lost = seq.wrapping_sub(prev.wrapping_add(1));
            // Conceal a short gap with one comfort frame per lost packet; a
            // huge jump means the stream restarted, not that packets went
            // missing, so skip concealment there.
            if (1..1000).contains(&lost) {
                for _ in 0..lost.min(3) {
                    if let Ok(n) = decoder.decode_float(&[], &mut pcm, false) {
                        if n > 0 {
                            feed_playback(&mut resampler, &ring, &pcm[..n]);
                        }
                    }
                }
            }
        }
        last_seq = Some(seq);
        match decoder.decode_float(&pkt.payload, &mut pcm, false) {
            Ok(n) if n > 0 => feed_playback(&mut resampler, &ring, &pcm[..n]),
            Ok(_) => {}
            Err(e) => eprintln!("voice: opus decode error: {e}"),
        }
    }
}

fn feed_playback(resampler: &mut LinearResampler, ring: &PlaybackRing, pcm: &[f32]) {
    resampler.feed(pcm);
    resampler.drain_to(ring);
}

/// One peer's webrtc event handler. Clones of the shared pieces ride along;
/// the handler lives as long as the peer connection.
struct DesktopHandler {
    peer: UserId,
    runtime: Arc<dyn Runtime>,
    signal: VoiceSignalHandle,
    audio: Arc<SharedAudio>,
    gate: Arc<Mutex<Gate>>,
    out_rate: u32,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for DesktopHandler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        let Ok(init) = event.candidate.to_json() else {
            return;
        };
        let mut gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        if gate.sdp_sent {
            drop(gate);
            send_candidate(&self.signal, self.peer, init);
        } else {
            // Hold until the SDP is out: the server relays in arrival order
            // and the peer must see the SDP before its candidates.
            gate.pending.push(init);
        }
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let ring = {
            let rings = self
                .audio
                .playback
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            rings.get(&self.peer).cloned()
        };
        let Some(ring) = ring else {
            // The peer left before the track arrived; nothing to feed.
            return;
        };
        let out_rate = self.out_rate;
        self.runtime.spawn(Box::pin(async move {
            decode_to_ring(track, ring, out_rate).await;
        }));
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        eprintln!("voice: peer {} connection state: {state}", self.peer);
    }
}

fn send_candidate(signal: &VoiceSignalHandle, peer: UserId, init: RTCIceCandidateInit) {
    signal.signal(
        peer,
        SignalPayload::IceCandidate {
            candidate: init.candidate,
            sdp_mid: init.sdp_mid.unwrap_or_default(),
            sdp_mline_index: init.sdp_mline_index.unwrap_or(0) as u32,
        },
    );
}

/// Mark the SDP as sent and release any candidates held back until now, so
/// they can never overtake it: the server relays in arrival order and the
/// peer must see the SDP before its candidates.
fn release_candidates(gate: &Mutex<Gate>, signal: &VoiceSignalHandle, peer: UserId) {
    let pending = {
        let mut gate = gate.lock().unwrap_or_else(|e| e.into_inner());
        gate.sdp_sent = true;
        std::mem::take(&mut gate.pending)
    };
    for init in pending {
        send_candidate(signal, peer, init);
    }
}

/// The desktop voice backend: webrtc-rs connections, opus audio, cpal I/O.
pub struct DesktopVoiceBackend {
    signal: VoiceSignalHandle,
    /// The deployment's TURN relays for this session's ICE.
    turn: Vec<TurnServer>,
    runtime: Arc<dyn Runtime>,
    audio: Arc<SharedAudio>,
    /// The speaker's sample rate; the decode path resamples 48 kHz down to it.
    out_rate: u32,
    peers: HashMap<UserId, DesktopPeer>,
    /// Kept alive for the session's life: a dropped cpal stream stops.
    input_stream: Option<Box<dyn StreamTrait>>,
    output_stream: Option<Box<dyn StreamTrait>>,
}

impl DesktopVoiceBackend {
    /// Prepare the desktop voice session: open the microphone and speaker and
    /// start the capture task. `signal` routes signaling through the
    /// connection's relay; `turn` are the deployment's TURN relays for ICE.
    pub fn new(signal: VoiceSignalHandle, turn: Vec<TurnServer>) -> Result<Self> {
        // A denied macOS microphone permission yields silence at the full
        // rate with no error — check before opening capture so the failure
        // says what to do instead.
        super::permission::ensure_microphone_usable()?;

        let runtime = default_runtime().ok_or_else(|| anyhow!("no webrtc runtime enabled"))?;

        let host = cpal::default_host();
        let input = host
            .default_input_device()
            .ok_or_else(|| anyhow!("no microphone available"))?;
        let output = host
            .default_output_device()
            .ok_or_else(|| anyhow!("no speaker available"))?;
        // Name the devices actually opened — the first thing to check when
        // audio flows but nobody hears it (or the mic stays silent).
        eprintln!("voice: devices — input: {input}, output: {output}");
        let input_config = input.default_input_config().context("microphone config")?;
        let output_config = output.default_output_config().context("speaker config")?;

        let out_rate = output_config.sample_rate();
        let out_channels = output_config.channels().max(1) as usize;
        let in_channels = input_config.channels().max(1) as usize;

        let audio: Arc<SharedAudio> = Arc::new(SharedAudio::default());

        // The capture callback mixes the device's channels down to mono and
        // feeds the ring; the capture task resamples and sends from there.
        let mic = Arc::clone(&audio);
        let input_stream = input
            .build_input_stream::<f32, _, _>(
                input_config.config(),
                move |data: &[f32], _| {
                    let mut ring = mic.mic.lock().unwrap_or_else(|e| e.into_inner());
                    let mut mono = Vec::with_capacity(data.len() / in_channels);
                    for frame in data.chunks(in_channels) {
                        mono.push(frame.iter().sum::<f32>() / in_channels as f32);
                    }
                    ring.extend_from_slice(&mono);
                    if ring.len() > MIC_RING_CAP {
                        let excess = ring.len() - MIC_RING_CAP;
                        ring.drain(..excess);
                    }
                },
                |e| eprintln!("voice: microphone error: {e}"),
                None,
            )
            .context("start microphone")?;
        input_stream.play().context("play microphone stream")?;

        // The playback callback mixes every peer's ring into the speaker.
        let playback = Arc::clone(&audio);
        let output_stream = output
            .build_output_stream::<f32, _, _>(
                output_config.config(),
                move |data: &mut [f32], _| {
                    let rings: Vec<Arc<PlaybackRing>> = {
                        let rings = playback.playback.lock().unwrap_or_else(|e| e.into_inner());
                        rings.values().cloned().collect()
                    };
                    for chunk in data.chunks_mut(out_channels) {
                        let mut mono = 0.0f32;
                        for ring in &rings {
                            let mut one = [0f32; 1];
                            ring.take(&mut one);
                            mono += one[0];
                        }
                        for slot in chunk {
                            *slot = mono.clamp(-1.0, 1.0);
                        }
                    }
                },
                |e| eprintln!("voice: speaker error: {e}"),
                None,
            )
            .context("start speaker")?;
        output_stream.play().context("play speaker stream")?;

        spawn_capture_task(Arc::clone(&audio), input_config.sample_rate());

        Ok(Self {
            signal,
            turn,
            runtime,
            audio,
            out_rate,
            peers: HashMap::new(),
            input_stream: Some(Box::new(input_stream)),
            output_stream: Some(Box::new(output_stream)),
        })
    }

    /// Build the backend **without opening audio devices**: no cpal streams,
    /// and the capture task runs at a nominal 48 kHz (no resampling). For
    /// tests and harnesses that drive [`push_mic_samples`] and read the
    /// playback rings with [`playback_samples`]. Not a supported surface —
    /// [`new`](Self::new) is the production path.
    #[doc(hidden)]
    pub fn new_for_tests(signal: VoiceSignalHandle, turn: Vec<TurnServer>) -> Result<Self> {
        let runtime = default_runtime().ok_or_else(|| anyhow!("no webrtc runtime enabled"))?;
        let audio: Arc<SharedAudio> = Arc::new(SharedAudio::default());
        spawn_capture_task(Arc::clone(&audio), SAMPLE_RATE);
        Ok(Self {
            signal,
            turn,
            runtime,
            audio,
            out_rate: SAMPLE_RATE,
            peers: HashMap::new(),
            input_stream: None,
            output_stream: None,
        })
    }

    /// Feed the capture path directly: samples enter the mic ring at 48 kHz,
    /// as the microphone callback would deliver them. Test seam.
    #[doc(hidden)]
    pub fn push_mic_samples(&self, samples: &[f32]) {
        self.audio
            .mic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(samples);
    }

    /// Samples sitting in `peer`'s playback ring. Test seam.
    #[doc(hidden)]
    pub fn playback_samples(&self, peer: UserId) -> usize {
        self.audio
            .playback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .map_or(0, |ring| ring.buffered())
    }

    /// Cumulative samples decoded into `peer`'s playback ring — a flow
    /// indicator for the acceptance harness (the ring itself drains as fast
    /// as it fills). Test seam.
    #[doc(hidden)]
    pub fn playback_total(&self, peer: UserId) -> u64 {
        self.audio
            .playback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .map_or(0, |ring| {
                *ring.total.lock().unwrap_or_else(|e| e.into_inner())
            })
    }

    /// RMS of the most recent microphone chunk — speak and watch it jump.
    /// Diagnostic seam.
    #[doc(hidden)]
    pub fn mic_level(&self) -> f32 {
        f32::from_bits(self.audio.mic_level.load(Ordering::Relaxed))
    }

    /// Mute this backend's outgoing audio: the capture task keeps draining
    /// the mic ring (so the level indicator stays live) but sends nothing.
    /// For one-sided acceptance runs — the control for the harness
    /// double-playback reverb question. Diagnostic seam.
    #[doc(hidden)]
    pub fn set_muted(&self, muted: bool) {
        self.audio.muted.store(muted, Ordering::Relaxed);
    }

    /// The ICE servers for this session: public STUN plus the deployment's
    /// TURN relays, so hard-NAT peers can relay when STUN alone finds no path
    /// (mirroring the web backend).
    fn ice_servers(&self) -> Vec<RTCIceServer> {
        let mut servers = vec![RTCIceServer {
            urls: vec![STUN_URL.to_string()],
            ..Default::default()
        }];
        for turn in &self.turn {
            servers.push(RTCIceServer {
                urls: vec![turn.url.clone()],
                username: turn.username.clone().unwrap_or_default(),
                credential: turn.credential.clone().unwrap_or_default(),
            });
        }
        servers
    }

    /// Read the negotiated Opus payload type from the sender once the
    /// offer/answer has settled, so the capture task can stamp RTP with it.
    /// Until this lands the capture task skips the peer — no audio yet, but
    /// nothing mislabeled either.
    async fn resolve_payload(&self, entry: &DesktopPeer) {
        match entry.sender.get_parameters().await {
            Ok(params) => {
                if let Some(codec) = params.rtp_parameters.codecs.first() {
                    *entry.sink.payload.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(codec.payload_type);
                }
            }
            Err(e) => eprintln!("voice: sender parameters unavailable: {e}"),
        }
    }
}

#[async_trait::async_trait(?Send)]
impl VoiceBackend for DesktopVoiceBackend {
    fn has_video(&self) -> bool {
        false
    }

    /// No-op: desktop voice is audio-only for now (video is a later
    /// milestone), so the camera toggle stays inert.
    fn set_video_enabled(&self, _on: bool) {}

    /// Connect to `peer`: build the connection, carry the local Opus track
    /// and register the peer's media sinks. The caller ([`VoiceSession`])
    /// has already de-duplicated and skipped self.
    async fn add_peer(&mut self, peer: UserId) -> Result<()> {
        let gate: Arc<Mutex<Gate>> = Arc::new(Mutex::new(Gate::default()));
        let handler: Arc<dyn PeerConnectionEventHandler> = Arc::new(DesktopHandler {
            peer,
            runtime: Arc::clone(&self.runtime),
            signal: self.signal.clone(),
            audio: Arc::clone(&self.audio),
            gate: Arc::clone(&gate),
            out_rate: self.out_rate,
        });

        let mut media_engine = MediaEngine::default();
        // Register Opus explicitly (as the webrtc-rs examples do) so the
        // offer/answer agrees on it and the track's packetizer can find it.
        let opus = RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_OPUS.to_owned(),
                clock_rate: SAMPLE_RATE,
                channels: 1,
                sdp_fmtp_line: String::new(),
                rtcp_feedback: vec![],
            },
            payload_type: OPUS_PT,
        };
        media_engine
            .register_codec(opus, RtpCodecKind::Audio)
            .context("register opus codec")?;
        let registry = register_default_interceptors(Registry::new(), &mut media_engine)
            .context("register interceptors")?;

        let pc: Arc<dyn PeerConnection> = Arc::new(
            PeerConnectionBuilder::new()
                .with_configuration(
                    RTCConfigurationBuilder::new()
                        .with_ice_servers(self.ice_servers())
                        .build(),
                )
                .with_media_engine(media_engine)
                .with_interceptor_registry(registry)
                .with_handler(handler)
                .with_runtime(Arc::clone(&self.runtime))
                .with_udp_addrs(vec!["0.0.0.0:0".to_string()])
                .build()
                .await
                .context("build peer connection")?,
        );

        // The local Opus track rides every connection; the capture task
        // writes encoded frames to it once negotiation settles.
        let ssrc = next_ssrc();
        let track: Arc<TrackLocalStaticSample> = Arc::new(
            TrackLocalStaticSample::new(
                Instant::now(),
                MediaStreamTrack::new(
                    "harmony-stream".to_string(),
                    "harmony-audio-track".to_string(),
                    "harmony-audio".to_string(),
                    RtpCodecKind::Audio,
                    vec![RTCRtpEncodingParameters {
                        rtp_coding_parameters: RTCRtpCodingParameters {
                            ssrc: Some(ssrc),
                            ..Default::default()
                        },
                        codec: RTCRtpCodec {
                            mime_type: MIME_TYPE_OPUS.to_owned(),
                            clock_rate: SAMPLE_RATE,
                            channels: 1,
                            sdp_fmtp_line: String::new(),
                            rtcp_feedback: vec![],
                        },
                        ..Default::default()
                    }],
                ),
            )
            .context("build audio track")?,
        );
        let sender = pc
            .add_track(Arc::clone(&track) as Arc<dyn TrackLocal>)
            .await
            .context("add audio track")?;

        let sink = Arc::new(TrackSink {
            track,
            ssrc,
            payload: Mutex::new(None),
        });
        self.audio
            .sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer, Arc::clone(&sink));
        self.audio
            .playback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer, Arc::new(PlaybackRing::default()));

        self.peers.insert(
            peer,
            DesktopPeer {
                pc,
                sender,
                gate,
                sink,
            },
        );
        Ok(())
    }

    /// Create and send the offer for `peer`. The glare rule already ran in
    /// [`VoiceSession`], so this side owns the offer. Candidates gathered
    /// while the SDP is being built wait at the gate until it is out.
    async fn offer(&mut self, peer: UserId) {
        let Some(entry) = self.peers.get(&peer) else {
            return;
        };
        let offer = match entry.pc.create_offer(None).await {
            Ok(offer) => offer,
            Err(e) => {
                eprintln!("voice: create_offer failed for {peer}: {e}");
                return;
            }
        };
        if let Err(e) = entry.pc.set_local_description(offer).await {
            eprintln!("voice: set_local(offer) failed for {peer}: {e}");
            return;
        }
        let Some(desc) = entry.pc.local_description().await else {
            eprintln!("voice: local description unavailable for {peer}");
            return;
        };
        // SDP first: candidates held at the gate go out after it, so the peer
        // never sees a candidate for a connection it does not know yet.
        self.signal.signal(
            peer,
            SignalPayload::Sdp {
                kind: harmony_protocol::SdpKind::Offer,
                sdp: desc.sdp,
            },
        );
        release_candidates(&entry.gate, &self.signal, peer);
    }

    /// Handle a signal from `peer`: an answer completes our offer, an offer
    /// gets answered, and candidates are added as they trickle in. The caller
    /// has already confirmed `peer` is in the mesh.
    async fn handle_signal(&mut self, peer: UserId, payload: &SignalPayload) -> Result<()> {
        let Some(entry) = self.peers.get(&peer) else {
            eprintln!("voice: signal from unknown peer {peer}");
            return Ok(());
        };
        match payload {
            SignalPayload::Sdp { kind, sdp } => {
                let desc = match kind {
                    harmony_protocol::SdpKind::Offer => RTCSessionDescription::offer(sdp.clone()),
                    harmony_protocol::SdpKind::Answer => RTCSessionDescription::answer(sdp.clone()),
                }
                .context("parse remote SDP")?;
                if let Err(e) = entry.pc.set_remote_description(desc).await {
                    eprintln!("voice: set_remote failed for {peer}: {e}");
                    return Ok(());
                }
                if *kind == harmony_protocol::SdpKind::Offer {
                    // Answer the offer; once the answer is local the negotiated
                    // payload type is known, so stamp it for the capture task.
                    let answer = entry
                        .pc
                        .create_answer(None)
                        .await
                        .context("create_answer")?;
                    entry
                        .pc
                        .set_local_description(answer)
                        .await
                        .context("set_local(answer)")?;
                    self.resolve_payload(entry).await;
                    let Some(desc) = entry.pc.local_description().await else {
                        eprintln!("voice: local description unavailable for {peer}");
                        return Ok(());
                    };
                    self.signal.signal(
                        peer,
                        SignalPayload::Sdp {
                            kind: harmony_protocol::SdpKind::Answer,
                            sdp: desc.sdp,
                        },
                    );
                    release_candidates(&entry.gate, &self.signal, peer);
                } else {
                    self.resolve_payload(entry).await;
                }
            }
            SignalPayload::IceCandidate {
                candidate,
                sdp_mid,
                sdp_mline_index,
            } => {
                let init = RTCIceCandidateInit {
                    candidate: candidate.clone(),
                    sdp_mid: Some(sdp_mid.clone()),
                    sdp_mline_index: Some(*sdp_mline_index as u16),
                    username_fragment: None,
                    url: None,
                };
                if let Err(e) = entry.pc.add_ice_candidate(init).await {
                    // A rejected candidate is normal once a peer is gone.
                    eprintln!("voice: add_ice_candidate failed for {peer}: {e}");
                }
            }
        }
        Ok(())
    }

    /// Drop the connection to `peer` and unregister its media, so the capture
    /// task stops writing and the playback paths stop mixing. The decode loop
    /// ends with the closed track.
    async fn remove_peer(&mut self, peer: UserId) {
        if let Some(entry) = self.peers.remove(&peer) {
            let _ = entry.pc.close().await;
            self.audio
                .sinks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&peer);
            self.audio
                .playback
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&peer);
        }
    }

    /// Leaving the voice channel: stop the capture task, unregister the media,
    /// close every peer connection and stop the audio devices.
    async fn shutdown(&mut self) {
        self.audio.shutdown.store(true, Ordering::Relaxed);
        self.audio
            .sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.audio
            .playback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for entry in self.peers.values() {
            let _ = entry.pc.close().await;
        }
        self.peers.clear();
        // Pausing makes the stop explicit; the streams would also stop when
        // dropped at the end of the session.
        if let Some(stream) = self.input_stream.take() {
            let _ = stream.pause();
        }
        if let Some(stream) = self.output_stream.take() {
            let _ = stream.pause();
        }
    }
}

impl Drop for DesktopVoiceBackend {
    /// Safety net for paths that never call
    /// [`shutdown`](VoiceBackend::shutdown) (e.g. the pool dropping at exit):
    /// stop the capture task and let the cpal streams drop. Peer connections
    /// cannot be closed here — `Drop` cannot await — and die with the process.
    fn drop(&mut self) {
        self.audio.shutdown.store(true, Ordering::Relaxed);
        self.audio
            .sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.audio
            .playback
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

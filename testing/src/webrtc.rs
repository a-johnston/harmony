//! WebRTC peer-setup helpers for tests: build a `PeerConnection` over a media
//! engine, a standard event handler that signals ICE-gathering / connection /
//! remote-track events over channels, and VP8 codec wiring.
//!
//! Also hosts [`drive`], the harness that runs a test future on webrtc's
//! runtime under a timeout (the PoC's `drive_poc`, generalized for reuse).
//!
//! These exist so the end-to-end signaling test (and future voice/video tests)
//! don't re-derive the peer setup; the media PoC keeps its own copies until it
//! is migrated.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_OPUS, MIME_TYPE_VP8};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtc::rtp_transceiver::PayloadType;
use webrtc::data_channel::DataChannel;
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_remote::TrackRemote;
use webrtc::peer_connection::{
    register_default_interceptors, MediaEngine, PeerConnection, PeerConnectionBuilder,
    PeerConnectionEventHandler, RTCConfigurationBuilder, RTCIceGatheringState,
    RTCPeerConnectionState, Registry,
};
use webrtc::rtp_transceiver::RtpSender;
use webrtc::runtime::Runtime;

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

/// Peer-connection event handler: signals when ICE gathering finishes and the
/// connection is up, and forwards a remotely-created data channel or media
/// track to the test flow. Each signal past `gathered` is optional; a test
/// wires only the events it cares about.
pub struct PeerHandler {
    /// Signalled once ICE gathering completes, so a complete (candidate-laden)
    /// local description is available.
    pub gathered: webrtc::runtime::Sender<()>,
    /// Signalled once the peer connection reaches `Connected`. A sender waits
    /// on this before writing samples so the first packets are not dropped into
    /// a transport that is not up yet.
    pub connected: Option<webrtc::runtime::Sender<()>>,
    /// Forwards a remotely-created data channel.
    pub data_channel: Option<webrtc::runtime::Sender<Arc<dyn DataChannel>>>,
    /// Forwards a remotely-created media track. webrtc fires this on the
    /// *first RTP packet*, not at negotiation, so a receiver must not block
    /// media on it.
    pub track: Option<webrtc::runtime::Sender<Arc<dyn TrackRemote>>>,
}

#[async_trait]
impl PeerConnectionEventHandler for PeerHandler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            // try_send: the handler runs on webrtc's driver; never block it.
            let _ = self.gathered.try_send(());
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if state == RTCPeerConnectionState::Connected {
            if let Some(tx) = &self.connected {
                let _ = tx.try_send(());
            }
        }
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        if let Some(tx) = &self.data_channel {
            let _ = tx.try_send(dc);
        }
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        if let Some(tx) = &self.track {
            let _ = tx.try_send(track);
        }
    }
}

/// Build a peer connection over the given media engine. Tests bind host
/// candidates on loopback (the peers are in one process).
pub async fn build_peer(
    runtime: Arc<dyn Runtime>,
    mut media: MediaEngine,
    handler: PeerHandler,
) -> Result<impl PeerConnection> {
    let registry = register_default_interceptors(Registry::new(), &mut media)?;

    let pc = PeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media)
        .with_interceptor_registry(registry)
        .with_handler(Arc::new(handler))
        .with_runtime(runtime)
        .with_udp_addrs(vec!["127.0.0.1:0".to_owned()])
        .build()
        .await
        .context("build peer connection")?;
    Ok(pc)
}

/// A VP8 codec definition (payload type 96, 90 kHz clock) for tests that push
/// synthetic video. The payload type is a test convention, not a negotiation
/// outcome; [`negotiated_payload_type`] resolves what the sender actually uses.
pub fn vp8_codec() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: MIME_TYPE_VP8.to_owned(),
            clock_rate: 90000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![],
        },
        payload_type: 96,
    }
}

/// A media engine with only VP8 registered.
pub fn vp8_media_engine(codec: &RTCRtpCodecParameters) -> Result<MediaEngine> {
    let mut media = MediaEngine::default();
    media.register_codec(codec.clone(), RtpCodecKind::Video)?;
    Ok(media)
}

/// Resolve the payload type negotiated for the sender's codec. `write_sample`
/// stamps this on every packet, and it must match a negotiated sender codec.
pub async fn negotiated_payload_type(sender: &Arc<dyn RtpSender>) -> Result<PayloadType> {
    sender
        .get_parameters()
        .await?
        .rtp_parameters
        .codecs
        .first()
        .map(|codec| codec.payload_type)
        .ok_or_else(|| anyhow!("sender has no negotiated codec"))
}

/// Create a synthetic video track (VP8) with the given SSRC. The track is
/// local: the test adds it to a peer connection and writes samples to it. The
/// frames are synthetic on purpose — this validates the transport, not codec
/// correctness.
pub fn video_track(
    ssrc: u32,
    codec: &RTCRtpCodecParameters,
) -> Result<Arc<TrackLocalStaticSample>> {
    Ok(Arc::new(TrackLocalStaticSample::new(
        Instant::now(),
        MediaStreamTrack::new(
            "harmony-test-stream".to_owned(),
            "harmony-test-track".to_owned(),
            "harmony-test-label".to_owned(),
            RtpCodecKind::Video,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: codec.rtp_codec.clone(),
                ..Default::default()
            }],
        ),
    )?))
}

/// An Opus codec definition (payload type 111, 48 kHz stereo) for tests that push
/// synthetic audio. As with [`vp8_codec`], the payload type is a test convention;
/// [`negotiated_payload_type`] resolves what the sender actually uses.
pub fn opus_codec() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: MIME_TYPE_OPUS.to_owned(),
            clock_rate: 48000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: 111,
    }
}

/// A media engine with only Opus registered.
pub fn opus_media_engine(codec: &RTCRtpCodecParameters) -> Result<MediaEngine> {
    let mut media = MediaEngine::default();
    media.register_codec(codec.clone(), RtpCodecKind::Audio)?;
    Ok(media)
}

/// Create a synthetic audio track (Opus) with the given SSRC. The track is local:
/// the test adds it to a peer connection and writes samples to it. The frames are
/// synthetic on purpose — this validates the transport, not codec correctness.
pub fn audio_track(
    ssrc: u32,
    codec: &RTCRtpCodecParameters,
) -> Result<Arc<TrackLocalStaticSample>> {
    Ok(Arc::new(TrackLocalStaticSample::new(
        Instant::now(),
        MediaStreamTrack::new(
            "harmony-test-audio-stream".to_owned(),
            "harmony-test-audio-track".to_owned(),
            "harmony-test-audio-label".to_owned(),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: codec.rtp_codec.clone(),
                ..Default::default()
            }],
        ),
    )?))
}

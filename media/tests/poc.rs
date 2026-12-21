//! M2 PoC: validate the p2p WebRTC path before building the product on it.
//!
//! Two peers in one process establish a connection via an in-process SDP
//! exchange (standing in for the server's signaling relay). Two flows share
//! that setup:
//!
//! - **data channel** — proves connection + ICE + channel plumbing with the
//!   least media complexity.
//! - **video** — a synthetic track is pushed p2p and the peer receives RTP,
//!   proving the media path. Frames are synthetic on purpose: this validates
//!   the transport we control, not codec correctness (capture/encode/render is
//!   client-side work that comes with the UI).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use rtc::media::Sample;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::MIME_TYPE_VP8;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtc::rtp_transceiver::PayloadType;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::media_stream::Track;
use webrtc::peer_connection::{
    register_default_interceptors, MediaEngine, PeerConnection, PeerConnectionBuilder,
    PeerConnectionEventHandler, RTCConfigurationBuilder, RTCIceGatheringState,
    RTCPeerConnectionState, Registry,
};
use webrtc::rtp_transceiver::RtpSender;
use webrtc::runtime::{channel, Runtime};

/// How long either PoC may take before we call it hung.
const POC_TIMEOUT: Duration = Duration::from_secs(30);

/// How many synthetic samples the video sender pushes. More than one on
/// purpose: webrtc opens a received track on the *first* RTP packet, and that
/// opening packet is not guaranteed to also be delivered to the application,
/// so a single-sample test could pass negotiation yet never surface a packet.
const VIDEO_SAMPLE_COUNT: u8 = 8;

/// Peer-connection event handler: signals when ICE gathering finishes and the
/// connection is up, and forwards a remotely-created data channel or media
/// track to the test flow.
struct PocHandler {
    gathered: webrtc::runtime::Sender<()>,
    /// Signalled once when the peer connection reaches `Connected`. The video
    /// sender waits on this before writing samples so the first packets are not
    /// dropped into a transport that is not up yet.
    connected: Option<webrtc::runtime::Sender<()>>,
    data_channel: Option<webrtc::runtime::Sender<Arc<dyn DataChannel>>>,
    track: Option<webrtc::runtime::Sender<Arc<dyn TrackRemote>>>,
}

#[async_trait]
impl PeerConnectionEventHandler for PocHandler {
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

/// Build a peer connection over the given media engine. Both PoCs bind host
/// candidates on loopback (the peers are in one process).
async fn build_peer(
    runtime: Arc<dyn Runtime>,
    mut media: MediaEngine,
    handler: PocHandler,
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

/// Offer/answer exchange + ICE gathering, shared by both PoCs. The offerer
/// creates the offer; the answerer replies; the offerer accepts the answer.
async fn connect(
    offerer: &impl PeerConnection,
    answerer: &impl PeerConnection,
    mut offer_gathered: webrtc::runtime::Receiver<()>,
    mut answer_gathered: webrtc::runtime::Receiver<()>,
) -> Result<()> {
    let offer = offerer.create_offer(None).await?;
    offerer.set_local_description(offer).await?;
    offer_gathered
        .recv()
        .await
        .context("offerer ICE gathering")?;
    let offer_sdp = offerer
        .local_description()
        .await
        .context("offerer local description")?;

    answerer.set_remote_description(offer_sdp).await?;
    let answer = answerer.create_answer(None).await?;
    answerer.set_local_description(answer).await?;
    answer_gathered
        .recv()
        .await
        .context("answerer ICE gathering")?;
    let answer_sdp = answerer
        .local_description()
        .await
        .context("answerer local description")?;

    // Close the loop: the offerer learns the answer.
    offerer.set_remote_description(answer_sdp).await?;
    Ok(())
}

/// Poll a data channel until it reports open.
async fn wait_open(dc: &Arc<dyn DataChannel>) -> Result<()> {
    loop {
        match dc.poll().await {
            Some(DataChannelEvent::OnOpen) => return Ok(()),
            Some(DataChannelEvent::OnClose) | None => {
                anyhow::bail!("data channel closed before opening");
            }
            _ => {}
        }
    }
}

/// Resolve the payload type negotiated for the sender's codec. `write_sample`
/// stamps this on every packet, and it must match a negotiated sender codec.
async fn negotiated_payload_type(sender: &Arc<dyn RtpSender>) -> Result<PayloadType> {
    sender
        .get_parameters()
        .await?
        .rtp_parameters
        .codecs
        .first()
        .map(|codec| codec.payload_type)
        .ok_or_else(|| anyhow::anyhow!("sender has no negotiated codec"))
}

/// A media engine with VP8 registered (payload type 96, 90 kHz clock).
fn vp8_codec() -> RTCRtpCodecParameters {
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

fn vp8_media_engine(codec: &RTCRtpCodecParameters) -> Result<MediaEngine> {
    let mut media = MediaEngine::default();
    media.register_codec(codec.clone(), RtpCodecKind::Video)?;
    Ok(media)
}

// ── data channel PoC ──────────────────────────────────────────────────────────

async fn run_data_channel_poc(runtime: Arc<dyn Runtime>) -> Result<()> {
    let mut media = MediaEngine::default();
    media.register_default_codecs()?;

    let (offer_gathered_tx, offer_gathered_rx) = channel::<()>(1);
    let offerer = build_peer(
        runtime.clone(),
        media,
        PocHandler {
            gathered: offer_gathered_tx,
            connected: None,
            data_channel: None,
            track: None,
        },
    )
    .await?;

    let data_channel = offerer.create_data_channel("poc", None).await?;

    let mut answerer_media = MediaEngine::default();
    answerer_media.register_default_codecs()?;
    let (answer_gathered_tx, answer_gathered_rx) = channel::<()>(1);
    let (received_dc_tx, mut received_dc_rx) = channel::<Arc<dyn DataChannel>>(1);
    let answerer = build_peer(
        runtime.clone(),
        answerer_media,
        PocHandler {
            gathered: answer_gathered_tx,
            connected: None,
            data_channel: Some(received_dc_tx),
            track: None,
        },
    )
    .await?;

    connect(&offerer, &answerer, offer_gathered_rx, answer_gathered_rx).await?;

    // The answerer receives the offerer's data channel via on_data_channel.
    let answerer_dc = received_dc_rx
        .recv()
        .await
        .context("data channel received")?;

    // Signal when the answerer observes our message.
    let (got_tx, mut got_rx) = channel::<String>(1);

    // Offerer: wait for the channel to open, then send.
    {
        let runtime = runtime.clone();
        runtime.spawn(Box::pin(async move {
            if wait_open(&data_channel).await.is_err() {
                return;
            }
            let payload = "hello over p2p webrtc";
            let _ = data_channel.send(BytesMut::from(payload.as_bytes())).await;
        }));
    }

    // Answerer: wait for open, then read one message and signal it.
    {
        let runtime = runtime.clone();
        runtime.spawn(Box::pin(async move {
            if wait_open(&answerer_dc).await.is_err() {
                return;
            }
            loop {
                match answerer_dc.poll().await {
                    Some(DataChannelEvent::OnMessage(msg)) => {
                        let text = String::from_utf8_lossy(&msg.data).to_string();
                        let _ = got_tx.try_send(text);
                        break;
                    }
                    Some(DataChannelEvent::OnClose) | None => break,
                    _ => {}
                }
            }
        }));
    }

    // The outer webrtc timeout (in the test harness) bounds this wait.
    let got = got_rx.recv().await.context("message channel closed")?;
    assert_eq!(
        got, "hello over p2p webrtc",
        "data-channel payload mismatch"
    );

    offerer.close().await?;
    answerer.close().await?;
    Ok(())
}

// ── video PoC ─────────────────────────────────────────────────────────────────

async fn run_video_poc(runtime: Arc<dyn Runtime>) -> Result<()> {
    let codec = vp8_codec();

    // --- offerer: adds a synthetic video track and sends it ---
    let (offer_gathered_tx, offer_gathered_rx) = channel::<()>(1);
    let (offer_connected_tx, mut offer_connected_rx) = channel::<()>(1);
    let offerer = build_peer(
        runtime.clone(),
        vp8_media_engine(&codec)?,
        PocHandler {
            gathered: offer_gathered_tx,
            connected: Some(offer_connected_tx),
            data_channel: None,
            track: None,
        },
    )
    .await?;

    let ssrc: u32 = 0x0bad_c0de;
    let video_track: Arc<TrackLocalStaticSample> = Arc::new(TrackLocalStaticSample::new(
        Instant::now(),
        MediaStreamTrack::new(
            "poc-stream".to_owned(),
            "poc-track".to_owned(),
            "poc-label".to_owned(),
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
    )?);
    let sender = offerer
        .add_track(Arc::clone(&video_track) as Arc<dyn TrackLocal>)
        .await?;

    // --- answerer: receives the track ---
    let (answer_gathered_tx, answer_gathered_rx) = channel::<()>(1);
    let (received_track_tx, mut received_track_rx) = channel::<Arc<dyn TrackRemote>>(1);
    let answerer = build_peer(
        runtime.clone(),
        vp8_media_engine(&codec)?,
        PocHandler {
            gathered: answer_gathered_tx,
            connected: None,
            data_channel: None,
            track: Some(received_track_tx),
        },
    )
    .await?;

    connect(&offerer, &answerer, offer_gathered_rx, answer_gathered_rx).await?;

    // Resolve what the sender needs once, up front: the negotiated payload type
    // stamps every packet, and the track's SSRC identifies the stream.
    let payload_type = negotiated_payload_type(&sender).await?;
    let track_ssrc = *video_track
        .ssrcs()
        .await
        .first()
        .context("track has no ssrc")?;

    // The sender runs independently of the receiver on purpose. webrtc fires
    // `on_track` only when the first RTP packet arrives, so the answerer cannot
    // wait for the track before media starts flowing — that would deadlock. The
    // sender instead waits for the connection to be up, then pushes samples.
    {
        let task_runtime = Arc::clone(&runtime);
        runtime.spawn(Box::pin(async move {
            if offer_connected_rx.recv().await.is_none() {
                return;
            }
            for i in 0..VIDEO_SAMPLE_COUNT {
                // Stop if the peer is gone: the test ends as soon as the receiver
                // has a packet, so the sender is often mid-stream when that happens.
                if video_track
                    .sample_writer(track_ssrc, payload_type)
                    .write_sample(&Sample {
                        data: Bytes::from(vec![i; 64]),
                        duration: Duration::from_millis(33),
                        ..Sample::new(Instant::now())
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                task_runtime.sleep(Duration::from_millis(20)).await;
            }
        }));
    }

    // The answerer now waits for the track (which arrives on the first RTP
    // packet), then polls until it sees a packet. Packets that land between
    // track creation and the first poll are buffered in the track's event queue.
    let answerer_track = received_track_rx
        .recv()
        .await
        .context("video track received")?;

    loop {
        match answerer_track.poll().await {
            Some(TrackRemoteEvent::OnRtpPacket(_)) => break,
            Some(TrackRemoteEvent::OnEnded) => {
                anyhow::bail!("track ended before any RTP packet arrived");
            }
            Some(_) => {}
            None => anyhow::bail!("track event stream ended before any RTP packet"),
        }
    }

    offerer.close().await?;
    answerer.close().await?;
    Ok(())
}

/// Drive a PoC on webrtc's runtime. A hung connection fails via the timeout
/// rather than blocking the test forever.
fn drive_poc(future: impl std::future::Future<Output = Result<()>> + Send + 'static) {
    let runtime =
        webrtc::runtime::default_runtime().expect("webrtc runtime (runtime-tokio feature)");

    let mut outcome = None;
    {
        let slot = &mut outcome;
        let rt = runtime.clone();
        runtime.block_on(Box::pin(async move {
            *slot = Some(webrtc::runtime::timeout(&*rt, POC_TIMEOUT, future).await);
        }));
    }

    match outcome.expect("PoC future did not run") {
        Ok(res) => res.expect("PoC failed"),
        Err(_) => panic!("PoC timed out after {:?}", POC_TIMEOUT),
    }
}

#[test]
fn p2p_data_channel_exchanges_message() {
    drive_poc(run_data_channel_poc(
        webrtc::runtime::default_runtime().unwrap(),
    ));
}

#[test]
fn p2p_video_track_delivers_media() {
    drive_poc(run_video_poc(webrtc::runtime::default_runtime().unwrap()));
}

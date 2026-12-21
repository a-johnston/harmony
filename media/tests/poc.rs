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
//!
//! Peer setup, the event handler, VP8 wiring, and the runtime harness live in
//! [`harmony_testing::webrtc`] so the end-to-end signaling test reuses them.
//! Only the in-process SDP exchange (`connect`) and the data-channel open wait
//! (`wait_open`) stay here, because they are specific to this PoC's topology.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use rtc::media::Sample;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::media_stream::Track;
use webrtc::peer_connection::{MediaEngine, PeerConnection};
use webrtc::runtime::{channel, Runtime};

use harmony_testing::webrtc::{
    build_peer, drive, negotiated_payload_type, video_track, vp8_codec, vp8_media_engine,
    PeerHandler,
};

/// How many synthetic samples the video sender pushes. More than one on
/// purpose: webrtc opens a received track on the *first* RTP packet, and that
/// opening packet is not guaranteed to also be delivered to the application,
/// so a single-sample test could pass negotiation yet never surface a packet.
const VIDEO_SAMPLE_COUNT: u8 = 8;

/// Offer/answer exchange + ICE gathering, shared by both PoCs. The offerer
/// creates the offer; the answerer replies; the offerer accepts the answer.
/// Unlike the end-to-end test, the SDP never leaves this process — it is passed
/// peer-to-peer directly, standing in for the server's signaling relay.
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

// ── data channel PoC ──────────────────────────────────────────────────────────

async fn run_data_channel_poc(runtime: Arc<dyn Runtime>) -> Result<()> {
    let mut media = MediaEngine::default();
    media.register_default_codecs()?;

    let (offer_gathered_tx, offer_gathered_rx) = channel::<()>(1);
    let offerer = build_peer(
        runtime.clone(),
        media,
        PeerHandler {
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
        PeerHandler {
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

    // The outer webrtc timeout (in `drive`) bounds this wait.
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
        PeerHandler {
            gathered: offer_gathered_tx,
            connected: Some(offer_connected_tx),
            data_channel: None,
            track: None,
        },
    )
    .await?;

    let ssrc: u32 = 0x0bad_c0de;
    let video_track = video_track(ssrc, &codec)?;
    let sender = offerer
        .add_track(Arc::clone(&video_track) as Arc<dyn TrackLocal>)
        .await?;

    // --- answerer: receives the track ---
    let (answer_gathered_tx, answer_gathered_rx) = channel::<()>(1);
    let (received_track_tx, mut received_track_rx) = channel::<Arc<dyn TrackRemote>>(1);
    let answerer = build_peer(
        runtime.clone(),
        vp8_media_engine(&codec)?,
        PeerHandler {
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

#[test]
fn p2p_data_channel_exchanges_message() {
    drive(run_data_channel_poc(
        webrtc::runtime::default_runtime().unwrap(),
    ));
}

#[test]
fn p2p_video_track_delivers_media() {
    drive(run_video_poc(webrtc::runtime::default_runtime().unwrap()));
}

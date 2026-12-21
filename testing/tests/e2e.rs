//! End-to-end WebRTC test: two real `PeerConnection`s establish a p2p video
//! connection whose SDP is exchanged **through the Harmony server's signaling
//! relay** — not the in-process shortcut the media PoC uses. This is the test
//! that closes M2's acceptance criterion: the protocol signaling frame, the
//! server relay, and the WebRTC media path all working together.
//!
//! The flow mirrors a real client: A creates an offer and sends it as a
//! `Signal` frame; the server relays it to B as `SignalFrom`; B answers; the
//! server relays the answer back to A. Once the peers are connected, A pushes
//! synthetic video samples and B must receive RTP.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use bytes::Bytes;
use harmony_protocol::{Frame, SdpKind, SignalPayload};
use harmony_server::{db::Db, AppState};
use harmony_testing::webrtc::{
    build_peer, drive, negotiated_payload_type, video_track, vp8_codec, vp8_media_engine,
    PeerHandler,
};
use harmony_testing::ws::TestClient;
use rtc::media::Sample;
use rtc::peer_connection::sdp::RTCSessionDescription;
use tokio::net::TcpListener;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::PeerConnection;
use webrtc::runtime::{channel, Runtime};

/// How many synthetic samples the sender pushes. More than one on purpose:
/// webrtc opens a received track on the *first* RTP packet, and that opening
/// packet is not guaranteed to also be delivered to the application, so a
/// single-sample test could pass negotiation yet never surface a packet.
const VIDEO_SAMPLE_COUNT: u8 = 8;
/// Fixed SSRC for the synthetic track. Arbitrary; it only has to be consistent
/// between the track definition and the sample writer.
const SSRC: u32 = 0x0bad_c0de;
/// Signaling travels on a channel id. The server relays `Signal` without
/// validating the channel (membership is M5), so any id works here.
const CHANNEL_ID: u64 = 1;

#[test]
fn video_flows_over_server_relayed_signaling() {
    drive(async {
        // --- server: fresh temp DB + ephemeral port ---
        // `tmp` is kept alive for the life of the async block so the DB file is
        // not unlinked early.
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("e2e.db");
        let db = Db::connect(&format!("sqlite://{}", db_path.display())).await?;
        let state = AppState::new(db, 256);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(harmony_server::serve(listener, state));

        // --- two authenticated peers ---
        let mut a = TestClient::connect(addr).await?;
        let mut b = TestClient::connect(addr).await?;

        let runtime: Arc<dyn Runtime> =
            webrtc::runtime::default_runtime().context("webrtc runtime")?;

        // --- offerer (A): VP8 plus a synthetic video track ---
        let codec = vp8_codec();
        let (offer_gathered_tx, mut offer_gathered_rx) = channel::<()>(1);
        let (offer_connected_tx, mut offer_connected_rx) = channel::<()>(1);
        let pc_a = build_peer(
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
        let track = video_track(SSRC, &codec)?;
        let sender = pc_a
            .add_track(Arc::clone(&track) as Arc<dyn TrackLocal>)
            .await?;

        // --- answerer (B): receives the track ---
        let (answer_gathered_tx, mut answer_gathered_rx) = channel::<()>(1);
        let (received_track_tx, mut received_track_rx) = channel::<Arc<dyn TrackRemote>>(1);
        let pc_b = build_peer(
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

        // --- SDP exchange, routed through the server's signaling relay ---

        // A creates the offer. Waiting for ICE gathering first means the SDP
        // already carries the host candidates, so no separate trickle-ICE
        // exchange is needed (both peers are on loopback).
        let offer = pc_a.create_offer(None).await?;
        pc_a.set_local_description(offer).await?;
        offer_gathered_rx
            .recv()
            .await
            .context("offerer ICE gathering")?;
        let offer_sdp = pc_a
            .local_description()
            .await
            .context("offerer local description")?;

        a.send(&Frame::Signal {
            channel_id: CHANNEL_ID,
            target: b.user_id,
            payload: SignalPayload::Sdp {
                kind: SdpKind::Offer,
                sdp: offer_sdp.sdp.clone(),
            },
        })
        .await?;

        // B receives the offer and applies it as its remote description.
        let frame = b
            .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
            .await?;
        let Frame::SignalFrom { payload, .. } = frame else {
            bail!("expected a SignalFrom frame");
        };
        let SignalPayload::Sdp {
            kind: SdpKind::Offer,
            sdp,
        } = payload
        else {
            bail!("expected an offer SDP payload");
        };
        pc_b.set_remote_description(RTCSessionDescription::offer(sdp)?)
            .await?;

        // B creates the answer.
        let answer = pc_b.create_answer(None).await?;
        pc_b.set_local_description(answer).await?;
        answer_gathered_rx
            .recv()
            .await
            .context("answerer ICE gathering")?;
        let answer_sdp = pc_b
            .local_description()
            .await
            .context("answerer local description")?;

        b.send(&Frame::Signal {
            channel_id: CHANNEL_ID,
            target: a.user_id,
            payload: SignalPayload::Sdp {
                kind: SdpKind::Answer,
                sdp: answer_sdp.sdp.clone(),
            },
        })
        .await?;

        // A receives the answer and applies it as its remote description.
        let frame = a
            .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
            .await?;
        let Frame::SignalFrom { payload, .. } = frame else {
            bail!("expected a SignalFrom frame");
        };
        let SignalPayload::Sdp {
            kind: SdpKind::Answer,
            sdp,
        } = payload
        else {
            bail!("expected an answer SDP payload");
        };
        pc_a.set_remote_description(RTCSessionDescription::answer(sdp)?)
            .await?;

        // --- media flows: A pushes synthetic samples, B receives RTP ---
        // Resolve what the sender needs once, up front: the negotiated payload
        // type stamps every packet.
        let payload_type = negotiated_payload_type(&sender).await?;

        // The sender runs independently of the receiver on purpose. webrtc fires
        // `on_track` only when the first RTP packet arrives, so B cannot wait
        // for the track before media starts flowing — that would deadlock. The
        // sender instead waits for the connection to be up, then pushes samples.
        {
            let task_runtime = Arc::clone(&runtime);
            runtime.spawn(Box::pin(async move {
                if offer_connected_rx.recv().await.is_none() {
                    return;
                }
                for i in 0..VIDEO_SAMPLE_COUNT {
                    // Stop if the peer is gone: the test ends as soon as the
                    // receiver has a packet, so the sender is often mid-stream.
                    if track
                        .sample_writer(SSRC, payload_type)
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

        // B waits for the track (which arrives on the first RTP packet), then
        // polls until it sees a packet. Packets that land between track creation
        // and the first poll are buffered in the track's event queue.
        let answerer_track = received_track_rx
            .recv()
            .await
            .context("video track received")?;

        loop {
            match answerer_track.poll().await {
                Some(TrackRemoteEvent::OnRtpPacket(_)) => break,
                Some(TrackRemoteEvent::OnEnded) => {
                    bail!("track ended before any RTP packet arrived");
                }
                Some(_) => {}
                None => bail!("track event stream ended before any RTP packet"),
            }
        }

        pc_a.close().await?;
        pc_b.close().await?;
        Ok(())
    });
}

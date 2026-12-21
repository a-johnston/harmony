//! End-to-end WebRTC tests: real `PeerConnection`s establish p2p connections
//! whose SDP is exchanged **through the Harmony server's signaling relay** — not
//! the in-process shortcut the media PoC uses. Together they prove the protocol
//! signaling frame, the server relay, and the WebRTC media path work together:
//! the video test closes M2's acceptance criterion, and the audio test covers
//! M3's bidirectional voice path.
//!
//! The flow mirrors a real client: the offerer creates an offer and sends it as a
//! `Signal` frame; the server relays it to the answerer as `SignalFrom`; the
//! answerer replies; the server relays the answer back. Once the peers are
//! connected, senders push synthetic samples and the peer must receive RTP.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use bytes::Bytes;
use harmony_protocol::{Frame, SdpKind, SignalPayload};
use harmony_server::{db::Db, AppState};
use harmony_testing::webrtc::{
    audio_track, build_peer, drive, negotiated_payload_type, opus_codec, opus_media_engine,
    video_track, vp8_codec, vp8_media_engine, PeerHandler,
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
/// How many synthetic audio samples each voice peer pushes.
const AUDIO_SAMPLE_COUNT: u8 = 8;
/// Distinct SSRCs for the two bidirectional audio streams, so each peer's RTP is
/// distinguishable from the other's on the shared audio m-line.
const SSRC_A: u32 = 0x0aaa_1111;
const SSRC_B: u32 = 0x0bbb_2222;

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

/// End-to-end **voice** test: two real `PeerConnection`s each push a synthetic
/// Opus track and each must receive the other's RTP, with the SDP exchanged
/// through the Harmony server's signaling relay. This is the bidirectional case
/// voice needs (both peers talk), as opposed to the one-way video test above.
#[test]
fn audio_flows_bidirectionally_over_server_relayed_signaling() {
    drive(async {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("e2e_audio.db");
        let db = Db::connect(&format!("sqlite://{}", db_path.display())).await?;
        let state = AppState::new(db, 256);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(harmony_server::serve(listener, state));

        let mut a = TestClient::connect(addr).await?;
        let mut b = TestClient::connect(addr).await?;

        let runtime: Arc<dyn Runtime> =
            webrtc::runtime::default_runtime().context("webrtc runtime")?;
        let codec = opus_codec();

        // --- peer A: offers, and both sends and receives audio ---
        let (a_gathered_tx, mut a_gathered_rx) = channel::<()>(1);
        let (a_connected_tx, mut a_connected_rx) = channel::<()>(1);
        let (a_recv_tx, mut a_recv_rx) = channel::<Arc<dyn TrackRemote>>(1);
        let pc_a = build_peer(
            runtime.clone(),
            opus_media_engine(&codec)?,
            PeerHandler {
                gathered: a_gathered_tx,
                connected: Some(a_connected_tx),
                data_channel: None,
                track: Some(a_recv_tx),
            },
        )
        .await?;
        let track_a = audio_track(SSRC_A, &codec)?;
        let sender_a = pc_a
            .add_track(Arc::clone(&track_a) as Arc<dyn TrackLocal>)
            .await?;

        // --- peer B: answers, and both sends and receives audio ---
        let (b_gathered_tx, mut b_gathered_rx) = channel::<()>(1);
        let (b_connected_tx, mut b_connected_rx) = channel::<()>(1);
        let (b_recv_tx, mut b_recv_rx) = channel::<Arc<dyn TrackRemote>>(1);
        let pc_b = build_peer(
            runtime.clone(),
            opus_media_engine(&codec)?,
            PeerHandler {
                gathered: b_gathered_tx,
                connected: Some(b_connected_tx),
                data_channel: None,
                track: Some(b_recv_tx),
            },
        )
        .await?;
        let track_b = audio_track(SSRC_B, &codec)?;
        let sender_b = pc_b
            .add_track(Arc::clone(&track_b) as Arc<dyn TrackLocal>)
            .await?;

        // --- SDP exchange through the relay: A offers, B answers ---
        let offer = pc_a.create_offer(None).await?;
        pc_a.set_local_description(offer).await?;
        a_gathered_rx.recv().await.context("A ICE gathering")?;
        let offer_sdp = pc_a
            .local_description()
            .await
            .context("A local description")?;
        a.send(&Frame::Signal {
            channel_id: CHANNEL_ID,
            target: b.user_id,
            payload: SignalPayload::Sdp {
                kind: SdpKind::Offer,
                sdp: offer_sdp.sdp.clone(),
            },
        })
        .await?;

        let frame = b
            .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
            .await?;
        let Frame::SignalFrom { payload, .. } = frame else {
            bail!("expected a SignalFrom frame");
        };
        let SignalPayload::Sdp { sdp, .. } = payload else {
            bail!("expected an SDP payload");
        };
        pc_b.set_remote_description(RTCSessionDescription::offer(sdp)?)
            .await?;

        let answer = pc_b.create_answer(None).await?;
        pc_b.set_local_description(answer).await?;
        b_gathered_rx.recv().await.context("B ICE gathering")?;
        let answer_sdp = pc_b
            .local_description()
            .await
            .context("B local description")?;
        b.send(&Frame::Signal {
            channel_id: CHANNEL_ID,
            target: a.user_id,
            payload: SignalPayload::Sdp {
                kind: SdpKind::Answer,
                sdp: answer_sdp.sdp.clone(),
            },
        })
        .await?;

        let frame = a
            .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
            .await?;
        let Frame::SignalFrom { payload, .. } = frame else {
            bail!("expected a SignalFrom frame");
        };
        let SignalPayload::Sdp { sdp, .. } = payload else {
            bail!("expected an SDP payload");
        };
        pc_a.set_remote_description(RTCSessionDescription::answer(sdp)?)
            .await?;

        // --- both peers push synthetic audio once the connection is up ---
        // Each sender runs independently and gates on its own `connected` signal;
        // neither can wait for the other's track before sending, because a remote
        // track only opens when the first RTP packet arrives (that would deadlock).
        let payload_type_a = negotiated_payload_type(&sender_a).await?;
        let payload_type_b = negotiated_payload_type(&sender_b).await?;
        {
            let task_runtime = Arc::clone(&runtime);
            runtime.spawn(Box::pin(async move {
                if a_connected_rx.recv().await.is_none() {
                    return;
                }
                for i in 0..AUDIO_SAMPLE_COUNT {
                    if track_a
                        .sample_writer(SSRC_A, payload_type_a)
                        .write_sample(&Sample {
                            data: Bytes::from(vec![i; 64]),
                            duration: Duration::from_millis(20),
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
        {
            let task_runtime = Arc::clone(&runtime);
            runtime.spawn(Box::pin(async move {
                if b_connected_rx.recv().await.is_none() {
                    return;
                }
                for i in 0..AUDIO_SAMPLE_COUNT {
                    if track_b
                        .sample_writer(SSRC_B, payload_type_b)
                        .write_sample(&Sample {
                            data: Bytes::from(vec![i; 64]),
                            duration: Duration::from_millis(20),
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

        // --- A receives B's audio, then B receives A's ---
        let a_track = a_recv_rx.recv().await.context("A received B's track")?;
        loop {
            match a_track.poll().await {
                Some(TrackRemoteEvent::OnRtpPacket(_)) => break,
                Some(TrackRemoteEvent::OnEnded) => {
                    bail!("A's track ended before any RTP packet arrived");
                }
                Some(_) => {}
                None => bail!("A's track event stream ended before any RTP packet"),
            }
        }
        let b_track = b_recv_rx.recv().await.context("B received A's track")?;
        loop {
            match b_track.poll().await {
                Some(TrackRemoteEvent::OnRtpPacket(_)) => break,
                Some(TrackRemoteEvent::OnEnded) => {
                    bail!("B's track ended before any RTP packet arrived");
                }
                Some(_) => {}
                None => bail!("B's track event stream ended before any RTP packet"),
            }
        }

        pc_a.close().await?;
        pc_b.close().await?;
        Ok(())
    });
}

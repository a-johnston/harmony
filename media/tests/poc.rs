//! M2 PoC: validate the p2p WebRTC path before building video on it.
//!
//! Two peers in one process establish a connection via an in-process SDP
//! exchange (standing in for the server's signaling relay), open a data
//! channel, and exchange a message. Data channel first because it proves the
//! connection + ICE + channel plumbing with the least media complexity; a video
//! track is the follow-up.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::BytesMut;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    register_default_interceptors, MediaEngine, PeerConnection, PeerConnectionBuilder,
    PeerConnectionEventHandler, RTCConfigurationBuilder, RTCIceGatheringState,
    RTCPeerConnectionState, Registry,
};
use webrtc::runtime::{channel, Runtime};

/// How long the whole PoC may take before we call it hung.
const POC_TIMEOUT: Duration = Duration::from_secs(30);

/// Peer-connection event handler: signals when ICE gathering finishes and
/// forwards a remotely-created data channel to the test flow.
struct PocHandler {
    gathered: webrtc::runtime::Sender<()>,
    data_channel: Option<webrtc::runtime::Sender<Arc<dyn DataChannel>>>,
}

#[async_trait]
impl PeerConnectionEventHandler for PocHandler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            // try_send: the handler runs on webrtc's driver; never block it.
            let _ = self.gathered.try_send(());
        }
    }

    async fn on_connection_state_change(&self, _state: RTCPeerConnectionState) {}

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        if let Some(tx) = &self.data_channel {
            let _ = tx.try_send(dc);
        }
    }
}

async fn build_peer(runtime: Arc<dyn Runtime>, handler: PocHandler) -> Result<impl PeerConnection> {
    let mut media = MediaEngine::default();
    media.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut media)?;

    let pc = PeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media)
        .with_interceptor_registry(registry)
        .with_handler(Arc::new(handler))
        .with_runtime(runtime)
        // Bind host candidates on loopback; both peers are in this process.
        .with_udp_addrs(vec!["127.0.0.1:0".to_owned()])
        .build()
        .await
        .context("build peer connection")?;
    Ok(pc)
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

async fn run_poc(runtime: Arc<dyn Runtime>) -> Result<()> {
    // --- offerer ---
    let (offer_gathered_tx, mut offer_gathered_rx) = channel::<()>(1);
    let offerer = build_peer(
        runtime.clone(),
        PocHandler {
            gathered: offer_gathered_tx,
            data_channel: None,
        },
    )
    .await?;

    let data_channel = offerer.create_data_channel("poc", None).await?;

    let offer = offerer.create_offer(None).await?;
    offerer.set_local_description(offer).await?;
    offer_gathered_rx
        .recv()
        .await
        .context("offerer ICE gathering")?;
    let offer_sdp = offerer
        .local_description()
        .await
        .context("offerer local description")?;

    // --- answerer ---
    let (answer_gathered_tx, mut answer_gathered_rx) = channel::<()>(1);
    let (received_dc_tx, mut received_dc_rx) = channel::<Arc<dyn DataChannel>>(1);
    let answerer = build_peer(
        runtime.clone(),
        PocHandler {
            gathered: answer_gathered_tx,
            data_channel: Some(received_dc_tx),
        },
    )
    .await?;

    answerer.set_remote_description(offer_sdp).await?;
    let answer = answerer.create_answer(None).await?;
    answerer.set_local_description(answer).await?;
    answer_gathered_rx
        .recv()
        .await
        .context("answerer ICE gathering")?;
    let answer_sdp = answerer
        .local_description()
        .await
        .context("answerer local description")?;

    // Close the loop: the offerer learns the answer.
    offerer.set_remote_description(answer_sdp).await?;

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

#[test]
fn p2p_data_channel_exchanges_message() {
    let runtime =
        webrtc::runtime::default_runtime().expect("webrtc runtime (runtime-tokio feature)");

    // Drive the PoC on webrtc's runtime. A hung connection fails via the inner
    // timeout rather than blocking the test forever.
    let mut outcome = None;
    {
        let slot = &mut outcome;
        let rt = runtime.clone();
        runtime.block_on(Box::pin(async move {
            *slot = Some(webrtc::runtime::timeout(&*rt, POC_TIMEOUT, run_poc(rt.clone())).await);
        }));
    }

    match outcome.expect("PoC future did not run") {
        Ok(res) => res.expect("PoC failed"),
        Err(_) => panic!("PoC timed out after {:?}", POC_TIMEOUT),
    }
}

//! A minimal WebSocket test client: connects to a Harmony server, performs the
//! device-key auth handshake, then sends and receives protocol frames.
//!
//! Used by the server integration tests and the WebRTC end-to-end test so the
//! connect+auth boilerplate lives in one place.

use std::net::SocketAddr;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use harmony_crypto::{generate_signing_key, public_key_bytes, sign, DeviceSigningKey};
use harmony_protocol::{decode, encode, Frame, IdentityEvent, PROTOCOL_VERSION};
use tokio::net::TcpStream;
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type SplitSink = futures_util::stream::SplitSink<WsStream, Message>;
type SplitStream = futures_util::stream::SplitStream<WsStream>;

/// A connected, authenticated test client.
pub struct TestClient {
    sink: SplitSink,
    stream: SplitStream,
    /// The authenticated user id, as assigned by the server.
    pub user_id: u64,
    /// Held so the client *could* re-sign, though the handshake is one-shot.
    #[allow(dead_code)]
    signing_key: DeviceSigningKey,
}

impl TestClient {
    /// Connect to `addr` speaking the current [`PROTOCOL_VERSION`].
    pub async fn connect(addr: SocketAddr) -> Result<TestClient> {
        Self::connect_with_version(addr, PROTOCOL_VERSION).await
    }

    /// Connect to `addr` declaring `version` as the wire protocol version. The
    /// handshake is identical to [`connect`](Self::connect) but the declared
    /// version differs, so a test can exercise version negotiation: a mismatched
    /// version is rejected by the server and this returns `Err`.
    pub async fn connect_with_version(addr: SocketAddr, version: u32) -> Result<TestClient> {
        let (ws, _) = connect_async(format!("ws://{addr}"))
            .await
            .context("connect websocket")?;
        let (mut sink, mut stream) = ws.split();

        // server -> Challenge
        let nonce = match next_frame(&mut stream).await? {
            Frame::Challenge { nonce } => nonce,
            other => bail!("expected Challenge, got {other:?}"),
        };

        // client -> Auth (signed with a fresh device key)
        let signing_key = generate_signing_key();
        let public_key = public_key_bytes(&signing_key);
        let signature = sign(&signing_key, &nonce);
        sink.send(Message::Binary(
            encode(&Frame::Auth {
                version,
                public_key: public_key.clone(),
                signature,
            })
            .into(),
        ))
        .await
        .context("send auth")?;

        // client -> IdentityChain: a lone genesis for the test device. A real
        // client presents its full history; these tests are single-device, so
        // the genesis is the whole chain. The transfer commitment is a dummy —
        // the server stores it but nothing verifies a transfer signature here.
        let genesis = IdentityEvent::Genesis {
            device_key: public_key,
            transfer_commitment: vec![0; 32],
        };
        sink.send(Message::Binary(
            encode(&Frame::IdentityChain {
                events: vec![genesis],
            })
            .into(),
        ))
        .await
        .context("send identity chain")?;

        // server -> AuthOk, then the folded IdentityState
        let user_id = match next_frame(&mut stream).await? {
            Frame::AuthOk { user_id, .. } => user_id,
            other => bail!("expected AuthOk, got {other:?}"),
        };
        match next_frame(&mut stream).await? {
            Frame::IdentityState { .. } => {}
            other => bail!("expected IdentityState, got {other:?}"),
        };

        Ok(TestClient {
            sink,
            stream,
            user_id,
            signing_key,
        })
    }

    /// Read the next frame, skipping ping/pong/text.
    pub async fn recv(&mut self) -> Result<Frame> {
        next_frame(&mut self.stream).await
    }

    /// Read frames until one matches `pred`, returning it.
    pub async fn recv_until(&mut self, pred: impl Fn(&Frame) -> bool) -> Result<Frame> {
        loop {
            let frame = self.recv().await?;
            if pred(&frame) {
                return Ok(frame);
            }
        }
    }

    /// Send a frame.
    pub async fn send(&mut self, frame: &Frame) -> Result<()> {
        self.sink
            .send(Message::Binary(encode(frame).into()))
            .await
            .context("send frame")?;
        Ok(())
    }
}

/// Read the next binary frame and decode it, skipping ping/pong/text.
async fn next_frame(stream: &mut SplitStream) -> Result<Frame> {
    loop {
        match stream.next().await {
            Some(Ok(Message::Binary(bytes))) => return decode(&bytes).context("decode frame"),
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(anyhow!("websocket error: {e}")),
            None => bail!("connection closed unexpectedly"),
        }
    }
}

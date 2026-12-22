//! A minimal WebSocket test client: connects to a Harmony server, performs the
//! device-key auth handshake, then sends and receives protocol frames.
//!
//! Used by the server integration tests and the WebRTC end-to-end test so the
//! connect+auth boilerplate lives in one place.

use std::net::SocketAddr;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use harmony_crypto::{generate_signing_key, public_key_bytes, sign, DeviceSigningKey};
use harmony_protocol::{decode, encode, ChannelSummary, Frame, IdentityEvent, PROTOCOL_VERSION};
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
    /// The folded identity state from the handshake: the current root and the
    /// device keys the server associates with the user.
    pub identity_root: Vec<u8>,
    pub identity_authorized: Vec<Vec<u8>>,
    /// The reconnect summary the server pushed right after the identity state:
    /// each visible channel's latest position and this device's last read.
    pub sync_summary: Vec<ChannelSummary>,
    /// Held so the client *could* re-sign, though the handshake is one-shot.
    #[allow(dead_code)]
    signing_key: DeviceSigningKey,
}

impl TestClient {
    /// Connect to `addr` speaking the current [`PROTOCOL_VERSION`] with a fresh
    /// single-device identity (a lone genesis).
    pub async fn connect(addr: SocketAddr) -> Result<TestClient> {
        Self::connect_with_version(addr, PROTOCOL_VERSION).await
    }

    /// Connect with a fresh device at a specific protocol version. The declared
    /// version differs from [`connect`](Self::connect), so a test can exercise
    /// version negotiation: a mismatched version is rejected and this returns
    /// `Err`.
    pub async fn connect_with_version(addr: SocketAddr, version: u32) -> Result<TestClient> {
        let signing_key = generate_signing_key();
        let public_key = public_key_bytes(&signing_key);
        // A lone genesis is the whole chain for a single-device test client. A
        // genesis carries no transfer signature, so there is nothing for the fold
        // to verify here; the commitment is stored but unused until this device
        // pairs (which this client never does).
        let genesis = IdentityEvent::Genesis {
            device_key: public_key,
            transfer_commitment: vec![0; 32],
        };
        Self::handshake(addr, version, signing_key, vec![genesis]).await
    }

    /// Connect with a specific device identity and identity chain, so a test can
    /// present a paired / unpaired / root-transferred history. The chain must be
    /// consistent with `signing_key` (its genesis or an authorizing event names
    /// the key the server authenticates).
    pub async fn connect_with_identity(
        addr: SocketAddr,
        signing_key: DeviceSigningKey,
        chain: Vec<IdentityEvent>,
    ) -> Result<TestClient> {
        Self::handshake(addr, PROTOCOL_VERSION, signing_key, chain).await
    }

    /// Run the handshake: connect, read the challenge, send `Auth` (signing the
    /// nonce with `signing_key`) and the `IdentityChain`, then read `AuthOk` and
    /// the folded `IdentityState`.
    async fn handshake(
        addr: SocketAddr,
        version: u32,
        signing_key: DeviceSigningKey,
        chain: Vec<IdentityEvent>,
    ) -> Result<TestClient> {
        let (ws, _) = connect_async(format!("ws://{addr}"))
            .await
            .context("connect websocket")?;
        let (mut sink, mut stream) = ws.split();

        // server -> Challenge
        let nonce = match next_frame(&mut stream).await? {
            Frame::Challenge { nonce } => nonce,
            other => bail!("expected Challenge, got {other:?}"),
        };

        // client -> Auth (signed with the device key)
        let public_key = public_key_bytes(&signing_key);
        let signature = sign(&signing_key, &nonce);
        sink.send(Message::Binary(
            encode(&Frame::Auth {
                version,
                public_key,
                signature,
            })
            .into(),
        ))
        .await
        .context("send auth")?;

        // client -> IdentityChain
        sink.send(Message::Binary(
            encode(&Frame::IdentityChain { events: chain }).into(),
        ))
        .await
        .context("send identity chain")?;

        // server -> AuthOk, then the folded IdentityState
        let user_id = match next_frame(&mut stream).await? {
            Frame::AuthOk { user_id, .. } => user_id,
            other => bail!("expected AuthOk, got {other:?}"),
        };
        let (identity_root, identity_authorized) = match next_frame(&mut stream).await? {
            Frame::IdentityState { root, authorized } => (root, authorized),
            other => bail!("expected IdentityState, got {other:?}"),
        };
        // The server pushes the reconnect summary right after the identity
        // state. Consume it here so it doesn't linger and surface as a stray
        // frame on a later read.
        let sync_summary = match next_frame(&mut stream).await? {
            Frame::SyncSummary { channels } => channels,
            other => bail!("expected SyncSummary, got {other:?}"),
        };

        Ok(TestClient {
            sink,
            stream,
            user_id,
            identity_root,
            identity_authorized,
            sync_summary,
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

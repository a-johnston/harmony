//! End-to-end M1 acceptance test: two devices exchange messages over WebSocket,
//! and ordering, history, gap-fill, and read-state are verified.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use harmony_crypto::{generate_signing_key, public_key_bytes, sign, DeviceSigningKey};
use harmony_protocol::{decode, encode, Change, Event, Frame, SdpKind, SignalPayload};
use harmony_server::{db::Db, AppState};
use sqlx::sqlite::SqliteConnectOptions;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async, tungstenite::Message as WsMessage, MaybeTlsStream, WebSocketStream,
};

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A connected, authenticated test client.
struct Client {
    sink: futures_util::stream::SplitSink<WsStream, WsMessage>,
    stream: futures_util::stream::SplitStream<WsStream>,
    user_id: u64,
    #[allow(dead_code)]
    signing_key: DeviceSigningKey,
}

impl Client {
    /// Connect, complete the challenge-response handshake, and return the client.
    async fn connect(addr: SocketAddr) -> Client {
        let (ws, _) = connect_async(format!("ws://{addr}"))
            .await
            .expect("connect");
        let (mut sink, mut stream) = ws.split();

        // server -> Challenge
        let nonce = match next_frame(&mut stream).await {
            Frame::Challenge { nonce } => nonce,
            other => panic!("expected Challenge, got {other:?}"),
        };

        // client -> Auth (signed with the device key), server -> AuthOk
        let signing_key = generate_signing_key();
        let public_key = public_key_bytes(&signing_key);
        let signature = sign(&signing_key, &nonce);
        sink.send(WsMessage::Binary(
            encode(&Frame::Auth {
                public_key,
                signature,
            })
            .into(),
        ))
        .await
        .expect("send auth");

        let user_id = match next_frame(&mut stream).await {
            Frame::AuthOk { user_id, .. } => user_id,
            other => panic!("expected AuthOk, got {other:?}"),
        };

        Client {
            sink,
            stream,
            user_id,
            signing_key,
        }
    }

    /// Read the next frame, skipping ping/pong/text.
    async fn recv(&mut self) -> Frame {
        next_frame(&mut self.stream).await
    }

    /// Read frames until one matches `pred`.
    async fn recv_until(&mut self, pred: impl Fn(&Frame) -> bool) -> Frame {
        loop {
            let frame = self.recv().await;
            if pred(&frame) {
                return frame;
            }
        }
    }

    async fn send(&mut self, frame: &Frame) {
        self.sink
            .send(WsMessage::Binary(encode(frame).into()))
            .await
            .expect("send frame");
    }
}

/// Read the next binary frame and decode it, skipping ping/pong/text.
async fn next_frame(stream: &mut futures_util::stream::SplitStream<WsStream>) -> Frame {
    loop {
        match stream.next().await {
            Some(Ok(WsMessage::Binary(bytes))) => return decode(&bytes).expect("decode frame"),
            Some(Ok(_)) => continue,
            Some(Err(e)) => panic!("websocket error: {e}"),
            None => panic!("connection closed unexpectedly"),
        }
    }
}

/// Spin up a fresh server (temp DB + one seeded text channel) on an ephemeral
/// port. Returns the tempdir — bind it for the test's lifetime so the DB file
/// stays alive — plus the server address and the channel id.
async fn spawn_server() -> (tempfile::TempDir, SocketAddr, u64) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await
    .expect("connect db");
    let channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(db, 256);
    tokio::spawn(harmony_server::serve(listener, state));

    (tmp, addr, channel_id)
}

#[tokio::test]
async fn two_devices_exchange_messages_with_ordering_history_and_read_state() {
    // Fresh temp DB + a seeded text channel.
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await
    .expect("connect db");
    let channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    // Start the server on an ephemeral port.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(db.clone(), 256);
    tokio::spawn(harmony_server::serve(listener, state));

    // Two devices register and authenticate as distinct users.
    let mut a = Client::connect(addr).await;
    let mut b = Client::connect(addr).await;
    assert_ne!(a.user_id, b.user_id, "each device is its own user in M1");

    // A sends the first message; it is assigned seq 1 and acked.
    a.send(&Frame::Send {
        request_id: 1,
        channel_id,
        content: "hello from A".into(),
    })
    .await;
    let (msg1_id, pos1, rev1) = match a
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 1, .. }))
        .await
    {
        Frame::SendOk {
            message_id,
            position_seq,
            revision_seq,
            ..
        } => (message_id, position_seq, revision_seq),
        _ => unreachable!(),
    };
    assert_eq!((pos1, rev1), (1, 1), "first message gets seq 1");

    // B receives it live as a NewMessage event.
    let b_got = match b
        .recv_until(|f| matches!(f, Frame::Event(Event::NewMessage(_))))
        .await
    {
        Frame::Event(Event::NewMessage(m)) => *m,
        _ => unreachable!(),
    };
    assert_eq!(b_got.id, msg1_id);
    assert_eq!(b_got.content, "hello from A");
    assert_eq!(b_got.author, a.user_id);

    // A sends a second message; seqs advance (ordering).
    a.send(&Frame::Send {
        request_id: 2,
        channel_id,
        content: "hello from A again".into(),
    })
    .await;
    let (msg2_id, pos2, rev2) = match a
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 2, .. }))
        .await
    {
        Frame::SendOk {
            message_id,
            position_seq,
            revision_seq,
            ..
        } => (message_id, position_seq, revision_seq),
        _ => unreachable!(),
    };
    assert_eq!((pos2, rev2), (2, 2), "second message gets seq 2");
    assert_ne!(msg2_id, msg1_id, "each message gets a distinct id");

    // A late-joining client C pages history and sees both, in order.
    let mut c = Client::connect(addr).await;
    c.send(&Frame::History {
        request_id: 10,
        channel_id,
        before_position: 0,
        limit: 10,
    })
    .await;
    let history = match c
        .recv_until(|f| matches!(f, Frame::HistoryOk { request_id: 10, .. }))
        .await
    {
        Frame::HistoryOk { messages, .. } => messages,
        _ => unreachable!(),
    };
    let history: Vec<(&str, u64)> = history
        .iter()
        .map(|m| (m.content.as_str(), m.position_seq))
        .collect();
    assert_eq!(
        history,
        vec![("hello from A", 1), ("hello from A again", 2)],
        "history is ordered by position_seq"
    );

    // C gap-fills from the beginning and catches up on both messages.
    c.send(&Frame::GapFill {
        request_id: 11,
        channel_id,
        after_revision: 0,
    })
    .await;
    let (changes, latest_revision) = match c
        .recv_until(|f| matches!(f, Frame::GapFillOk { request_id: 11, .. }))
        .await
    {
        Frame::GapFillOk {
            changes,
            latest_revision,
            ..
        } => (changes, latest_revision),
        _ => unreachable!(),
    };
    assert_eq!(latest_revision, 2, "latest revision reflects both messages");
    assert_eq!(changes.len(), 2);
    assert!(
        changes.iter().all(|c| matches!(c, Change::Upserted(_))),
        "both messages come back as upserts"
    );

    // B reports reading up to the latest message; the server stores it.
    b.send(&Frame::ReportRead {
        request_id: 12,
        channel_id,
        position_seq: pos2,
    })
    .await;
    match b
        .recv_until(|f| matches!(f, Frame::Ack { request_id: 12 }))
        .await
    {
        Frame::Ack { .. } => {}
        _ => unreachable!(),
    }
    assert_eq!(
        db.get_last_read(b.user_id, channel_id)
            .await
            .expect("get last read"),
        Some(pos2),
        "last-read is stored per user per channel"
    );

    // A has not read anything, so it has no last-read row.
    assert_eq!(
        db.get_last_read(a.user_id, channel_id)
            .await
            .expect("get last read"),
        None
    );
}

#[tokio::test]
async fn signaling_is_relayed_between_peers_with_server_stamped_sender() {
    let (_tmp, addr, channel_id) = spawn_server().await;
    let mut a = Client::connect(addr).await;
    let mut b = Client::connect(addr).await;

    // A -> B: an offer. The server relays it to B, stamping A's id as `from`.
    let offer = SignalPayload::Sdp {
        kind: SdpKind::Offer,
        sdp: "v=0\r\no=offer\r\n".to_owned(),
    };
    a.send(&Frame::Signal {
        channel_id,
        target: b.user_id,
        payload: offer.clone(),
    })
    .await;
    match b
        .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
        .await
    {
        Frame::SignalFrom {
            from,
            channel_id: cid,
            payload,
        } => {
            assert_eq!(from, a.user_id, "server stamps the sender's id");
            assert_eq!(cid, channel_id);
            assert_eq!(payload, offer);
        }
        _ => unreachable!(),
    }

    // B -> A: an answer, relayed the same way in the other direction.
    let answer = SignalPayload::Sdp {
        kind: SdpKind::Answer,
        sdp: "v=0\r\no=answer\r\n".to_owned(),
    };
    b.send(&Frame::Signal {
        channel_id,
        target: a.user_id,
        payload: answer.clone(),
    })
    .await;
    match a
        .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
        .await
    {
        Frame::SignalFrom { from, payload, .. } => {
            assert_eq!(from, b.user_id);
            assert_eq!(payload, answer);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn signal_reaches_only_the_target_and_tolerates_a_missing_peer() {
    let (_tmp, addr, channel_id) = spawn_server().await;
    let mut a = Client::connect(addr).await;
    let mut b = Client::connect(addr).await;
    let mut c = Client::connect(addr).await;

    // A signals a user with no live connection. The signal is dropped and the
    // server keeps serving — the relay below still working proves that.
    let absent_user = 999_999;
    a.send(&Frame::Signal {
        channel_id,
        target: absent_user,
        payload: SignalPayload::Sdp {
            kind: SdpKind::Offer,
            sdp: "v=0\r\n".to_owned(),
        },
    })
    .await;

    // A signals B only. B receives it; C — connected, but not the target —
    // must not, because signaling is targeted rather than broadcast.
    a.send(&Frame::Signal {
        channel_id,
        target: b.user_id,
        payload: SignalPayload::Sdp {
            kind: SdpKind::Offer,
            sdp: "v=0\r\no=targeted\r\n".to_owned(),
        },
    })
    .await;
    match b
        .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
        .await
    {
        Frame::SignalFrom { from, payload, .. } => {
            assert_eq!(from, a.user_id);
            assert!(matches!(payload, SignalPayload::Sdp { .. }));
        }
        _ => unreachable!(),
    }

    // C receives nothing. Delivery to B is already synchronized above, so a
    // broadcast would have reached C by now; a short grace period confirms it
    // did not.
    let c_received = timeout(Duration::from_millis(300), c.recv()).await;
    assert!(
        c_received.is_err(),
        "signaling was broadcast to a non-target peer"
    );
}

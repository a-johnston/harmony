//! End-to-end M1 acceptance test: two devices exchange messages over WebSocket,
//! and ordering, history, gap-fill, and read-state are verified.

use std::time::Duration;

use harmony_protocol::{Change, Event, Frame, SdpKind, SignalPayload, PROTOCOL_VERSION};
use harmony_server::{db::Db, AppState};
use harmony_testing::ws::TestClient;
use sqlx::sqlite::SqliteConnectOptions;
use tokio::net::TcpListener;
use tokio::time::timeout;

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
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    assert_ne!(a.user_id, b.user_id, "each device is its own user in M1");

    // A sends the first message; it is assigned seq 1 and acked.
    a.send(&Frame::Send {
        request_id: 1,
        channel_id,
        content: "hello from A".into(),
    })
    .await
    .expect("send");
    let (msg1_id, pos1, rev1) = match a
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 1, .. }))
        .await
        .expect("recv SendOk")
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
        .expect("recv NewMessage")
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
    .await
    .expect("send");
    let (msg2_id, pos2, rev2) = match a
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 2, .. }))
        .await
        .expect("recv SendOk")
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
    let mut c = TestClient::connect(addr).await.expect("connect C");
    c.send(&Frame::History {
        request_id: 10,
        channel_id,
        before_position: 0,
        limit: 10,
    })
    .await
    .expect("send");
    let history = match c
        .recv_until(|f| matches!(f, Frame::HistoryOk { request_id: 10, .. }))
        .await
        .expect("recv HistoryOk")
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
    .await
    .expect("send");
    let (changes, latest_revision) = match c
        .recv_until(|f| matches!(f, Frame::GapFillOk { request_id: 11, .. }))
        .await
        .expect("recv GapFillOk")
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
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::Ack { request_id: 12 }))
        .await
        .expect("recv Ack")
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

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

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
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
        .await
        .expect("recv SignalFrom")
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
    .await
    .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
        .await
        .expect("recv SignalFrom")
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

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let mut c = TestClient::connect(addr).await.expect("connect C");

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
    .await
    .expect("send");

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
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::SignalFrom { .. }))
        .await
        .expect("recv SignalFrom")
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

#[tokio::test]
async fn a_failed_rpc_is_rejected_and_the_connection_survives() {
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

    let mut c = TestClient::connect(addr).await.expect("connect");

    // Send to a channel that does not exist. The true-state contract says the
    // server rejects with an Error correlated by the request id instead of
    // dropping the connection, so the client can revert its pending message.
    c.send(&Frame::Send {
        request_id: 1,
        channel_id: 999_999,
        content: "into the void".into(),
    })
    .await
    .expect("send");
    match c
        .recv_until(|f| {
            matches!(
                f,
                Frame::Error {
                    request_id: Some(1),
                    ..
                }
            )
        })
        .await
        .expect("recv Error")
    {
        Frame::Error { message, .. } => {
            assert!(!message.is_empty(), "the reject should carry a reason");
        }
        _ => unreachable!(),
    }

    // The connection is still usable: a valid send on the real channel is acked,
    // proving the reject did not tear the socket down.
    c.send(&Frame::Send {
        request_id: 2,
        channel_id,
        content: "still here".into(),
    })
    .await
    .expect("send");
    match c
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 2, .. }))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { position_seq, .. } => assert_eq!(position_seq, 1),
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn a_mismatched_protocol_version_is_rejected_at_the_handshake() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await
    .expect("connect db");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(db, 256);
    tokio::spawn(harmony_server::serve(listener, state));

    // Sanity: the current version connects, so a rejection below is the version
    // mismatch and not a dead server.
    let _ok = TestClient::connect(addr)
        .await
        .expect("current version connects");

    // A client declaring a different wire version is rejected during the handshake.
    let wrong = TestClient::connect_with_version(addr, PROTOCOL_VERSION + 1).await;
    assert!(
        wrong.is_err(),
        "a mismatched protocol version must be rejected"
    );
}

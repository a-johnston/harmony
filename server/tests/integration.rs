//! End-to-end M1 acceptance test: two devices exchange messages over WebSocket,
//! and ordering, history, gap-fill, and read-state are verified.

use std::time::Duration;

use harmony_protocol::{
    Change, ChannelKind, Event, Frame, SdpKind, SignalPayload, PROTOCOL_VERSION,
};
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

#[tokio::test]
async fn voice_members_join_leave_and_members_query() {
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
        .create_channel("voice", "standup")
        .await
        .expect("create channel");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(db, 256);
    tokio::spawn(harmony_server::serve(listener, state));

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A joins. True state: the membership broadcast — not a response — confirms
    // the join, so A is confirmed by seeing its own VoiceMemberJoined.
    a.send(&Frame::VoiceJoin {
        request_id: 1,
        channel_id,
    })
    .await
    .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberJoined { .. })))
        .await
        .expect("recv join")
    {
        Frame::Event(Event::VoiceMemberJoined {
            user_id,
            channel_id: cid,
        }) => {
            assert_eq!(user_id, a.user_id);
            assert_eq!(cid, channel_id);
        }
        _ => unreachable!(),
    }

    // B observes A's join too.
    match b
        .recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberJoined { .. })))
        .await
        .expect("recv join")
    {
        Frame::Event(Event::VoiceMemberJoined { user_id, .. }) => {
            assert_eq!(user_id, a.user_id);
        }
        _ => unreachable!(),
    }

    // B joins; A observes it.
    b.send(&Frame::VoiceJoin {
        request_id: 2,
        channel_id,
    })
    .await
    .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberJoined { .. })))
        .await
        .expect("recv join")
    {
        Frame::Event(Event::VoiceMemberJoined { user_id, .. }) => {
            assert_eq!(user_id, b.user_id);
        }
        _ => unreachable!(),
    }

    // A queries the members: both are present.
    a.send(&Frame::VoiceMembers {
        request_id: 3,
        channel_id,
    })
    .await
    .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::VoiceMembersOk { request_id: 3, .. }))
        .await
        .expect("recv members")
    {
        Frame::VoiceMembersOk { members, .. } => {
            let mut expected = vec![a.user_id, b.user_id];
            expected.sort_unstable();
            let mut got = members;
            got.sort_unstable();
            assert_eq!(got, expected, "both members are listed");
        }
        _ => unreachable!(),
    }

    // B leaves; A observes the leave.
    b.send(&Frame::VoiceLeave {
        request_id: 4,
        channel_id,
    })
    .await
    .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberLeft { .. })))
        .await
        .expect("recv leave")
    {
        Frame::Event(Event::VoiceMemberLeft { user_id, .. }) => {
            assert_eq!(user_id, b.user_id);
        }
        _ => unreachable!(),
    }

    // After the leave, only A remains.
    a.send(&Frame::VoiceMembers {
        request_id: 5,
        channel_id,
    })
    .await
    .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::VoiceMembersOk { request_id: 5, .. }))
        .await
        .expect("recv members")
    {
        Frame::VoiceMembersOk { members, .. } => {
            assert_eq!(members, vec![a.user_id], "only A remains");
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn a_voice_member_is_removed_when_their_connection_drops() {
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
        .create_channel("voice", "standup")
        .await
        .expect("create channel");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(db, 256);
    tokio::spawn(harmony_server::serve(listener, state));

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let b_id = b.user_id;

    // Both join. A consumes the two join broadcasts — in either order, since
    // the server's two connection tasks race — so the server has definitely
    // recorded B before B disconnects.
    a.send(&Frame::VoiceJoin {
        request_id: 1,
        channel_id,
    })
    .await
    .expect("send");
    b.send(&Frame::VoiceJoin {
        request_id: 2,
        channel_id,
    })
    .await
    .expect("send");
    let mut joined = Vec::new();
    for _ in 0..2 {
        match a
            .recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberJoined { .. })))
            .await
            .expect("recv join")
        {
            Frame::Event(Event::VoiceMemberJoined { user_id, .. }) => joined.push(user_id),
            _ => unreachable!(),
        }
    }
    joined.sort_unstable();
    let mut expected = vec![a.user_id, b_id];
    expected.sort_unstable();
    assert_eq!(joined, expected, "A observed both joins");

    // B's connection drops. The server must remove B from the voice channel and
    // tell A, so no ghost member remains. Bounded so a missed detection fails
    // loudly instead of hanging the suite.
    drop(b);
    let result = timeout(
        Duration::from_secs(5),
        a.recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberLeft { .. }))),
    )
    .await;
    match result {
        Ok(Ok(Frame::Event(Event::VoiceMemberLeft { user_id, .. }))) => {
            assert_eq!(user_id, b_id, "the removal is for B");
        }
        Ok(Ok(other)) => panic!("expected a voice leave, got {other:?}"),
        Ok(Err(e)) => panic!("recv failed: {e}"),
        Err(_) => panic!("server did not report B's removal within the timeout"),
    }
}

#[tokio::test]
async fn channel_rpcs_and_the_reconnect_summary_work_end_to_end() {
    // A fresh DB with no channels.
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await
    .expect("connect db");

    // Start the server on an ephemeral port.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(db.clone(), 256);
    tokio::spawn(harmony_server::serve(listener, state));

    // A fresh client: the summary it receives on connect is empty.
    let mut a = TestClient::connect(addr).await.expect("connect A");
    assert!(a.sync_summary.is_empty(), "a fresh server has no channels");

    // CreateChannel -> ChannelCreated, reported back to the requester.
    a.send(&Frame::CreateChannel {
        request_id: 1,
        kind: "text".into(),
        name: "general".into(),
    })
    .await
    .expect("send CreateChannel");
    let channel_id = match a
        .recv_until(|f| matches!(f, Frame::ChannelCreated { request_id: 1, .. }))
        .await
        .expect("recv ChannelCreated")
    {
        Frame::ChannelCreated { channel, .. } => channel.id,
        _ => unreachable!(),
    };

    // ListChannels -> ChannelsOk, including the new channel.
    a.send(&Frame::ListChannels { request_id: 2 })
        .await
        .expect("send ListChannels");
    match a
        .recv_until(|f| matches!(f, Frame::ChannelsOk { request_id: 2, .. }))
        .await
        .expect("recv ChannelsOk")
    {
        Frame::ChannelsOk { channels, .. } => {
            assert_eq!(channels.len(), 1, "only the channel just created");
            assert_eq!(channels[0].id, channel_id);
            assert_eq!(channels[0].name.as_deref(), Some("general"));
        }
        _ => unreachable!(),
    }

    // Send a message so the channel has a position to report.
    a.send(&Frame::Send {
        request_id: 3,
        channel_id,
        content: "hello".into(),
    })
    .await
    .expect("send");
    a.recv_until(|f| matches!(f, Frame::SendOk { request_id: 3, .. }))
        .await
        .expect("recv SendOk");

    // A device reconnecting gets a summary reflecting the channel: latest
    // position 1 (the one message), and no read recorded yet.
    let b = TestClient::connect(addr).await.expect("connect B");
    let summary = b
        .sync_summary
        .iter()
        .find(|s| s.channel_id == channel_id)
        .expect("the channel is in B's summary");
    assert_eq!(summary.latest_position, 1, "one message was sent");
    assert_eq!(summary.last_read, None, "B has not read this channel");
}

#[tokio::test]
async fn handles_are_set_broadcast_and_served_on_connect() {
    // Fresh temp DB.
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
    let state = AppState::new(db.clone(), 256);
    tokio::spawn(harmony_server::serve(listener, state));

    // B connects first; then A sets a handle and both see the broadcast.
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let mut a = TestClient::connect(addr).await.expect("connect A");

    a.send(&Frame::SetHandle {
        request_id: 1,
        handle: "alice".into(),
    })
    .await
    .expect("send SetHandle");

    // B sees the handle change over the event stream.
    match b
        .recv_until(|f| matches!(f, Frame::Event(Event::HandleChanged { .. })))
        .await
        .expect("recv HandleChanged")
    {
        Frame::Event(Event::HandleChanged { user_id, handle }) => {
            assert_eq!(user_id, a.user_id);
            assert_eq!(handle, "alice");
        }
        _ => unreachable!(),
    }
    // A is acked for the RPC (it also sees its own broadcast, in either order).
    match a
        .recv_until(|f| matches!(f, Frame::Ack { request_id: 1 }))
        .await
        .expect("recv Ack")
    {
        Frame::Ack { request_id: 1 } => {}
        _ => unreachable!(),
    }

    // A fresh connection gets the handle in its on-connect list.
    let c = TestClient::connect(addr).await.expect("connect C");
    assert!(
        c.handles
            .iter()
            .any(|h| h.user_id == a.user_id && h.handle == "alice"),
        "the handle list should include A's handle"
    );

    // Invalid handles are rejected and change nothing: blank, too long, and
    // control characters all fail, and a fresh connection still sees "alice".
    let long = "x".repeat(33);
    for bad in ["   ", long.as_str(), "con\trol"] {
        a.send(&Frame::SetHandle {
            request_id: 2,
            handle: bad.into(),
        })
        .await
        .expect("send invalid SetHandle");
        match a
            .recv_until(|f| {
                matches!(
                    f,
                    Frame::Error {
                        request_id: Some(2),
                        ..
                    }
                )
            })
            .await
            .expect("recv Error")
        {
            Frame::Error { message, .. } => assert!(message.contains("handle"), "{message}"),
            _ => unreachable!(),
        }
    }
    let d = TestClient::connect(addr).await.expect("connect D");
    assert!(
        d.handles
            .iter()
            .any(|h| h.user_id == a.user_id && h.handle == "alice"),
        "a rejected handle must not overwrite the stored one"
    );
}

#[tokio::test]
async fn listed_dm_channels_carry_their_peer() {
    // Fresh temp DB with one text channel.
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await
    .expect("connect db");
    db.create_channel("text", "general")
        .await
        .expect("create channel");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let state = AppState::new(db.clone(), 256);
    tokio::spawn(harmony_server::serve(listener, state));

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A opens a dm channel with B.
    a.send(&Frame::OpenDm {
        request_id: 1,
        peer: b.user_id,
    })
    .await
    .expect("send OpenDm");
    let channel_id = match a
        .recv_until(|f| matches!(f, Frame::DmChannel { request_id: 1, .. }))
        .await
        .expect("recv DmChannel")
    {
        Frame::DmChannel { channel_id, .. } => channel_id,
        _ => unreachable!(),
    };

    // Both sides list it with the *other* user as the peer; the text channel
    // carries no peer.
    let (a_id, b_id) = (a.user_id, b.user_id);
    for (client, peer) in [(&mut a, b_id), (&mut b, a_id)] {
        client
            .send(&Frame::ListChannels { request_id: 2 })
            .await
            .expect("send ListChannels");
        match client
            .recv_until(|f| matches!(f, Frame::ChannelsOk { request_id: 2, .. }))
            .await
            .expect("recv ChannelsOk")
        {
            Frame::ChannelsOk { channels, .. } => {
                let dm = channels
                    .iter()
                    .find(|c| c.id == channel_id)
                    .expect("the dm channel is listed");
                assert_eq!(dm.kind, ChannelKind::Dm);
                assert_eq!(dm.peer, Some(peer), "a dm channel names its peer");
                assert!(
                    channels
                        .iter()
                        .filter(|c| c.id != channel_id)
                        .all(|c| c.peer.is_none()),
                    "non-dm channels carry no peer"
                );
            }
            _ => unreachable!(),
        }
    }
}

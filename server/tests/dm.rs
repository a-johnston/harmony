//! M6 E2EE DM acceptance tests. Slice 2: the keyserver's DM key store —
//! publish (and rotate) a user's public DM key, and fetch it for sending.

use harmony_protocol::{Event, Frame};
use harmony_server::{db::Db, AppState};
use harmony_testing::ws::TestClient;
use sqlx::sqlite::SqliteConnectOptions;
use std::time::Duration;
use tokio::net::TcpListener;

/// A fresh temp DB and a server on an ephemeral port. The tempdir and the Db
/// handle are returned so both outlive the pool.
async fn spawn_server() -> (tempfile::TempDir, std::net::SocketAddr, Db) {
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
    (tmp, addr, db)
}

#[tokio::test]
async fn dm_key_publish_and_fetch_round_trip() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A publishes a DM key. To the server the key and signature are opaque
    // bytes — it stores them without verifying (a trusted keyserver).
    let public_key = vec![0xab; 1184];
    let signature = vec![0xcd; 2420];
    a.send(&Frame::PublishDmKey {
        request_id: 1,
        public_key: public_key.clone(),
        signature: signature.clone(),
    })
    .await
    .expect("send publish");
    match a
        .recv_until(|f| matches!(f, Frame::Ack { request_id } if *request_id == 1))
        .await
        .expect("recv Ack")
    {
        Frame::Ack { .. } => {}
        _ => unreachable!(),
    }

    // B fetches A's key and gets it back verbatim.
    b.send(&Frame::FetchDmKey {
        request_id: 2,
        user_id: a.user_id,
    })
    .await
    .expect("send fetch");
    match b
        .recv_until(|f| matches!(f, Frame::DmKeyReceived { .. }))
        .await
        .expect("recv DmKeyReceived")
    {
        Frame::DmKeyReceived {
            request_id,
            user_id,
            public_key: pk,
            signature: sig,
        } => {
            assert_eq!(request_id, 2);
            assert_eq!(user_id, a.user_id);
            assert_eq!(pk, public_key);
            assert_eq!(sig, signature);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn fetch_missing_dm_key_is_rejected() {
    let (_tmp, addr, _db) = spawn_server().await;
    let a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A has not published a DM key, so fetching it is rejected.
    b.send(&Frame::FetchDmKey {
        request_id: 1,
        user_id: a.user_id,
    })
    .await
    .expect("send fetch");
    match b
        .recv_until(|f| matches!(f, Frame::Error { request_id: Some(id), .. } if *id == 1))
        .await
        .expect("recv Error")
    {
        Frame::Error { message, .. } => {
            assert!(
                message.contains("no DM key"),
                "unexpected message: {message:?}"
            );
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn republishing_rotates_the_dm_key() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A publishes a key, then rotates to a new one.
    a.send(&Frame::PublishDmKey {
        request_id: 1,
        public_key: vec![1; 100],
        signature: vec![2; 100],
    })
    .await
    .expect("send publish 1");
    a.recv_until(|f| matches!(f, Frame::Ack { request_id } if *request_id == 1))
        .await
        .expect("recv published 1");
    a.send(&Frame::PublishDmKey {
        request_id: 2,
        public_key: vec![3; 100],
        signature: vec![4; 100],
    })
    .await
    .expect("send publish 2");
    a.recv_until(|f| matches!(f, Frame::Ack { request_id } if *request_id == 2))
        .await
        .expect("recv published 2");

    // B fetches and sees the rotated key, not the first one.
    b.send(&Frame::FetchDmKey {
        request_id: 3,
        user_id: a.user_id,
    })
    .await
    .expect("send fetch");
    match b
        .recv_until(|f| matches!(f, Frame::DmKeyReceived { .. }))
        .await
        .expect("recv DmKeyReceived")
    {
        Frame::DmKeyReceived {
            public_key,
            signature,
            ..
        } => {
            assert_eq!(public_key, vec![3; 100]);
            assert_eq!(signature, vec![4; 100]);
        }
        _ => unreachable!(),
    }
}

/// True if `channel_id` appears in the client's next `ChannelsOk`.
async fn channel_listed(client: &mut TestClient, want_id: u64, channel_id: u64) -> bool {
    client
        .send(&Frame::ListChannels {
            request_id: want_id,
        })
        .await
        .expect("send ListChannels");
    match client
        .recv_until(|f| matches!(f, Frame::ChannelsOk { request_id: rid, .. } if *rid == want_id))
        .await
        .expect("recv ChannelsOk")
    {
        Frame::ChannelsOk { channels, .. } => channels.iter().any(|ch| ch.id == channel_id),
        _ => unreachable!(),
    }
}

/// The `channel_id` the server returns for an `OpenDm` with `request_id`.
async fn open_dm(client: &mut TestClient, request_id: u64, peer: u64) -> u64 {
    client
        .send(&Frame::OpenDm { request_id, peer })
        .await
        .expect("send OpenDm");
    match client
        .recv_until(|f| matches!(f, Frame::DmChannel { request_id: rid, .. } if *rid == request_id))
        .await
        .expect("recv DmChannel")
    {
        Frame::DmChannel { channel_id, .. } => channel_id,
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn open_dm_is_find_or_create_per_pair() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let c = TestClient::connect(addr).await.expect("connect C");

    // Opening with B twice resolves to one channel, from both directions.
    let dm_ab = open_dm(&mut a, 1, b.user_id).await;
    assert_eq!(dm_ab, open_dm(&mut a, 2, b.user_id).await);
    assert_eq!(dm_ab, open_dm(&mut b, 3, a.user_id).await);

    // A different pair is a different channel.
    assert_ne!(dm_ab, open_dm(&mut a, 4, c.user_id).await);
}

#[tokio::test]
async fn dm_channel_visibility_is_participant_only() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let mut c = TestClient::connect(addr).await.expect("connect C");

    // A opens a DM with B; C is not involved.
    let dm_ab = open_dm(&mut a, 1, b.user_id).await;

    assert!(
        channel_listed(&mut a, 2, dm_ab).await,
        "participant A must see it"
    );
    assert!(
        channel_listed(&mut b, 3, dm_ab).await,
        "participant B must see it"
    );
    assert!(
        !channel_listed(&mut c, 4, dm_ab).await,
        "non-participant C must NOT see the dm channel"
    );
}

#[tokio::test]
async fn open_dm_with_self_is_rejected() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    a.send(&Frame::OpenDm {
        request_id: 1,
        peer: a.user_id,
    })
    .await
    .expect("send OpenDm");
    match a
        .recv_until(|f| matches!(f, Frame::Error { request_id: Some(id), .. } if *id == 1))
        .await
        .expect("recv Error")
    {
        Frame::Error { message, .. } => {
            assert!(
                message.contains("yourself"),
                "unexpected message: {message:?}"
            );
        }
        _ => unreachable!(),
    }
}

/// Expect a "not a member" rejection correlated with `request_id`.
async fn expect_dm_rejection(client: &mut TestClient, request_id: u64) {
    match client
        .recv_until(|f| matches!(f, Frame::Error { request_id: Some(id), .. } if *id == request_id))
        .await
        .expect("recv Error")
    {
        Frame::Error { message, .. } => {
            assert!(
                message.contains("not a member"),
                "unexpected message: {message:?}"
            );
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn dm_channel_access_is_participant_only() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let mut c = TestClient::connect(addr).await.expect("connect C");

    // A opens a DM with B; C is not a participant.
    let dm_ab = open_dm(&mut a, 1, b.user_id).await;

    // C is refused on the write and read paths.
    c.send(&Frame::Send {
        request_id: 2,
        channel_id: dm_ab,
        content: "intruder".into(),
    })
    .await
    .expect("send");
    expect_dm_rejection(&mut c, 2).await;
    c.send(&Frame::History {
        request_id: 3,
        channel_id: dm_ab,
        before_position: 0,
        limit: 50,
    })
    .await
    .expect("send history");
    expect_dm_rejection(&mut c, 3).await;
    c.send(&Frame::GapFill {
        request_id: 4,
        channel_id: dm_ab,
        after_revision: 0,
    })
    .await
    .expect("send gapfill");
    expect_dm_rejection(&mut c, 4).await;

    // A participant can send.
    b.send(&Frame::Send {
        request_id: 5,
        channel_id: dm_ab,
        content: "hello".into(),
    })
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::SendOk { request_id, .. } if *request_id == 5))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { .. } => {}
        _ => unreachable!(),
    }
}

/// Participant-only dm *delivery*: a dm message event reaches its two
/// participants (plus the sender's echo) and nobody else. The global event
/// broadcast would otherwise leak dm metadata — channel, author, seqs, time —
/// to every subscriber, so dm events are routed to the pair instead.
#[tokio::test]
async fn dm_message_event_reaches_only_its_participants() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let mut c = TestClient::connect(addr).await.expect("connect C");

    // A opens a dm with B; C is not involved.
    let dm_ab = open_dm(&mut a, 1, b.user_id).await;

    // A sends a dm message.
    a.send(&Frame::Send {
        request_id: 2,
        channel_id: dm_ab,
        content: "hello b".into(),
    })
    .await
    .expect("send");

    // B (the recipient) gets the message event, carrying the dm's metadata.
    match b
        .recv_until(|f| matches!(f, Frame::Event(Event::NewMessage(_))))
        .await
        .expect("recipient B must receive the dm message")
    {
        Frame::Event(Event::NewMessage(m)) => {
            assert_eq!(m.channel_id, dm_ab);
            assert_eq!(m.author, a.user_id);
        }
        _ => unreachable!(),
    }

    // A (the sender) gets its own echo too (the client dedupes by id).
    match a
        .recv_until(|f| matches!(f, Frame::Event(Event::NewMessage(_))))
        .await
        .expect("sender A must receive its own echo")
    {
        Frame::Event(Event::NewMessage(m)) => assert_eq!(m.channel_id, dm_ab),
        _ => unreachable!(),
    }

    // C (a non-participant) must NOT receive the dm message: targeted delivery
    // keeps dm metadata away from everyone else. C is otherwise idle (its
    // handshake frames were consumed at connect), so any frame here is a leak.
    let c_frame = tokio::time::timeout(Duration::from_millis(500), c.recv()).await;
    assert!(
        c_frame.is_err(),
        "non-participant C must not receive dm events, got {c_frame:?}"
    );
}

/// Live dm discovery: when one side opens a dm channel, the peer is notified
/// (targeted) so the channel surfaces without a refresh. The opener gets the
/// DmChannel response instead; a non-participant is not told at all.
#[tokio::test]
async fn open_dm_notifies_the_peer_live() {
    let (_tmp, addr, _db) = spawn_server().await;
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");
    let mut c = TestClient::connect(addr).await.expect("connect C");

    // A opens a dm with B.
    let dm_ab = open_dm(&mut a, 1, b.user_id).await;

    // B is notified of the channel, with A as the peer.
    match b
        .recv_until(|f| matches!(f, Frame::Event(Event::DmChannelOpened { .. })))
        .await
        .expect("peer B must be notified of the dm channel")
    {
        Frame::Event(Event::DmChannelOpened { channel_id, peer }) => {
            assert_eq!(channel_id, dm_ab);
            assert_eq!(peer, a.user_id);
        }
        _ => unreachable!(),
    }

    // C (a non-participant) is not told: targeted delivery only.
    let c_frame = tokio::time::timeout(Duration::from_millis(500), c.recv()).await;
    assert!(
        c_frame.is_err(),
        "non-participant C must not learn of the dm channel, got {c_frame:?}"
    );
}

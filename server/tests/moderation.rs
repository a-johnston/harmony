//! M5 moderation acceptance tests: message deletion, kick/ban/mute, the audit
//! log / moderation view, and send rate limiting.

use std::time::Duration;

use harmony_crypto::{generate_signing_key, public_key_bytes};
use harmony_protocol::{Change, Event, Frame, IdentityEvent, SdpKind, SignalPayload};
use harmony_server::{db::Db, AppState};
use harmony_testing::ws::TestClient;
use sqlx::sqlite::SqliteConnectOptions;
use tokio::net::TcpListener;
use tokio::time::timeout;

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

/// Expect a correlated error whose message contains `needle`.
macro_rules! expect_error {
    ($client:expr, $request_id:expr, $needle:expr) => {
        match $client
            .recv_until(|f| {
                matches!(
                    f,
                    Frame::Error {
                        request_id: Some(id),
                        ..
                    } if *id == $request_id
                )
            })
            .await
            .expect("recv Error")
        {
            Frame::Error { message, .. } => {
                assert!(
                    message.contains($needle),
                    "expected a message containing {:?}, got: {message:?}",
                    $needle
                );
            }
            _ => unreachable!(),
        }
    };
}

/// Expect an ack for `request_id`.
macro_rules! expect_ack {
    ($client:expr, $request_id:expr) => {
        match $client
            .recv_until(|f| matches!(f, Frame::Ack { request_id } if *request_id == $request_id))
            .await
            .expect("recv Ack")
        {
            Frame::Ack { .. } => {}
            _ => unreachable!(),
        }
    };
}

#[tokio::test]
async fn message_deletion_tombstones_and_gapfill_replays_it() {
    let (_tmp, addr, db) = spawn_server().await;
    let channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A sends a message; B observes it.
    a.send(&Frame::Send {
        request_id: 1,
        channel_id,
        content: "hello".into(),
    })
    .await
    .expect("send");
    let message_id = match a
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 1, .. }))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    b.recv_until(|f| matches!(f, Frame::Event(Event::NewMessage(_))))
        .await
        .expect("recv NewMessage");

    // B cannot delete A's message.
    b.send(&Frame::DeleteMessage {
        request_id: 2,
        message_id,
    })
    .await
    .expect("send");
    expect_error!(b, 2, "permission");

    // A deletes their own.
    a.send(&Frame::DeleteMessage {
        request_id: 3,
        message_id,
    })
    .await
    .expect("send");
    expect_ack!(a, 3);

    // B sees the tombstone live ...
    match b
        .recv_until(|f| matches!(f, Frame::Event(Event::Deleted { .. })))
        .await
        .expect("recv Deleted")
    {
        Frame::Event(Event::Deleted {
            message_id: mid, ..
        }) => assert_eq!(mid, message_id),
        _ => unreachable!(),
    }

    // ... and history no longer carries it.
    b.send(&Frame::History {
        request_id: 4,
        channel_id,
        before_position: 0,
        limit: 10,
    })
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::HistoryOk { request_id: 4, .. }))
        .await
        .expect("recv HistoryOk")
    {
        Frame::HistoryOk { messages, .. } => assert!(messages.is_empty()),
        _ => unreachable!(),
    }

    // Gap-fill from the beginning replays the deletion.
    b.send(&Frame::GapFill {
        request_id: 5,
        channel_id,
        after_revision: 0,
    })
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::GapFillOk { request_id: 5, .. }))
        .await
        .expect("recv GapFillOk")
    {
        Frame::GapFillOk {
            changes,
            latest_revision,
            ..
        } => {
            assert!(matches!(
                changes.as_slice(),
                [Change::Deleted { message_id: mid, .. }] if *mid == message_id
            ));
            assert_eq!(latest_revision, 2, "the delete bumped the channel revision");
        }
        _ => unreachable!(),
    }

    // Deleting twice is refused.
    a.send(&Frame::DeleteMessage {
        request_id: 6,
        message_id,
    })
    .await
    .expect("send");
    expect_error!(a, 6, "not found");

    // B sends another message; the admin deletes it (MODERATE covers others').
    b.send(&Frame::Send {
        request_id: 7,
        channel_id,
        content: "mine".into(),
    })
    .await
    .expect("send");
    let msg2 = match b
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 7, .. }))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { message_id, .. } => message_id,
        _ => unreachable!(),
    };
    a.send(&Frame::DeleteMessage {
        request_id: 8,
        message_id: msg2,
    })
    .await
    .expect("send");
    expect_ack!(a, 8);
}

#[tokio::test]
async fn kick_disconnects_and_ban_blocks_reconnection() {
    let (_tmp, addr, _db) = spawn_server().await;

    let mut a = TestClient::connect(addr).await.expect("connect A");
    // B connects with a retained identity, so the test can reconnect as the
    // same user after the kick and the ban.
    let b_key = generate_signing_key();
    let b_chain = vec![IdentityEvent::Genesis {
        device_key: public_key_bytes(&b_key),
        transfer_commitment: vec![0; 32],
    }];
    let mut b = TestClient::connect_with_identity(addr, b_key.clone(), b_chain.clone())
        .await
        .expect("connect B");
    let b_id = b.user_id;

    // A member cannot kick.
    b.send(&Frame::KickUser {
        request_id: 1,
        user_id: a.user_id,
    })
    .await
    .expect("send");
    expect_error!(b, 1, "permission");

    // The admin kicks B: B gets the reason, then the socket closes.
    a.send(&Frame::KickUser {
        request_id: 2,
        user_id: b_id,
    })
    .await
    .expect("send");
    expect_ack!(a, 2);
    match timeout(Duration::from_secs(5), b.recv()).await {
        Ok(Ok(Frame::Error {
            request_id: None,
            message,
        })) => {
            assert!(message.contains("kicked"), "got: {message}");
        }
        other => panic!("expected the kick frame, got {other:?}"),
    }

    // A kick is not a ban: B reconnects as the same user.
    let b2 = TestClient::connect_with_identity(addr, b_key.clone(), b_chain.clone())
        .await
        .expect("reconnect after kick");
    assert_eq!(b2.user_id, b_id);

    // The admin bans B: reconnection is refused at the handshake.
    a.send(&Frame::BanUser {
        request_id: 3,
        user_id: b_id,
        reason: "spam".into(),
    })
    .await
    .expect("send");
    expect_ack!(a, 3);
    drop(b2);
    let banned = TestClient::connect_with_identity(addr, b_key.clone(), b_chain.clone()).await;
    assert!(
        banned.is_err(),
        "a banned user must be refused at the handshake"
    );

    // The ban is visible to the admin and lifts cleanly.
    a.send(&Frame::ListBans { request_id: 4 })
        .await
        .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::BansOk { request_id: 4, .. }))
        .await
        .expect("recv BansOk")
    {
        Frame::BansOk { bans, .. } => {
            assert_eq!(bans.len(), 1);
            assert_eq!(bans[0].user_id, b_id);
            assert_eq!(bans[0].reason, "spam");
        }
        _ => unreachable!(),
    }
    a.send(&Frame::UnbanUser {
        request_id: 5,
        user_id: b_id,
    })
    .await
    .expect("send");
    expect_ack!(a, 5);
    let b3 = TestClient::connect_with_identity(addr, b_key, b_chain)
        .await
        .expect("reconnect after unban");
    assert_eq!(b3.user_id, b_id);
}

#[tokio::test]
async fn mute_blocks_sending_and_unmute_restores_it() {
    let (_tmp, addr, db) = spawn_server().await;
    let channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A member cannot mute.
    b.send(&Frame::MuteUser {
        request_id: 1,
        user_id: a.user_id,
        duration_ms: None,
    })
    .await
    .expect("send");
    expect_error!(b, 1, "permission");

    // The admin mutes B: sends are refused ...
    a.send(&Frame::MuteUser {
        request_id: 2,
        user_id: b.user_id,
        duration_ms: Some(60_000),
    })
    .await
    .expect("send");
    expect_ack!(a, 2);
    b.send(&Frame::Send {
        request_id: 3,
        channel_id,
        content: "hello".into(),
    })
    .await
    .expect("send");
    expect_error!(b, 3, "muted");

    // ... on the same connection — the mute is checked per frame, so lifting
    // it takes effect at once.
    a.send(&Frame::UnmuteUser {
        request_id: 4,
        user_id: b.user_id,
    })
    .await
    .expect("send");
    expect_ack!(a, 4);
    b.send(&Frame::Send {
        request_id: 5,
        channel_id,
        content: "back".into(),
    })
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 5, .. }))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { .. } => {}
        _ => unreachable!(),
    }

    // A zero-duration mute is already expired.
    a.send(&Frame::MuteUser {
        request_id: 6,
        user_id: b.user_id,
        duration_ms: Some(0),
    })
    .await
    .expect("send");
    expect_ack!(a, 6);
    b.send(&Frame::Send {
        request_id: 7,
        channel_id,
        content: "still here".into(),
    })
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 7, .. }))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { .. } => {}
        _ => unreachable!(),
    }

    // Unmuting a user who was never muted is refused.
    let c = TestClient::connect(addr).await.expect("connect C");
    a.send(&Frame::UnmuteUser {
        request_id: 8,
        user_id: c.user_id,
    })
    .await
    .expect("send");
    expect_error!(a, 8, "not muted");
}

#[tokio::test]
async fn the_audit_log_records_actions_and_the_moderation_view_reads_it() {
    let (_tmp, addr, db) = spawn_server().await;
    let channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let mut a = TestClient::connect(addr).await.expect("connect A");
    let mut b = TestClient::connect(addr).await.expect("connect B");

    // A performs notable actions: send, create channel, create invite.
    a.send(&Frame::Send {
        request_id: 1,
        channel_id,
        content: "hello".into(),
    })
    .await
    .expect("send");
    a.recv_until(|f| matches!(f, Frame::SendOk { request_id: 1, .. }))
        .await
        .expect("recv SendOk");
    a.send(&Frame::CreateChannel {
        request_id: 2,
        kind: "text".into(),
        name: "dev".into(),
    })
    .await
    .expect("send");
    a.recv_until(|f| matches!(f, Frame::ChannelCreated { request_id: 2, .. }))
        .await
        .expect("recv ChannelCreated");
    a.send(&Frame::CreateInvite {
        request_id: 3,
        max_uses: None,
        ttl_ms: None,
    })
    .await
    .expect("send");
    a.recv_until(|f| matches!(f, Frame::InviteCreated { request_id: 3, .. }))
        .await
        .expect("recv InviteCreated");

    // B reports A.
    b.send(&Frame::ReportUser {
        request_id: 4,
        user_id: a.user_id,
        reason: "noise".into(),
    })
    .await
    .expect("send");
    expect_ack!(b, 4);

    // A member cannot read the audit log.
    b.send(&Frame::ListAuditEvents {
        request_id: 5,
        before_id: 0,
        limit: 50,
    })
    .await
    .expect("send");
    expect_error!(b, 5, "permission");

    // The admin reads it: the actions above are in the log.
    a.send(&Frame::ListAuditEvents {
        request_id: 6,
        before_id: 0,
        limit: 50,
    })
    .await
    .expect("send");
    let events = match a
        .recv_until(|f| matches!(f, Frame::AuditEventsOk { request_id: 6, .. }))
        .await
        .expect("recv AuditEventsOk")
    {
        Frame::AuditEventsOk { events, .. } => events,
        _ => unreachable!(),
    };
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert!(kinds.contains(&"message.sent"), "got: {kinds:?}");
    assert!(kinds.contains(&"channel.created"), "got: {kinds:?}");
    assert!(kinds.contains(&"invite.created"), "got: {kinds:?}");
    assert!(kinds.contains(&"user.reported"), "got: {kinds:?}");

    // The page is ordered by id ascending.
    let ids: Vec<u64> = events.iter().map(|e| e.id).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted, "the page is ordered by id ascending");

    // The report carries the reason and the reported user.
    let report = events
        .iter()
        .find(|e| e.kind == "user.reported")
        .expect("report row");
    assert_eq!(report.detail, "noise");
    assert_eq!(report.target, Some(a.user_id));

    // Paging backwards from the oldest id yields nothing older.
    let first = events[0].id;
    a.send(&Frame::ListAuditEvents {
        request_id: 7,
        before_id: first,
        limit: 50,
    })
    .await
    .expect("send");
    match a
        .recv_until(|f| matches!(f, Frame::AuditEventsOk { request_id: 7, .. }))
        .await
        .expect("recv AuditEventsOk")
    {
        Frame::AuditEventsOk { events: older, .. } => assert!(older.is_empty()),
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn send_rate_limiting_throws_excess_messages() {
    let (_tmp, addr, db) = spawn_server().await;
    let channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let mut a = TestClient::connect(addr).await.expect("connect A");

    // Five sends fit in the window; the sixth is thrown.
    for i in 1..=5u64 {
        a.send(&Frame::Send {
            request_id: i,
            channel_id,
            content: format!("msg {i}"),
        })
        .await
        .expect("send");
        match a
            .recv_until(|f| matches!(f, Frame::SendOk { request_id, .. } if *request_id == i))
            .await
            .expect("recv SendOk")
        {
            Frame::SendOk { .. } => {}
            _ => unreachable!(),
        }
    }
    a.send(&Frame::Send {
        request_id: 6,
        channel_id,
        content: "one too many".into(),
    })
    .await
    .expect("send");
    expect_error!(a, 6, "too quickly");
}

/// M5 slice 4: voice participation is permission-gated. Joining requires
/// CONNECT (members have it via the seed), a muted user is silenced entirely,
/// signaling requires SPEAK, and role changes take effect on the next connect
/// (permissions load once per connection).
#[tokio::test]
async fn voice_gating_requires_connect_and_respects_mute() {
    let (_tmp, addr, _db) = spawn_server().await;

    let mut a = TestClient::connect(addr).await.expect("connect A");
    // B keeps a retained identity so we can reconnect as the same user.
    let b_key = generate_signing_key();
    let b_chain = vec![IdentityEvent::Genesis {
        device_key: public_key_bytes(&b_key),
        transfer_commitment: vec![0; 32],
    }];
    let mut b = TestClient::connect_with_identity(addr, b_key.clone(), b_chain.clone())
        .await
        .expect("connect B");

    // A member (CONNECT + SPEAK from the seed) can join.
    b.send(&Frame::VoiceJoin {
        request_id: 1,
        channel_id: 7,
    })
    .await
    .expect("send join");
    match b
        .recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberJoined { .. })))
        .await
        .expect("recv join event")
    {
        Frame::Event(Event::VoiceMemberJoined {
            user_id,
            channel_id,
        }) => {
            assert_eq!(user_id, b.user_id);
            assert_eq!(channel_id, 7);
        }
        _ => unreachable!(),
    }

    // A muted user is silenced: mute B, let them leave, refuse the rejoin.
    a.send(&Frame::MuteUser {
        request_id: 2,
        user_id: b.user_id,
        duration_ms: Some(60_000),
    })
    .await
    .expect("send mute");
    expect_ack!(a, 2);
    b.send(&Frame::VoiceLeave {
        request_id: 3,
        channel_id: 7,
    })
    .await
    .expect("send leave");
    b.recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberLeft { .. })))
        .await
        .expect("recv leave event");
    b.send(&Frame::VoiceJoin {
        request_id: 4,
        channel_id: 7,
    })
    .await
    .expect("send rejoin");
    expect_error!(b, 4, "muted");

    // Strip CONNECT: unmute (so the refusal is about permissions, not mute),
    // revoke the member role, then reconnect — permissions reload on connect.
    a.send(&Frame::ListRoles { request_id: 5 })
        .await
        .expect("send roles");
    let member_id = match a
        .recv_until(|f| matches!(f, Frame::RolesOk { .. }))
        .await
        .expect("recv roles")
    {
        Frame::RolesOk { roles, .. } => {
            roles
                .into_iter()
                .find(|r| r.name == "member")
                .expect("member role")
                .id
        }
        _ => unreachable!(),
    };
    a.send(&Frame::UnmuteUser {
        request_id: 6,
        user_id: b.user_id,
    })
    .await
    .expect("send unmute");
    expect_ack!(a, 6);
    a.send(&Frame::RevokeRole {
        request_id: 7,
        user_id: b.user_id,
        role_id: member_id,
    })
    .await
    .expect("send revoke");
    expect_ack!(a, 7);

    drop(b);
    let mut b2 = TestClient::connect_with_identity(addr, b_key.clone(), b_chain.clone())
        .await
        .expect("reconnect B");
    b2.send(&Frame::VoiceJoin {
        request_id: 8,
        channel_id: 7,
    })
    .await
    .expect("send join");
    expect_error!(b2, 8, "permission");

    // Signaling without SPEAK is dropped: the target never receives it.
    b2.send(&Frame::Signal {
        channel_id: 7,
        target: a.user_id,
        payload: SignalPayload::Sdp {
            kind: SdpKind::Offer,
            sdp: "v=0\r\n".into(),
        },
    })
    .await
    .expect("send signal");
    let got = timeout(
        Duration::from_millis(300),
        a.recv_until(|f| matches!(f, Frame::SignalFrom { .. })),
    )
    .await;
    assert!(
        got.is_err(),
        "a signal from a user without SPEAK must be dropped"
    );

    // Restoring the member role brings voice access back on the next connect.
    a.send(&Frame::GrantRole {
        request_id: 9,
        user_id: b2.user_id,
        role_id: member_id,
    })
    .await
    .expect("send grant");
    expect_ack!(a, 9);
    drop(b2);
    let mut b3 = TestClient::connect_with_identity(addr, b_key, b_chain)
        .await
        .expect("reconnect B again");
    b3.send(&Frame::VoiceJoin {
        request_id: 10,
        channel_id: 7,
    })
    .await
    .expect("send join");
    match b3
        .recv_until(|f| matches!(f, Frame::Event(Event::VoiceMemberJoined { .. })))
        .await
        .expect("recv join event")
    {
        Frame::Event(Event::VoiceMemberJoined { user_id, .. }) => {
            assert_eq!(user_id, b3.user_id);
        }
        _ => unreachable!(),
    }
}

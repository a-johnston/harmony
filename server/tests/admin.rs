//! M5 administration acceptance tests: role gating and the hierarchy, the
//! invite lifecycle, and the waiting room.

use harmony_crypto::{generate_signing_key, public_key_bytes};
use harmony_protocol::{Frame, IdentityEvent};
use harmony_server::{db::Db, AppState};
use harmony_testing::ws::TestClient;
use sqlx::sqlite::SqliteConnectOptions;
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
async fn role_management_enforces_the_hierarchy_and_takes_effect_on_reconnect() {
    let (_tmp, addr, db) = spawn_server().await;
    let channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    // A is the first user (the bootstrap admin). B connects with an identity
    // we keep, so the test can reconnect as the same user later.
    let mut a = TestClient::connect(addr).await.expect("connect A");
    let b_key = generate_signing_key();
    let b_chain = vec![IdentityEvent::Genesis {
        device_key: public_key_bytes(&b_key),
        transfer_commitment: vec![0; 32],
    }];
    let mut b = TestClient::connect_with_identity(addr, b_key.clone(), b_chain.clone())
        .await
        .expect("connect B");

    // The seeded roles are visible to any approved user, in position order.
    a.send(&Frame::ListRoles { request_id: 1 })
        .await
        .expect("send ListRoles");
    let roles = match a
        .recv_until(|f| matches!(f, Frame::RolesOk { request_id: 1, .. }))
        .await
        .expect("recv RolesOk")
    {
        Frame::RolesOk { roles, .. } => roles,
        _ => unreachable!(),
    };
    let names: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["member", "moderator", "admin"],
        "seeded roles in position order"
    );
    let role_id = |name: &str| {
        roles
            .iter()
            .find(|r| r.name == name)
            .expect("seeded role")
            .id
    };

    // A member cannot manage roles.
    b.send(&Frame::GrantRole {
        request_id: 2,
        user_id: b.user_id,
        role_id: role_id("moderator"),
    })
    .await
    .expect("send GrantRole");
    expect_error!(b, 2, "permission");

    // The admin grants B the moderator role ...
    a.send(&Frame::GrantRole {
        request_id: 3,
        user_id: b.user_id,
        role_id: role_id("moderator"),
    })
    .await
    .expect("send GrantRole");
    expect_ack!(a, 3);

    // ... but never the admin role itself (edit-below-highest excludes it).
    a.send(&Frame::GrantRole {
        request_id: 4,
        user_id: b.user_id,
        role_id: role_id("admin"),
    })
    .await
    .expect("send GrantRole");
    expect_error!(a, 4, "at or above");

    // Granting a role to a user who does not exist is refused.
    a.send(&Frame::GrantRole {
        request_id: 5,
        user_id: 999_999,
        role_id: role_id("moderator"),
    })
    .await
    .expect("send GrantRole");
    expect_error!(a, 5, "no such user");

    // Stripping B down to no roles: revoke moderator, then member.
    a.send(&Frame::RevokeRole {
        request_id: 6,
        user_id: b.user_id,
        role_id: role_id("moderator"),
    })
    .await
    .expect("send RevokeRole");
    expect_ack!(a, 6);
    a.send(&Frame::RevokeRole {
        request_id: 7,
        user_id: b.user_id,
        role_id: role_id("member"),
    })
    .await
    .expect("send RevokeRole");
    expect_ack!(a, 7);

    // B's live connection keeps working until it reconnects: permissions load
    // once per connection.
    b.send(&Frame::Send {
        request_id: 8,
        channel_id,
        content: "still here".into(),
    })
    .await
    .expect("send");
    match b
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 8, .. }))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { .. } => {}
        _ => unreachable!(),
    }

    // The revocation lands on the next connect: no roles, no SEND_MESSAGES.
    drop(b);
    let mut b2 = TestClient::connect_with_identity(addr, b_key.clone(), b_chain.clone())
        .await
        .expect("reconnect B");
    b2.send(&Frame::Send {
        request_id: 9,
        channel_id,
        content: "hello".into(),
    })
    .await
    .expect("send");
    expect_error!(b2, 9, "permission");

    // Granting member back restores access on the following connect.
    a.send(&Frame::GrantRole {
        request_id: 10,
        user_id: b2.user_id,
        role_id: role_id("member"),
    })
    .await
    .expect("send GrantRole");
    expect_ack!(a, 10);
    drop(b2);
    let mut b3 = TestClient::connect_with_identity(addr, b_key, b_chain)
        .await
        .expect("reconnect B again");
    b3.send(&Frame::Send {
        request_id: 11,
        channel_id,
        content: "hello".into(),
    })
    .await
    .expect("send");
    match b3
        .recv_until(|f| matches!(f, Frame::SendOk { request_id: 11, .. }))
        .await
        .expect("recv SendOk")
    {
        Frame::SendOk { .. } => {}
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn invite_lifecycle_create_list_redeem_revoke() {
    let (_tmp, addr, db) = spawn_server().await;
    let _channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let mut a = TestClient::connect(addr).await.expect("connect A");

    // A member cannot create invites.
    let mut b = TestClient::connect(addr).await.expect("connect B");
    b.send(&Frame::CreateInvite {
        request_id: 1,
        max_uses: None,
        ttl_ms: None,
    })
    .await
    .expect("send CreateInvite");
    expect_error!(b, 1, "permission");

    // The admin creates one.
    a.send(&Frame::CreateInvite {
        request_id: 2,
        max_uses: None,
        ttl_ms: None,
    })
    .await
    .expect("send CreateInvite");
    let code = match a
        .recv_until(|f| matches!(f, Frame::InviteCreated { request_id: 2, .. }))
        .await
        .expect("recv InviteCreated")
    {
        Frame::InviteCreated { invite, .. } => {
            assert_eq!(invite.creator, a.user_id);
            assert_eq!(invite.uses, 0);
            assert_eq!(invite.code.len(), 32, "hex-encoded 16 bytes");
            invite.code
        }
        _ => unreachable!(),
    };

    // ListInvites shows it.
    a.send(&Frame::ListInvites { request_id: 3 })
        .await
        .expect("send ListInvites");
    match a
        .recv_until(|f| matches!(f, Frame::InvitesOk { request_id: 3, .. }))
        .await
        .expect("recv InvitesOk")
    {
        Frame::InvitesOk { invites, .. } => {
            assert_eq!(invites.len(), 1);
            assert_eq!(invites[0].code, code);
        }
        _ => unreachable!(),
    }

    // C redeems it (the waiting room is off, so C is active anyway; the
    // redemption just bumps the use count).
    let mut c = TestClient::connect(addr).await.expect("connect C");
    c.send(&Frame::RedeemInvite {
        request_id: 4,
        code: code.clone(),
    })
    .await
    .expect("send RedeemInvite");
    expect_ack!(c, 4);
    a.send(&Frame::ListInvites { request_id: 5 })
        .await
        .expect("send ListInvites");
    match a
        .recv_until(|f| matches!(f, Frame::InvitesOk { request_id: 5, .. }))
        .await
        .expect("recv InvitesOk")
    {
        Frame::InvitesOk { invites, .. } => assert_eq!(invites[0].uses, 1),
        _ => unreachable!(),
    }

    // A fully-used invite is refused.
    a.send(&Frame::CreateInvite {
        request_id: 6,
        max_uses: Some(1),
        ttl_ms: None,
    })
    .await
    .expect("send CreateInvite");
    let once = match a
        .recv_until(|f| matches!(f, Frame::InviteCreated { request_id: 6, .. }))
        .await
        .expect("recv InviteCreated")
    {
        Frame::InviteCreated { invite, .. } => invite.code,
        _ => unreachable!(),
    };
    let mut d = TestClient::connect(addr).await.expect("connect D");
    d.send(&Frame::RedeemInvite {
        request_id: 7,
        code: once.clone(),
    })
    .await
    .expect("send RedeemInvite");
    expect_ack!(d, 7);
    let mut e = TestClient::connect(addr).await.expect("connect E");
    e.send(&Frame::RedeemInvite {
        request_id: 8,
        code: once.clone(),
    })
    .await
    .expect("send RedeemInvite");
    expect_error!(e, 8, "usage limit");

    // An invite with a zero TTL is already expired.
    a.send(&Frame::CreateInvite {
        request_id: 9,
        max_uses: None,
        ttl_ms: Some(0),
    })
    .await
    .expect("send CreateInvite");
    let stale = match a
        .recv_until(|f| matches!(f, Frame::InviteCreated { request_id: 9, .. }))
        .await
        .expect("recv InviteCreated")
    {
        Frame::InviteCreated { invite, .. } => invite.code,
        _ => unreachable!(),
    };
    let mut f = TestClient::connect(addr).await.expect("connect F");
    f.send(&Frame::RedeemInvite {
        request_id: 10,
        code: stale.clone(),
    })
    .await
    .expect("send RedeemInvite");
    expect_error!(f, 10, "expired");

    // Revoking removes it from the list and refuses redemption.
    a.send(&Frame::RevokeInvite {
        request_id: 11,
        code: code.clone(),
    })
    .await
    .expect("send RevokeInvite");
    expect_ack!(a, 11);
    a.send(&Frame::ListInvites { request_id: 12 })
        .await
        .expect("send ListInvites");
    match a
        .recv_until(|f| matches!(f, Frame::InvitesOk { request_id: 12, .. }))
        .await
        .expect("recv InvitesOk")
    {
        Frame::InvitesOk { invites, .. } => {
            // The revoked code is gone. The used-up and expired ones remain:
            // use limits and expiry are enforced at redemption, not listing.
            let mut codes: Vec<&str> = invites.iter().map(|i| i.code.as_str()).collect();
            codes.sort();
            let mut expected = vec![once.as_str(), stale.as_str()];
            expected.sort();
            assert_eq!(codes, expected);
        }
        _ => unreachable!(),
    }
    let mut g = TestClient::connect(addr).await.expect("connect G");
    g.send(&Frame::RedeemInvite {
        request_id: 13,
        code: code.clone(),
    })
    .await
    .expect("send RedeemInvite");
    expect_error!(g, 13, "revoked");

    // Unknown codes are refused.
    let mut h = TestClient::connect(addr).await.expect("connect H");
    h.send(&Frame::RedeemInvite {
        request_id: 14,
        code: "nope".into(),
    })
    .await
    .expect("send RedeemInvite");
    expect_error!(h, 14, "no such invite");
}

#[tokio::test]
async fn the_waiting_room_holds_and_approves_new_users() {
    let (_tmp, addr, db) = spawn_server().await;
    let _channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let mut a = TestClient::connect(addr).await.expect("connect A");

    // Only the admin can toggle the waiting room.
    let mut b = TestClient::connect(addr).await.expect("connect B");
    b.send(&Frame::SetWaitingRoom {
        request_id: 1,
        enabled: true,
    })
    .await
    .expect("send SetWaitingRoom");
    expect_error!(b, 1, "permission");

    // The admin turns it on. B (connected before the toggle) is unaffected —
    // the waiting room only holds brand-new users.
    a.send(&Frame::SetWaitingRoom {
        request_id: 2,
        enabled: true,
    })
    .await
    .expect("send SetWaitingRoom");
    expect_ack!(a, 2);

    // C arrives while the waiting room is on: held pending.
    let mut c = TestClient::connect(addr).await.expect("connect C");
    assert!(c.sync_summary.is_empty(), "a pending user sees no channels");

    // ...and is turned away from everything but invite redemption.
    c.send(&Frame::ListChannels { request_id: 3 })
        .await
        .expect("send ListChannels");
    expect_error!(c, 3, "awaiting approval");

    // The admin sees C in the waiting room and approves.
    a.send(&Frame::ListPendingUsers { request_id: 4 })
        .await
        .expect("send ListPendingUsers");
    let pending = match a
        .recv_until(|f| matches!(f, Frame::PendingUsersOk { request_id: 4, .. }))
        .await
        .expect("recv PendingUsersOk")
    {
        Frame::PendingUsersOk { users, .. } => users,
        _ => unreachable!(),
    };
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].user_id, c.user_id);

    a.send(&Frame::ApproveUser {
        request_id: 5,
        user_id: c.user_id,
    })
    .await
    .expect("send ApproveUser");
    expect_ack!(a, 5);

    // C's very next frame works — the gate is per-frame, so the approval
    // takes effect without a reconnect.
    c.send(&Frame::ListChannels { request_id: 6 })
        .await
        .expect("send ListChannels");
    match c
        .recv_until(|f| matches!(f, Frame::ChannelsOk { request_id: 6, .. }))
        .await
        .expect("recv ChannelsOk")
    {
        Frame::ChannelsOk { channels, .. } => {
            assert_eq!(channels.len(), 1, "C now sees the channel");
        }
        _ => unreachable!(),
    }

    // D is rejected instead: the account stays blocked, and cannot redeem an
    // invite back in.
    let mut d = TestClient::connect(addr).await.expect("connect D");
    a.send(&Frame::RejectUser {
        request_id: 7,
        user_id: d.user_id,
    })
    .await
    .expect("send RejectUser");
    expect_ack!(a, 7);

    d.send(&Frame::ListChannels { request_id: 8 })
        .await
        .expect("send ListChannels");
    expect_error!(d, 8, "not approved");

    // An admin-issued invite cannot lift a rejected account.
    a.send(&Frame::CreateInvite {
        request_id: 9,
        max_uses: None,
        ttl_ms: None,
    })
    .await
    .expect("send CreateInvite");
    let code = match a
        .recv_until(|f| matches!(f, Frame::InviteCreated { request_id: 9, .. }))
        .await
        .expect("recv InviteCreated")
    {
        Frame::InviteCreated { invite, .. } => invite.code,
        _ => unreachable!(),
    };
    d.send(&Frame::RedeemInvite {
        request_id: 10,
        code,
    })
    .await
    .expect("send RedeemInvite");
    expect_error!(d, 10, "not approved");

    // With the waiting room off, a brand-new user joins directly.
    a.send(&Frame::SetWaitingRoom {
        request_id: 11,
        enabled: false,
    })
    .await
    .expect("send SetWaitingRoom");
    expect_ack!(a, 11);
    let mut e = TestClient::connect(addr).await.expect("connect E");
    e.send(&Frame::ListChannels { request_id: 12 })
        .await
        .expect("send ListChannels");
    match e
        .recv_until(|f| matches!(f, Frame::ChannelsOk { request_id: 12, .. }))
        .await
        .expect("recv ChannelsOk")
    {
        Frame::ChannelsOk { .. } => {}
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn a_pending_user_can_redeem_an_invite_to_join() {
    let (_tmp, addr, db) = spawn_server().await;
    let _channel_id = db
        .create_channel("text", "general")
        .await
        .expect("create channel");

    let mut a = TestClient::connect(addr).await.expect("connect A");
    // Waiting room on; an invite exists for the newcomer.
    a.send(&Frame::SetWaitingRoom {
        request_id: 1,
        enabled: true,
    })
    .await
    .expect("send SetWaitingRoom");
    expect_ack!(a, 1);
    a.send(&Frame::CreateInvite {
        request_id: 2,
        max_uses: None,
        ttl_ms: None,
    })
    .await
    .expect("send CreateInvite");
    let code = match a
        .recv_until(|f| matches!(f, Frame::InviteCreated { request_id: 2, .. }))
        .await
        .expect("recv InviteCreated")
    {
        Frame::InviteCreated { invite, .. } => invite.code,
        _ => unreachable!(),
    };

    // B arrives pending, then redeems the invite.
    let mut b = TestClient::connect(addr).await.expect("connect B");
    b.send(&Frame::RedeemInvite {
        request_id: 3,
        code,
    })
    .await
    .expect("send RedeemInvite");
    expect_ack!(b, 3);

    // ...and is straight in.
    b.send(&Frame::ListChannels { request_id: 4 })
        .await
        .expect("send ListChannels");
    match b
        .recv_until(|f| matches!(f, Frame::ChannelsOk { request_id: 4, .. }))
        .await
        .expect("recv ChannelsOk")
    {
        Frame::ChannelsOk { channels, .. } => assert_eq!(channels.len(), 1),
        _ => unreachable!(),
    }

    // The admin's waiting-room list no longer shows them.
    a.send(&Frame::ListPendingUsers { request_id: 5 })
        .await
        .expect("send ListPendingUsers");
    match a
        .recv_until(|f| matches!(f, Frame::PendingUsersOk { request_id: 5, .. }))
        .await
        .expect("recv PendingUsersOk")
    {
        Frame::PendingUsersOk { users, .. } => assert!(users.is_empty()),
        _ => unreachable!(),
    }
}

//! M6 E2EE DM acceptance tests. Slice 2: the keyserver's DM key store —
//! publish (and rotate) a user's public DM key, and fetch it for sending.

use harmony_protocol::Frame;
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

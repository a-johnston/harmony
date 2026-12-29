//! End-to-end: drive a client-lib `Connection` (through the desktop transport)
//! against a live Harmony server, proving the whole client path works: the
//! device-key handshake, the reconnect summary, channel creation/listing,
//! sending a message, and reading it back from history.

use std::time::Duration;

use anyhow::Result;
use harmony_client_lib::{setup_device, ConnectionEvent};
mod common;
use harmony_protocol::ChannelKind;
use harmony_server::{db::Db, AppState};
use sqlx::sqlite::SqliteConnectOptions;
use tokio::net::TcpListener;
use tokio::time::timeout;

/// How long to wait for any single step, so a hang fails loudly instead of
/// stalling the suite.
const STEP: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_client_connects_lists_creates_and_sends_over_a_live_server() -> Result<()> {
    // A fresh temp DB and a server on an ephemeral port.
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = AppState::new(db.clone(), 256);
    tokio::spawn(harmony_server::serve(listener, state));

    // Connect a client with a fresh device; connect completes the handshake.
    let device = setup_device(b"a client-net e2e secret");
    let mut client = timeout(STEP, common::connect(addr, device))
        .await
        .expect("connect timed out")?;
    assert_ne!(
        client.user_id().unwrap(),
        0,
        "the server assigned a user id"
    );

    // The reconnect summary arrives right after the handshake; a fresh server
    // has no channels yet.
    match timeout(STEP, client.next_event())
        .await
        .expect("next_event timed out")?
    {
        ConnectionEvent::SyncSummaryReceived { channels } => {
            assert!(channels.is_empty(), "a fresh server has no channels");
        }
        other => panic!("expected SyncSummaryReceived, got {other:?}"),
    }

    // Create a channel.
    let channel = timeout(STEP, client.create_channel("text", "general"))
        .await
        .expect("create_channel timed out")?;
    assert_eq!(channel.name.as_deref(), Some("general"));
    assert_eq!(channel.kind, ChannelKind::Text);

    // List channels; the new one is there.
    let channels = timeout(STEP, client.list_channels())
        .await
        .expect("list_channels timed out")?;
    assert_eq!(channels.len(), 1);
    assert_eq!(channels[0].id, channel.id);

    // Send a message; the server assigns its seqs and the call returns them.
    let receipt = timeout(
        STEP,
        client.send_message(channel.id, "hello from the client"),
    )
    .await
    .expect("send_message timed out")?;
    assert_eq!(receipt.position_seq, 1, "first message gets position 1");
    assert_eq!(receipt.revision_seq, 1, "first message gets revision 1");

    // The message is visible in history.
    let history = timeout(STEP, client.fetch_history(channel.id, 0, 10))
        .await
        .expect("fetch_history timed out")?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].content, "hello from the client");
    assert_eq!(history[0].author, client.user_id().unwrap());

    Ok(())
}

/// A server configured with a TURN relay pushes it to the client right after
/// the handshake, so even a hard-NAT peer is told how to reach the relay. This
/// is the server→client half of the TURN path; the client feeds the list into
/// its WebRTC ICE config when it next sets up a voice session.
#[tokio::test]
async fn turn_servers_configured_on_the_server_are_pushed_to_clients() -> Result<()> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut state = AppState::new(db.clone(), 256);
    state.turn_provider = Some(std::sync::Arc::new(
        harmony_server::turn::CoturnProvider::new(
            "turn:relay.example.test:3478".into(),
            b"e2e-turn-secret".to_vec(),
            std::time::Duration::from_secs(3600),
        ),
    ));
    tokio::spawn(harmony_server::serve(listener, state));

    let device = setup_device(b"a turn config e2e secret");
    let mut client = timeout(STEP, common::connect(addr, device))
        .await
        .expect("connect timed out")?;

    // The reconnect summary and the handle list are pushed first; the TURN
    // configuration follows them.
    let mut servers = None;
    for _ in 0..6 {
        match timeout(STEP, client.next_event())
            .await
            .expect("next_event timed out")?
        {
            ConnectionEvent::TurnServersReceived { servers: pushed } => {
                servers = Some(pushed);
                break;
            }
            ConnectionEvent::SyncSummaryReceived { .. }
            | ConnectionEvent::HandlesReceived { .. } => {}
            other => panic!("unexpected event while waiting for the TURN push: {other:?}"),
        }
    }
    let servers = servers.expect("the server never pushed its TURN configuration");
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].url, "turn:relay.example.test:3478");
    // The credential is minted per connection, so its exact value varies; what
    // matters is that the server pushed a username + credential for the url.
    assert!(servers[0].username.is_some(), "a username was minted");
    assert!(servers[0].credential.is_some(), "a credential was minted");

    Ok(())
}

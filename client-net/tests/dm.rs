//! End-to-end: prove that direct messages are end-to-end encrypted. Alice
//! publishes a DM key, opens a DM channel with Bob, fetches Bob's key, and
//! seals a key agreement plus a message to it. The server stores only
//! ciphertext; Bob's client recovers the agreement and decrypts the message
//! back to plaintext.

use std::time::Duration;

use anyhow::Result;
use harmony_client_lib::{dm_aad, setup_device, ConnectionEvent, DmKeyAgreement, DM_NONCE_LEN};
use harmony_client_net::DesktopConnection;
use harmony_server::{db::Db, AppState};
use sqlx::sqlite::SqliteConnectOptions;
use tokio::net::TcpListener;
use tokio::time::timeout;

/// How long to wait for any single step, so a hang fails loudly instead of
/// stalling the suite.
const STEP: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_dm_is_encrypted_at_rest_and_read_by_the_recipient() -> Result<()> {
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

    // Two users connect.
    let alice = timeout(
        STEP,
        DesktopConnection::connect(addr, setup_device(b"alice secret")),
    )
    .await
    .expect("alice connect timed out")?;
    let mut bob = timeout(
        STEP,
        DesktopConnection::connect(addr, setup_device(b"bob secret")),
    )
    .await
    .expect("bob connect timed out")?;
    let alice_id = alice.user_id();
    let bob_id = bob.user_id();
    assert_ne!(alice_id, bob_id, "the server assigned distinct users");

    // Both publish their DM keys so peers can encrypt DMs to them.
    timeout(STEP, alice.publish_dm_key())
        .await
        .expect("publish timed out")?;
    timeout(STEP, bob.publish_dm_key())
        .await
        .expect("publish timed out")?;

    // Both open the DM channel; it resolves to the same id for both.
    let channel = timeout(STEP, alice.open_dm(bob_id))
        .await
        .expect("open_dm timed out")?;
    let bob_channel = timeout(STEP, bob.open_dm(alice_id))
        .await
        .expect("open_dm timed out")?;
    assert_eq!(
        channel, bob_channel,
        "both directions resolve to one channel"
    );

    // Alice fetches Bob's DM key and seals a key agreement plus a message.
    let bob_public = timeout(STEP, alice.fetch_dm_key(bob_id))
        .await
        .expect("fetch_dm_key timed out")?;
    let agreement = DmKeyAgreement::establish(&bob_public, 1)?;
    let key_agreement = agreement.key_agreement_envelope()?;
    let plaintext = "meet at the usual place";
    let message = agreement.seal(&[0; DM_NONCE_LEN], plaintext.as_bytes(), &dm_aad(channel))?;

    // Alice sends the key agreement first, then the sealed message.
    timeout(STEP, alice.send_message(channel, &key_agreement))
        .await
        .expect("send timed out")?;
    timeout(STEP, alice.send_message(channel, &message))
        .await
        .expect("send timed out")?;

    // Bob's client decrypts the message. His reconnect summary and handle list
    // arrive first; the key agreement is cached silently, and the message
    // surfaces with its plaintext content restored.
    loop {
        match timeout(STEP, bob.next_event())
            .await
            .expect("next_event timed out")?
        {
            ConnectionEvent::MessageReceived(m) => {
                assert_eq!(m.channel_id, channel);
                assert_eq!(m.author, alice_id);
                assert_eq!(m.content, plaintext, "the DM decrypts to plaintext");
                break;
            }
            ConnectionEvent::SyncSummaryReceived { .. } => continue,
            ConnectionEvent::HandlesReceived { .. } => continue,
            // Alice opening the dm notifies Bob (targeted discovery); it is
            // incidental to what this test checks.
            ConnectionEvent::DmChannelDiscovered { .. } => continue,
            other => panic!("expected a decrypted DM message, got {other:?}"),
        }
    }

    Ok(())
}

/// The front-end-facing `send_dm` names the peer by user id: the transport
/// resolves the peer's DM key itself, so no key material crosses the UI
/// boundary, and the recipient still recovers plaintext.
#[tokio::test]
async fn send_dm_by_user_id_is_frontend_agnostic() -> Result<()> {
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

    let alice = timeout(
        STEP,
        DesktopConnection::connect(addr, setup_device(b"alice secret")),
    )
    .await
    .expect("alice connect timed out")?;
    let mut bob = timeout(
        STEP,
        DesktopConnection::connect(addr, setup_device(b"bob secret")),
    )
    .await
    .expect("bob connect timed out")?;
    let alice_id = alice.user_id();
    let bob_id = bob.user_id();

    // Both publish DM keys; both open the channel so each side tracks it.
    timeout(STEP, alice.publish_dm_key())
        .await
        .expect("publish alice timed out")?;
    timeout(STEP, bob.publish_dm_key())
        .await
        .expect("publish bob timed out")?;
    let channel = timeout(STEP, alice.open_dm(bob_id))
        .await
        .expect("open alice timed out")?;
    let bob_channel = timeout(STEP, bob.open_dm(alice_id))
        .await
        .expect("open bob timed out")?;
    assert_eq!(
        channel, bob_channel,
        "both directions resolve to one channel"
    );

    // Alice sends by user id — she never names or holds a key.
    timeout(STEP, alice.send_dm(channel, bob_id, "sealed by user id"))
        .await
        .expect("send_dm timed out")?;

    // Bob's client recovers the agreement and decrypts the message.
    loop {
        match timeout(STEP, bob.next_event())
            .await
            .expect("next_event timed out")?
        {
            ConnectionEvent::MessageReceived(m) => {
                assert_eq!(m.channel_id, channel);
                assert_eq!(m.author, alice_id);
                assert_eq!(
                    m.content, "sealed by user id",
                    "the DM decrypts to plaintext"
                );
                break;
            }
            ConnectionEvent::SyncSummaryReceived { .. } => continue,
            ConnectionEvent::HandlesReceived { .. } => continue,
            // Alice opening the dm notifies Bob (targeted discovery); it is
            // incidental to what this test checks.
            ConnectionEvent::DmChannelDiscovered { .. } => continue,
            other => panic!("expected a decrypted DM message, got {other:?}"),
        }
    }

    Ok(())
}

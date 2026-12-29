//! Regression test for the device un-pair push (M9.5).
//!
//! Reproduces the two-device browser flow at the connection level: an anchor
//! pairs a joiner, both connect as the anchor's user, and the anchor un-pairs
//! the joiner. It guards two fixes:
//!
//! - the server's `Signals` registry is multi-slot per user, so the joiner
//!   connecting as the same user does not tear down the anchor's connection
//!   (which made the un-pair push fail with "connection closed");
//! - `frame_request_id` correlates the `IdentityEvent` push frame, so the push
//!   registers its ack instead of panicking in the I/O task.
//!
//! The un-pair must push successfully, revoke the joiner's device, leave the
//! anchor's device untouched, kick the joiner's live connection, and leave the
//! anchor connected.

use std::time::Duration;

use anyhow::Result;
use harmony_client_lib::{setup_device, PairingSession, RootChoice};
use harmony_client_net::DesktopConnection;
use harmony_server::{db::Db, AppState};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::Row;
use tokio::net::TcpListener;
use tokio::time::timeout;

/// How long to wait for any single step, so a hang fails loudly.
const STEP: Duration = Duration::from_secs(5);

#[tokio::test]
async fn unpair_push_revokes_and_kicks_the_joiner() -> Result<()> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(tmp.path().join("test.db"))
            .create_if_missing(true),
    )
    .await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = AppState::new(db.clone(), 256);
    tokio::spawn(harmony_server::serve(listener, state));

    let anchor = setup_device(b"anchor secret");
    let joiner = setup_device(b"joiner secret");
    let anchor_key = anchor.public_key().clone();
    let joiner_key = joiner.public_key().clone();

    // The anchor connects first (its own chain) and becomes user 1.
    let anchor_conn = timeout(STEP, DesktopConnection::connect(addr, anchor.clone()))
        .await
        .expect("anchor connect timed out")?;
    let anchor_user = anchor_conn.user_id();

    // Pair the two devices by moving the blobs between sessions.
    let (merged_anchor, merged_joiner) = {
        let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
        let mut j = PairingSession::joiner(joiner.clone());
        let offer = j.create_offer().expect("offer");
        a.process_offer(&offer).expect("process offer");
        let accept = a.create_accept().expect("accept");
        j.process_accept(&accept).expect("process accept");
        let confirm = j.create_confirm().expect("confirm");
        a.process_confirm(&confirm).expect("process confirm");
        (
            a.merged_chain().expect("anchor merged"),
            j.merged_chain().expect("joiner merged"),
        )
    };

    // The joiner adopts the merged chain and connects — resolving to the
    // anchor's user (the natural flow). This must NOT tear down the anchor's
    // connection: the server tracks each device as its own signal slot.
    let mut joiner = joiner;
    joiner.set_presentation_chain(merged_joiner);
    let joiner_conn = timeout(STEP, DesktopConnection::connect(addr, joiner))
        .await
        .expect("joiner connect timed out")?;
    assert_eq!(
        joiner_conn.user_id(),
        anchor_user,
        "the paired joiner resolves to the anchor's user"
    );

    // The anchor adopts the merged chain (its head advances to the pairing).
    let mut anchor = anchor;
    anchor.set_presentation_chain(merged_anchor);

    // The anchor un-pairs the joiner and pushes it for live revocation. The
    // push is acknowledged because the anchor's connection is still live.
    let unpair = anchor.unpair(joiner_key.clone());
    let push = timeout(STEP, anchor_conn.push_identity_event(unpair))
        .await
        .expect("push timed out");
    push.expect("the un-pair push is acknowledged");

    // The un-pair is stored: the joiner's device link is dropped, while the
    // anchor's own device keeps its user.
    let joiner_owner: Option<i64> = sqlx::query("SELECT user_id FROM devices WHERE public_key = ?")
        .bind(joiner_key.as_slice())
        .fetch_one(db.pool())
        .await?
        .get("user_id");
    assert_eq!(
        joiner_owner, None,
        "the un-paired joiner's device link is dropped"
    );
    let anchor_owner: Option<i64> = sqlx::query("SELECT user_id FROM devices WHERE public_key = ?")
        .bind(anchor_key.as_slice())
        .fetch_one(db.pool())
        .await?
        .get("user_id");
    assert_eq!(
        anchor_owner,
        Some(anchor_user as i64),
        "the anchor's own device keeps its user"
    );

    // The un-pair kicks the joiner live: its connection tears down, so its RPCs
    // fail. The teardown is async, so poll briefly for it.
    let mut kicked = false;
    let deadline = tokio::time::Instant::now() + STEP;
    while tokio::time::Instant::now() < deadline {
        if matches!(
            timeout(Duration::from_millis(500), joiner_conn.list_channels()).await,
            Ok(Err(_)) // the RPC failed: the connection is gone
        ) {
            kicked = true;
            break;
        }
    }
    assert!(kicked, "the un-paired joiner is kicked live");

    // The anchor's own connection is unaffected by the un-pair.
    assert!(
        matches!(timeout(STEP, anchor_conn.list_channels()).await, Ok(Ok(_))),
        "the anchor stays connected after the un-pair"
    );

    Ok(())
}

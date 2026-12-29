//! The file-based pairing exchange, end to end.
//!
//! Two devices pair by moving the sealed offer / accept / confirm blobs between
//! files — the crudest transport, the way a USB stick or shared folder would.
//! This proves `client_net`'s pairing transport carries a real exchange to
//! completion: the anchor's and joiner's signatures verify across the file
//! boundary, and both devices assemble a byte-identical co-signed pairing event.

use std::time::Duration;

use anyhow::Result;
use harmony_client_lib::{setup_device, PairingSession, RootChoice};
use harmony_client_net::{
    read_blob, write_blob, DesktopConnection, ACCEPT_BLOB, CONFIRM_BLOB, OFFER_BLOB,
};
use harmony_server::{db::Db, AppState};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::Row;
use tokio::net::TcpListener;
use tokio::time::timeout;

/// How long to wait for any single step, so a hang fails loudly instead of
/// stalling the suite.
const STEP: Duration = Duration::from_secs(5);

#[test]
fn two_devices_pair_by_moving_blobs_between_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let anchor = setup_device(b"anchor secret");
    let joiner = setup_device(b"joiner secret");

    // Joiner seals an Offer and leaves it for the anchor.
    let mut joiner_session = PairingSession::joiner(joiner.clone());
    let offer = joiner_session.create_offer().expect("create offer");
    write_blob(&dir.path().join(OFFER_BLOB), &offer).expect("write offer");

    // Anchor reads it, would confirm the joiner's fingerprint out of band, and
    // seals an Accept.
    let mut anchor_session = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
    let offer_blob = read_blob(&dir.path().join(OFFER_BLOB)).expect("read offer");
    let joiner_info = anchor_session
        .process_offer(&offer_blob)
        .expect("process offer");
    let accept = anchor_session.create_accept().expect("create accept");
    write_blob(&dir.path().join(ACCEPT_BLOB), &accept).expect("write accept");

    // Joiner reads the Accept — verifying the anchor's device and transfer-key
    // signatures across the file boundary — then seals a Confirm.
    let accept_blob = read_blob(&dir.path().join(ACCEPT_BLOB)).expect("read accept");
    let anchor_info = joiner_session
        .process_accept(&accept_blob)
        .expect("process accept");
    let confirm = joiner_session.create_confirm().expect("create confirm");
    write_blob(&dir.path().join(CONFIRM_BLOB), &confirm).expect("write confirm");

    // Anchor reads the Confirm — verifying the joiner's signatures — and is done.
    let confirm_blob = read_blob(&dir.path().join(CONFIRM_BLOB)).expect("read confirm");
    anchor_session
        .process_confirm(&confirm_blob)
        .expect("process confirm");

    // Both devices assembled a byte-identical co-signed pairing event.
    let from_anchor = anchor_session.pairing_event().expect("anchor event");
    let from_joiner = joiner_session.pairing_event().expect("joiner event");
    assert_eq!(
        from_anchor, from_joiner,
        "both devices must agree on the pairing"
    );

    // Each side saw the other's identity: the anchor was shown the joiner, the
    // joiner was shown the anchor.
    assert_eq!(joiner_info.device_public, *joiner.public_key());
    assert_eq!(anchor_info.device_public, *anchor.public_key());
}

/// The point of pairing: a device that joined through the exchange and adopted
/// the merged chain can connect to a live server and is resolved to the SAME
/// user as the anchor it paired with — not a fresh one.
#[tokio::test]
async fn a_paired_joiner_connects_as_the_anchor_s_user() -> Result<()> {
    // A fresh temp DB and a server on an ephemeral port.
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

    // Two devices pair by moving blobs, before either connects.
    let mut anchor = setup_device(b"anchor secret");
    let mut joiner = setup_device(b"joiner secret");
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
            a.merged_chain().expect("anchor merged chain"),
            j.merged_chain().expect("joiner merged chain"),
        )
    };
    assert_eq!(
        merged_anchor, merged_joiner,
        "both devices must derive the same merged chain"
    );

    // Each device adopts the merged history as what it presents, so it resolves
    // to the user it joined rather than presenting a chain the fold rejects.
    anchor.set_presentation_chain(merged_anchor);
    joiner.set_presentation_chain(merged_joiner);

    // The anchor connects first, establishing the user.
    let anchor_client = timeout(STEP, DesktopConnection::connect(addr, anchor))
        .await
        .expect("anchor connect timed out")?;
    let anchor_user = anchor_client.user_id();
    assert_ne!(anchor_user, 0, "the server assigned the anchor a user id");

    // The joiner connects with the merged chain and must land on the same user.
    let joiner_client = timeout(STEP, DesktopConnection::connect(addr, joiner))
        .await
        .expect("joiner connect timed out")?;
    assert_eq!(
        joiner_client.user_id(),
        anchor_user,
        "the paired joiner must resolve to the anchor's user"
    );
    Ok(())
}

/// A device that already connected as its own user and then pairs must not, on
/// reconnecting with the merged chain, drag the anchor's device into its own
/// user.
///
/// Regression test for the identity hijack: the server pinned the reconnecting
/// device to its own user (its key was already associated), then folded and
/// stored the anchor's chain under it and re-associated the anchor's device to
/// the joiner's user. The anchor's device must stay the anchor's.
#[tokio::test]
async fn pairing_a_device_that_already_connected_does_not_hijack_the_anchor() -> Result<()> {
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
    let mut joiner = setup_device(b"joiner secret");

    // Both connect before pairing, so each becomes its own user.
    let anchor_user = timeout(STEP, DesktopConnection::connect(addr, anchor.clone()))
        .await
        .expect("anchor connect timed out")?
        .user_id();
    let joiner_user = timeout(STEP, DesktopConnection::connect(addr, joiner.clone()))
        .await
        .expect("joiner connect timed out")?
        .user_id();
    assert_ne!(
        anchor_user, joiner_user,
        "each device is its own user before pairing"
    );

    // Pair, then the joiner adopts the merged chain — what it presents on
    // reconnect.
    let merged_joiner = {
        let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
        let mut j = PairingSession::joiner(joiner.clone());
        let offer = j.create_offer().expect("offer");
        a.process_offer(&offer).expect("process offer");
        let accept = a.create_accept().expect("accept");
        j.process_accept(&accept).expect("process accept");
        let confirm = j.create_confirm().expect("confirm");
        a.process_confirm(&confirm).expect("process confirm");
        j.merged_chain().expect("joiner merged chain")
    };
    joiner.set_presentation_chain(merged_joiner);

    // The joiner reconnects presenting the merged chain. Whether that is
    // rejected or accepted, the anchor's device must not move.
    let _ = timeout(STEP, DesktopConnection::connect(addr, joiner))
        .await
        .expect("joiner reconnect timed out");

    // The invariant: the anchor's device is still associated with the anchor's
    // user — pairing an already-connected device must not drag it into the
    // joiner's user.
    let anchor_owner: Option<i64> = sqlx::query("SELECT user_id FROM devices WHERE public_key = ?")
        .bind(anchor.public_key().as_slice())
        .fetch_one(db.pool())
        .await?
        .get("user_id");
    assert_eq!(
        anchor_owner,
        Some(anchor_user as i64),
        "the anchor's device must stay the anchor's user"
    );
    Ok(())
}

/// The multi-identity flow end to end at the protocol level: the joiner first
/// connects as its own user, then pairs with the anchor and reconnects with the
/// merged chain (landing on the anchor's user), then switches back to its
/// local chain (landing on its own user again). This is what the client's
/// identity picker does — every switch is a fresh connection presenting a
/// different chain — and each hop must resolve to the identity it presents.
#[tokio::test]
async fn a_joiner_switching_between_identities_resolves_each_hop() -> Result<()> {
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

    // Both devices connect as their own users first.
    let anchor_client = timeout(STEP, DesktopConnection::connect(addr, anchor.clone()))
        .await
        .expect("anchor connect timed out")?;
    let anchor_user = anchor_client.user_id();
    let joiner_client = timeout(STEP, DesktopConnection::connect(addr, joiner.clone()))
        .await
        .expect("joiner local connect timed out")?;
    let joiner_user = joiner_client.user_id();
    assert_ne!(anchor_user, joiner_user, "each device is its own user");

    // Pair offline; the joiner adopts the merged chain and the enrolled DM
    // keypair, exactly as the client's pairing finalize does.
    let (merged, enrolled_dm) = {
        let mut a = PairingSession::anchor(anchor.clone(), RootChoice::Anchor);
        let mut j = PairingSession::joiner(joiner.clone());
        let offer = j.create_offer().expect("offer");
        a.process_offer(&offer).expect("process offer");
        let accept = a.create_accept().expect("accept");
        j.process_accept(&accept).expect("process accept");
        let confirm = j.create_confirm().expect("confirm");
        a.process_confirm(&confirm).expect("process confirm");
        (
            j.merged_chain().expect("merged chain"),
            j.enrolled_dm_keypair().cloned(),
        )
    };
    let mut joiner_paired = joiner.clone();
    joiner_paired.set_presentation_chain(merged);
    if let Some(dm) = enrolled_dm {
        joiner_paired.set_dm_keypair(dm);
    }

    // The joiner reconnects presenting the merged chain: the anchor's user.
    let joined = timeout(STEP, DesktopConnection::connect(addr, joiner_paired))
        .await
        .expect("joiner paired connect timed out")?;
    assert_eq!(
        joined.user_id(),
        anchor_user,
        "the merged chain resolves to the anchor's user"
    );

    // The joiner switches back: the local chain, the joiner's own user.
    let back = timeout(STEP, DesktopConnection::connect(addr, joiner))
        .await
        .expect("joiner local reconnect timed out")?;
    assert_eq!(
        back.user_id(),
        joiner_user,
        "the local chain resolves back to the joiner's own user"
    );
    Ok(())
}

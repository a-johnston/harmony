//! The file-based pairing exchange, end to end.
//!
//! Two devices pair by moving the sealed offer / accept / confirm blobs between
//! files — the crudest transport, the way a USB stick or shared folder would.
//! This proves `client_net`'s pairing transport carries a real exchange to
//! completion: the anchor's and joiner's signatures verify across the file
//! boundary, and both devices assemble a byte-identical co-signed pairing event.

use harmony_client_lib::{setup_device, PairingSession, RootChoice};
use harmony_client_net::{read_blob, write_blob, ACCEPT_BLOB, CONFIRM_BLOB, OFFER_BLOB};

#[test]
fn two_devices_pair_by_moving_blobs_between_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let anchor = setup_device(b"anchor secret");
    let joiner = setup_device(b"joiner secret");

    // Joiner seals an Offer and leaves it for the anchor.
    let mut joiner_session = PairingSession::joiner(&joiner);
    let offer = joiner_session.create_offer().expect("create offer");
    write_blob(&dir.path().join(OFFER_BLOB), &offer).expect("write offer");

    // Anchor reads it, would confirm the joiner's fingerprint out of band, and
    // seals an Accept.
    let mut anchor_session = PairingSession::anchor(&anchor, RootChoice::Anchor);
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

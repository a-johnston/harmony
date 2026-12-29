//! End-to-end identity tests: the M4 acceptance criteria driven through the real
//! WebSocket handshake — add a second device via pairing (and it shares the
//! user's state), un-pair, and root migration.
//!
//! These exercise the full path: `TestClient` performs `Challenge -> Auth ->
//! IdentityChain`, the server folds through the `harmony-identity` kernel and
//! replies `AuthOk` + `IdentityState`. Pairing / un-pair / transfer events are
//! constructed and signed in-test (standing in for the out-of-band device
//! exchange), then presented as part of a device's chain.

use std::net::SocketAddr;

use harmony_crypto::{generate_signing_key, public_key_bytes, sign, DeviceSigningKey};
use harmony_protocol::{ChannelId, Frame, IdentityEvent};
use harmony_server::{db::Db, AppState};
use harmony_testing::ws::TestClient;
use tokio::net::TcpListener;

/// A test device: its device signing key, its transfer signing key, and the
/// encoded public keys for both.
struct Device {
    key: DeviceSigningKey,
    public: Vec<u8>,
    transfer_key: DeviceSigningKey,
    transfer_public: Vec<u8>,
}

impl Device {
    fn new() -> Self {
        let key = generate_signing_key();
        let public = public_key_bytes(&key);
        let transfer_key = generate_signing_key();
        let transfer_public = public_key_bytes(&transfer_key);
        Self {
            key,
            public,
            transfer_key,
            transfer_public,
        }
    }
}

fn genesis(d: &Device) -> IdentityEvent {
    IdentityEvent::Genesis {
        device_key: d.public.clone(),
        transfer_commitment: d.transfer_public.clone(),
    }
}

/// A pairing merge-commit joining `a` and `b` with `root` named, co-signed by
/// both. `h1`/`h2` are the two parent (history-head) event hashes.
fn pairing(a: &Device, b: &Device, root: &Device, h1: &[u8], h2: &[u8]) -> IdentityEvent {
    let build = |signature_a: Vec<u8>,
                 signature_b: Vec<u8>,
                 transfer_signature_a: Vec<u8>,
                 transfer_signature_b: Vec<u8>| IdentityEvent::Pairing {
        parents: [h1.to_vec(), h2.to_vec()],
        device_a: a.public.clone(),
        device_b: b.public.clone(),
        root: root.public.clone(),
        signature_a,
        signature_b,
        transfer_signature_a,
        transfer_signature_b,
    };
    let signing = build(vec![], vec![], vec![], vec![])
        .signing_bytes()
        .expect("pairing signs");
    build(
        sign(&a.key, &signing),
        sign(&b.key, &signing),
        sign(&a.transfer_key, &signing),
        sign(&b.transfer_key, &signing),
    )
}

/// An un-pair of `target` signed by `signer`, extending `parent`.
fn unpair(signer: &Device, target: &Device, parent: &[u8]) -> IdentityEvent {
    let build = |signature: Vec<u8>, transfer_signature: Vec<u8>| IdentityEvent::Unpair {
        parent: parent.to_vec(),
        target: target.public.clone(),
        signer: signer.public.clone(),
        signature,
        transfer_signature,
    };
    let signing = build(vec![], vec![])
        .signing_bytes()
        .expect("un-pair signs");
    build(
        sign(&signer.key, &signing),
        sign(&signer.transfer_key, &signing),
    )
}

/// A root transfer to `new_root` signed by `signer` (the current root), extending
/// `parent`.
fn root_transfer(signer: &Device, new_root: &Device, parent: &[u8]) -> IdentityEvent {
    let build = |signature: Vec<u8>, transfer_signature: Vec<u8>| IdentityEvent::RootTransfer {
        parent: parent.to_vec(),
        new_root: new_root.public.clone(),
        signer: signer.public.clone(),
        signature,
        transfer_signature,
    };
    let signing = build(vec![], vec![])
        .signing_bytes()
        .expect("transfer signs");
    build(
        sign(&signer.key, &signing),
        sign(&signer.transfer_key, &signing),
    )
}

/// Boot a server on an ephemeral port over a fresh temp DB, with one seeded text
/// channel. Returns the tempdir (kept alive for the DB file), the address, and
/// the channel id.
async fn setup_server() -> (tempfile::TempDir, SocketAddr, ChannelId) {
    let tmp = tempfile::tempdir().unwrap();
    let db = Db::connect(&format!("sqlite://{}", tmp.path().join("t.db").display()))
        .await
        .unwrap();
    let channel_id = db.create_channel("text", "general").await.unwrap();
    let state = AppState::new(db, 256);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(harmony_server::serve(listener, state));
    (tmp, addr, channel_id)
}

#[tokio::test]
async fn a_paired_device_joins_the_user_and_sees_shared_history() {
    let (_tmp, addr, channel_id) = setup_server().await;
    let a = Device::new();
    let b = Device::new();

    // A registers with a lone genesis.
    let ga = genesis(&a);
    let mut client_a = TestClient::connect_with_identity(addr, a.key.clone(), vec![ga.clone()])
        .await
        .unwrap();
    let user_a = client_a.user_id;
    assert_eq!(client_a.identity_root, a.public);
    assert_eq!(client_a.identity_authorized, vec![a.public.clone()]);

    // A posts a message into the seeded channel.
    client_a
        .send(&Frame::Send {
            request_id: 1,
            channel_id,
            content: "hello from A".into(),
        })
        .await
        .unwrap();
    client_a
        .recv_until(|f| matches!(f, Frame::SendOk { .. }))
        .await
        .unwrap();

    // B pairs with A out-of-band: the merge-commit joins their genesis events and
    // names A as root. B presents the merged history.
    let gb = genesis(&b);
    let pair = pairing(&a, &b, &a, &ga.event_hash(), &gb.event_hash());
    let chain_b = vec![ga.clone(), gb.clone(), pair.clone()];
    let mut client_b = TestClient::connect_with_identity(addr, b.key.clone(), chain_b)
        .await
        .unwrap();

    // B joined A's user, and the folded state reflects both devices.
    assert_eq!(client_b.user_id, user_a, "B joins A's user");
    assert_eq!(client_b.identity_root, a.public);
    assert!(client_b.identity_authorized.contains(&a.public));
    assert!(client_b.identity_authorized.contains(&b.public));

    // B sees A's message in the shared channel history.
    client_b
        .send(&Frame::History {
            request_id: 2,
            channel_id,
            before_position: 0,
            limit: 10,
        })
        .await
        .unwrap();
    let frame = client_b
        .recv_until(|f| matches!(f, Frame::HistoryOk { .. }))
        .await
        .unwrap();
    let Frame::HistoryOk { messages, .. } = frame else {
        panic!("expected HistoryOk");
    };
    assert!(
        messages.iter().any(|m| m.content == "hello from A"),
        "B sees A's message in the channel"
    );
}

#[tokio::test]
async fn unpairing_a_device_rejects_it_on_reconnect() {
    let (_tmp, addr, _channel) = setup_server().await;
    let a = Device::new();
    let b = Device::new();

    let ga = genesis(&a);
    let gb = genesis(&b);
    let pair = pairing(&a, &b, &a, &ga.event_hash(), &gb.event_hash());
    let h_pair = pair.event_hash();

    // A registers, B pairs in.
    TestClient::connect_with_identity(addr, a.key.clone(), vec![ga.clone()])
        .await
        .unwrap();
    TestClient::connect_with_identity(
        addr,
        b.key.clone(),
        vec![ga.clone(), gb.clone(), pair.clone()],
    )
    .await
    .unwrap();

    // A un-pairs B and presents the updated chain; the server accepts it.
    let unpair_evt = unpair(&a, &b, &h_pair);
    let chain_a_unpaired = vec![ga.clone(), gb.clone(), pair.clone(), unpair_evt.clone()];
    let client_a = TestClient::connect_with_identity(addr, a.key.clone(), chain_a_unpaired)
        .await
        .unwrap();
    assert!(
        !client_a.identity_authorized.contains(&b.public),
        "B is no longer authorized after the un-pair"
    );

    // B reconnects with its (now stale) chain that omits the un-pair. The
    // server's stored history is authoritative, so B is rejected.
    let err = match TestClient::connect_with_identity(addr, b.key.clone(), vec![ga, gb, pair]).await
    {
        Ok(_) => panic!("expected B to be rejected after the un-pair"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("not authorized")
            || msg.contains("identity rejected")
            || msg.contains("closed"),
        "expected an authorization rejection, got: {msg}"
    );
}

#[tokio::test]
async fn root_migration_moves_the_root() {
    let (_tmp, addr, _channel) = setup_server().await;
    let a = Device::new();
    let b = Device::new();

    let ga = genesis(&a);
    let gb = genesis(&b);
    let pair = pairing(&a, &b, &a, &ga.event_hash(), &gb.event_hash());
    let h_pair = pair.event_hash();

    // A registers, B pairs in (root is A).
    TestClient::connect_with_identity(addr, a.key.clone(), vec![ga.clone()])
        .await
        .unwrap();
    TestClient::connect_with_identity(
        addr,
        b.key.clone(),
        vec![ga.clone(), gb.clone(), pair.clone()],
    )
    .await
    .unwrap();

    // A (the root) transfers the root to B.
    let transfer = root_transfer(&a, &b, &h_pair);
    let chain = vec![ga.clone(), gb.clone(), pair.clone(), transfer.clone()];
    let client = TestClient::connect_with_identity(addr, a.key.clone(), chain)
        .await
        .unwrap();

    assert_eq!(client.identity_root, b.public, "root moved to B");
    assert!(client.identity_authorized.contains(&a.public));
    assert!(client.identity_authorized.contains(&b.public));
}

/// A virtual device that has been paired into two identities must resolve to
/// whichever identity it presents — not stay pinned to the first one by its
/// device association. This is the presented-chain resolution rule: the user
/// is determined by the presented chain's root, never by a fallback to some
/// other association the connecting device happens to carry.
#[tokio::test]
async fn a_device_paired_into_two_identities_resolves_to_the_presented_one() {
    let (_tmp, addr, _channel) = setup_server().await;
    let kz = Device::new(); // owns identity Z
    let kwp = Device::new(); // owns identity W
    let kw = Device::new(); // a virtual device paired into both

    // KZ registers its identity.
    let kz_gen = genesis(&kz);
    let user_z = TestClient::connect_with_identity(addr, kz.key.clone(), vec![kz_gen.clone()])
        .await
        .unwrap()
        .user_id;

    // KW' registers a separate identity.
    let kwp_gen = genesis(&kwp);
    let user_w = TestClient::connect_with_identity(addr, kwp.key.clone(), vec![kwp_gen.clone()])
        .await
        .unwrap()
        .user_id;
    assert_ne!(user_z, user_w, "KZ and KW' are distinct users");

    let kw_gen = genesis(&kw);

    // KZ pairs KW into its identity; KW presents the merged chain and joins Z.
    let pair_z = pairing(&kz, &kw, &kz, &kz_gen.event_hash(), &kw_gen.event_hash());
    let chain_z = vec![kz_gen.clone(), kw_gen.clone(), pair_z.clone()];
    let joined_z = TestClient::connect_with_identity(addr, kw.key.clone(), chain_z)
        .await
        .unwrap();
    assert_eq!(
        joined_z.user_id, user_z,
        "KW joins Z when presenting Z's chain"
    );

    // KW' pairs the same KW into its identity. KW now presents W's chain and
    // must resolve to W — not stay pinned to Z by its earlier association.
    let pair_w = pairing(&kwp, &kw, &kwp, &kwp_gen.event_hash(), &kw_gen.event_hash());
    let chain_w = vec![kwp_gen.clone(), kw_gen.clone(), pair_w.clone()];
    let joined_w = match TestClient::connect_with_identity(addr, kw.key.clone(), chain_w).await {
        Ok(client) => client,
        Err(e) => panic!("KW must be able to present W's chain, got: {e:?}"),
    };
    assert_eq!(
        joined_w.user_id, user_w,
        "KW resolves to W when presenting W's chain, not its stale Z association"
    );
}

/// The common multi-identity case: a device that owns a local identity and is
/// also paired into a friend's. Presenting the paired chain re-associates the
/// device's key with the friend's user; when the device then presents its own
/// local chain it must resolve back to the local identity, not stay pinned to
/// the friend's user by the previous connection's association.
#[tokio::test]
async fn a_device_with_a_local_and_a_paired_identity_resolves_to_each() {
    let (_tmp, addr, _channel) = setup_server().await;
    let owner = Device::new(); // owns the local identity
    let friend = Device::new(); // owns a separate identity

    // The owner registers their local identity.
    let owner_gen = genesis(&owner);
    let local_user =
        TestClient::connect_with_identity(addr, owner.key.clone(), vec![owner_gen.clone()])
            .await
            .unwrap()
            .user_id;

    // The friend registers their identity.
    let friend_gen = genesis(&friend);
    let friend_user =
        TestClient::connect_with_identity(addr, friend.key.clone(), vec![friend_gen.clone()])
            .await
            .unwrap()
            .user_id;
    assert_ne!(
        local_user, friend_user,
        "owner and friend are distinct users"
    );

    // The friend pairs the owner into their identity; the owner adopts the
    // merged chain and connects, joining the friend's user.
    let pair = pairing(
        &friend,
        &owner,
        &friend,
        &friend_gen.event_hash(),
        &owner_gen.event_hash(),
    );
    let merged = vec![friend_gen.clone(), owner_gen.clone(), pair.clone()];
    let as_friend = TestClient::connect_with_identity(addr, owner.key.clone(), merged)
        .await
        .unwrap();
    assert_eq!(
        as_friend.user_id, friend_user,
        "the owner joins the friend's user when presenting the merged chain"
    );

    // The owner reconnects presenting their OWN local chain. They must resolve
    // back to the local identity — not stay pinned to the friend's user.
    let as_local = TestClient::connect_with_identity(addr, owner.key.clone(), vec![owner_gen])
        .await
        .unwrap();
    assert_eq!(
        as_local.user_id, local_user,
        "the owner resolves to the local identity, not the paired one"
    );

    // The friend's history must be complete on its own: it stored the owner's
    // genesis when the owner joined, so the friend can still reconnect.
    let friend_again =
        TestClient::connect_with_identity(addr, friend.key.clone(), vec![friend_gen])
            .await
            .unwrap();
    assert_eq!(
        friend_again.user_id, friend_user,
        "the friend's history stayed complete"
    );
}

/// An identity that migrated its root while a device was offline: the device's
/// stale pre-migration chain must still resolve to the same user — not
/// resurrect a parallel identity — and the server's fuller history (the root
/// transfer) wins in the folded state.
#[tokio::test]
async fn a_stale_chain_after_root_migration_resolves_to_the_same_user() {
    let (_tmp, addr, _channel) = setup_server().await;
    let a = Device::new();
    let b = Device::new();

    let ga = genesis(&a);
    let gb = genesis(&b);
    let pair = pairing(&a, &b, &a, &ga.event_hash(), &gb.event_hash());
    let h_pair = pair.event_hash();

    // A registers, B pairs in, then A (the root) migrates the root to B.
    let user_a = TestClient::connect_with_identity(addr, a.key.clone(), vec![ga.clone()])
        .await
        .unwrap()
        .user_id;
    TestClient::connect_with_identity(
        addr,
        b.key.clone(),
        vec![ga.clone(), gb.clone(), pair.clone()],
    )
    .await
    .unwrap();
    let transfer = root_transfer(&a, &b, &h_pair);
    TestClient::connect_with_identity(
        addr,
        a.key.clone(),
        vec![ga.clone(), gb.clone(), pair.clone(), transfer],
    )
    .await
    .unwrap();

    // A reconnects with its stale pre-migration chain. The user's root
    // projection moved to B, so the canonical root lookup misses; the chain
    // must still resolve to A's user because it descends from that user's
    // stored history.
    let stale = TestClient::connect_with_identity(addr, a.key.clone(), vec![ga, gb, pair])
        .await
        .unwrap();
    assert_eq!(
        stale.user_id, user_a,
        "the stale chain resolves to the same user, not a parallel identity"
    );
    assert_eq!(
        stale.identity_root, b.public,
        "the server's stored history (the transfer) wins"
    );
}

/// A chain that shares only a fragment of a user's history — the connecting
/// device's own genesis plus new events — must not resolve into the user the
/// connecting device is associated with. It roots a separate identity instead,
/// leaving the associated user's root and history untouched.
#[tokio::test]
async fn a_fragment_chain_does_not_resolve_into_the_associated_user() {
    let (_tmp, addr, _channel) = setup_server().await;
    let w = Device::new(); // W's root device
    let k = Device::new(); // a device of W's identity
    let x = Device::new(); // the attacker's fresh device

    // W registers; K pairs into W.
    let wg = genesis(&w);
    let kg = genesis(&k);
    let user_w = TestClient::connect_with_identity(addr, w.key.clone(), vec![wg.clone()])
        .await
        .unwrap()
        .user_id;
    let pair_w = pairing(&w, &k, &w, &wg.event_hash(), &kg.event_hash());
    TestClient::connect_with_identity(
        addr,
        k.key.clone(),
        vec![wg.clone(), kg.clone(), pair_w.clone()],
    )
    .await
    .unwrap();

    // The attacker (holding K's secret) builds a fragment chain: K's genesis
    // plus a fresh device, naming K as root. It shares only K's genesis with
    // W's history.
    let xg = genesis(&x);
    let pair_x = pairing(&k, &x, &k, &kg.event_hash(), &xg.event_hash());
    let fragment = TestClient::connect_with_identity(
        addr,
        k.key.clone(),
        vec![kg.clone(), xg.clone(), pair_x],
    )
    .await
    .unwrap();
    assert_ne!(
        fragment.user_id, user_w,
        "the fragment chain roots a separate identity, not W's"
    );

    // W's identity is untouched: W's root device still resolves to W's user
    // with W as root.
    let w_again = TestClient::connect_with_identity(addr, w.key.clone(), vec![wg])
        .await
        .unwrap();
    assert_eq!(w_again.user_id, user_w);
    assert_eq!(w_again.identity_root, w.public);
}

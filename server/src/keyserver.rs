//! Key-server silo: device identity, pairing chains, and the authorization
//! decisions that belong to it.
//!
//! Kept deliberately apart from the application data layer (`db.rs`): a device's
//! public key, its pairing chain, its transfer-key commitment, and the checks
//! that authorize a device are the key server's job, not the messaging server's.
//! Operating on the shared SQLite pool from here is the seam to cut when the key
//! server is broken out into its own service (DESIGN.md -> Identity; the M4
//! ledger). The fold/validation itself lives in the pure `harmony-identity`
//! crate; this module is the storage + projection layer wrapped around it.

use std::collections::{HashMap, HashSet};

use anyhow::{anyhow, bail, Context, Result};
use sqlx::sqlite::{SqlitePool, SqliteTransaction};
use sqlx::Row;

use harmony_identity::{fold, ChainState, DevicePublicKey, IdentityEvent};
use harmony_protocol::UserId;

/// Event format version recorded in `pairing_chain.version`.
const CHAIN_VERSION: i32 = 1;

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The outcome of resolving a presented identity: a known user with the
/// reconciled state, or unknown. The server never creates a user implicitly —
/// registration is explicit ([`register_identity`]) — so an unknown identity is
/// reported to the client, not minted.
pub enum Resolution {
    Known(UserId, ChainState),
    Unknown,
}

/// Fold the presented chain and resolve it to a known user, or report it
/// unknown. The connecting device must be authorized in the presented chain;
/// the user is the one the chain's root already is (see `resolve_user`). A
/// known identity is reconciled against the stored history — the union fold is
/// authoritative — and its genuinely-new events persisted.
pub async fn resolve_identity(
    pool: &SqlitePool,
    public_key: &[u8],
    presented_chain: &[IdentityEvent],
) -> Result<Resolution> {
    // Preliminary fold of just the presented chain: validates it and tells us
    // the root and the authorized set the connecting device is claiming.
    let presented_state = fold(presented_chain).context("fold presented identity chain")?;
    if !presented_state.authorized.contains(public_key) {
        bail!("connecting device is not authorized for this user");
    }

    let mut tx = pool.begin().await?;
    match resolve_user(&mut tx, &presented_state, public_key, presented_chain).await? {
        Some(user_id) => {
            let state =
                reconcile(&mut tx, user_id, public_key, presented_chain, now_millis()).await?;
            tx.commit().await?;
            Ok(Resolution::Known(user_id, state))
        }
        None => Ok(Resolution::Unknown),
    }
}

/// Explicitly register the presented identity: create the user rooted at the
/// folded root — or, when the identity is already known (a concurrent
/// registration won the race, or the chain resolves through the origin-gated
/// fallback), resolve to the existing user. Idempotent with respect to the
/// identity: the same identity never yields two users, whichever device's
/// request is processed.
pub async fn register_identity(
    pool: &SqlitePool,
    public_key: &[u8],
    presented_chain: &[IdentityEvent],
) -> Result<(UserId, ChainState)> {
    let presented_state = fold(presented_chain).context("fold presented identity chain")?;
    if !presented_state.authorized.contains(public_key) {
        bail!("connecting device is not authorized for this user");
    }

    let now = now_millis();
    let mut tx = pool.begin().await?;
    // The identity may have been registered while the client was prompting.
    if let Some(user_id) =
        resolve_user(&mut tx, &presented_state, public_key, presented_chain).await?
    {
        let state = reconcile(&mut tx, user_id, public_key, presented_chain, now).await?;
        tx.commit().await?;
        return Ok((user_id, state));
    }
    let user_id = create_user(&mut tx, &presented_state, now).await?;
    let state = reconcile(&mut tx, user_id, public_key, presented_chain, now).await?;
    tx.commit().await?;
    Ok((user_id, state))
}

/// Discovery for an unknown presented identity: the device claims the other
/// identities it hosts (their full chains). Each claim is folded — verifying
/// the pairing signatures that anchor it — and kept when the connecting device
/// is authorized in it, its root is a known user, and the server's stored
/// history records no un-pair of the connecting device. Returns the surviving
/// roots: minimally, no chains, no state, no user ids. A known member's
/// current history is never sent to the joiner.
pub async fn discover(
    pool: &SqlitePool,
    public_key: &[u8],
    claims: &[Vec<IdentityEvent>],
) -> Result<Vec<DevicePublicKey>> {
    let mut known = Vec::new();
    for claim in claims {
        // An invalid claim — a broken structure, a signature that does not
        // verify — is simply not confirmed.
        let state = match fold(claim) {
            Ok(state) => state,
            Err(_) => continue,
        };
        if !state.authorized.contains(public_key) {
            continue;
        }
        let mut tx = pool.begin().await?;
        let user_id = match lookup_root_user(&mut tx, state.root.as_slice()).await? {
            Some(user_id) => user_id,
            None => continue, // the server does not know this identity
        };
        // The stored history is authoritative for revocations: a recorded
        // un-pair of the connecting device excludes the identity even when the
        // claim is stale. The absence of the pairing from the stored history is
        // *not* an exclusion — the claim's own signatures prove it, and the
        // anchor may never have synced the pairing to this server.
        let stored = load_stored_events(&mut tx, user_id).await?;
        let unpaired = stored.iter().any(|e| {
            matches!(e, IdentityEvent::Unpair { target, .. } if target.as_slice() == public_key)
        });
        if unpaired {
            continue;
        }
        known.push(state.root.clone());
    }
    Ok(known)
}

/// Reconcile the presented chain against a user's stored history: fold the
/// **union** of the two so the server's fuller knowledge wins over what a
/// device chooses to present — a device cannot hide a revocation (or smuggle
/// in a conflicting event) by omitting what the server already knows. Require
/// the connecting device still authorized, persist the genuinely-new events
/// (deduplicated by hash), and refresh the `devices.user_id` /
/// `users.root_device_key` projections. Returns the folded state; the caller
/// commits.
async fn reconcile(
    tx: &mut SqliteTransaction<'_>,
    user_id: UserId,
    public_key: &[u8],
    presented_chain: &[IdentityEvent],
    now: i64,
) -> Result<ChainState> {
    let stored = load_stored_events(tx, user_id).await?;
    let stored_hashes: HashSet<Vec<u8>> = stored.iter().map(|e| e.event_hash()).collect();
    let new_events: Vec<IdentityEvent> = presented_chain
        .iter()
        .filter(|e| !stored_hashes.contains(&e.event_hash()))
        .cloned()
        .collect();

    let mut combined = stored;
    combined.extend(new_events.iter().cloned());
    let state = fold(&combined).context("fold reconciled identity history")?;
    if !state.authorized.contains(public_key) {
        // The device is authorized in its own presented chain but not in the
        // server's fuller history (e.g. it was un-paired after this chain was
        // cut). The server's history is authoritative.
        bail!("connecting device is not authorized in the server's history");
    }

    // Persist the genuinely-new events.
    for event in &new_events {
        store_event(tx, user_id, event, now).await?;
    }

    // Transfer commitments come from the presented chain's genesis events; a
    // device whose genesis is already stored keeps its committed key.
    let mut commitments: HashMap<&[u8], &[u8]> = HashMap::new();
    for event in presented_chain {
        if let IdentityEvent::Genesis {
            device_key,
            transfer_commitment,
        } = event
        {
            commitments.insert(device_key.as_slice(), transfer_commitment.as_slice());
        }
    }

    // Refresh the device projections for every authorized device.
    for device in &state.authorized {
        let transfer_key = commitments.get(device.as_slice()).copied();
        sqlx::query(
            "INSERT INTO devices (public_key, user_id, transfer_key, registered_at) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT(public_key) DO UPDATE SET \
               user_id = excluded.user_id, \
               transfer_key = COALESCE(excluded.transfer_key, devices.transfer_key)",
        )
        .bind(device)
        .bind(user_id as i64)
        .bind(transfer_key)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }

    // The fold is authoritative: drop the user link for any device that is no
    // longer authorized (an earlier fold associated it). Keep the row — its
    // committed transfer key is a historical fact — but clear `user_id` so the
    // projection matches the fold instead of drifting from it.
    let associated: Vec<Vec<u8>> = sqlx::query("SELECT public_key FROM devices WHERE user_id = ?")
        .bind(user_id as i64)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|row| row.get::<Vec<u8>, _>("public_key"))
        .collect();
    for key in associated {
        if !state.authorized.contains(&key) {
            sqlx::query("UPDATE devices SET user_id = NULL WHERE public_key = ?")
                .bind(&key)
                .execute(&mut **tx)
                .await?;
        }
    }

    // Refresh the user's cached root projection.
    sqlx::query("UPDATE users SET root_device_key = ? WHERE id = ?")
        .bind(state.root.as_slice())
        .bind(user_id as i64)
        .execute(&mut **tx)
        .await?;

    Ok(state)
}

/// The user a presented identity resolves to, if any.
///
/// Resolution is presented-chain-driven, in order:
///
/// 1. The canonical record: the user whose current root (`users.root_device_key`)
///    is the presented chain's root. A virtual device paired into several
///    identities presents one of them per connection and resolves to that one;
///    a device that owns its identity resolves to it even when the `devices`
///    projection points elsewhere (the projection is a last-fold-wins cache,
///    moved by whichever identity the device presented last).
/// 2. The connecting device's associated user, but only when the presented
///    chain descends from that user's identity: it contains the origin genesis
///    of the user's stored history. This is the stale-client path — an identity
///    that migrated its root while a device was offline, and that device's
///    pre-migration chain or a continuation of it, still belongs to that user.
///    The origin requirement is what keeps a fragment of a foreign history — a
///    chain sharing only some devices — from resolving into the associated
///    user and dragging its root along.
///
/// Returns `None` when the identity is unknown — the caller decides whether to
/// register it ([`register_identity`]) or report it ([`Resolution::Unknown`]).
async fn resolve_user(
    tx: &mut SqliteTransaction<'_>,
    state: &ChainState,
    connecting: &[u8],
    presented: &[IdentityEvent],
) -> Result<Option<UserId>> {
    // 1. The presented chain's root is some user's current root.
    if let Some(user_id) = lookup_root_user(tx, state.root.as_slice()).await? {
        return Ok(Some(user_id));
    }
    // 2. The connecting device's user, for a chain that descends from them.
    if let Some(user_id) = lookup_device_user(tx, connecting).await? {
        if chain_descends_from_stored(tx, user_id, presented).await? {
            return Ok(Some(user_id));
        }
    }
    Ok(None)
}

/// Create the user rooted at the folded root. Idempotent with respect to the
/// identity: a concurrent registration that won the race is resolved to rather
/// than duplicated — the UNIQUE index on `root_device_key` makes the insert
/// lose-able, and a lost insert re-resolves to the winner's user.
async fn create_user(
    tx: &mut SqliteTransaction<'_>,
    state: &ChainState,
    now: i64,
) -> Result<UserId> {
    // Make sure the root device row exists.
    sqlx::query("INSERT OR IGNORE INTO devices (public_key, registered_at) VALUES (?, ?)")
        .bind(state.root.as_slice())
        .bind(now)
        .execute(&mut **tx)
        .await?;

    // Bootstrap: the very first user on a fresh server becomes admin; everyone
    // else is a member. (The proper admin model — a setup page and root-device
    // assignment — lands with the admin slice.)
    let existing_users: i64 = sqlx::query("SELECT COUNT(*) AS n FROM users")
        .fetch_one(&mut **tx)
        .await?
        .get("n");

    let inserted =
        sqlx::query("INSERT OR IGNORE INTO users (root_device_key, created_at) VALUES (?, ?)")
            .bind(state.root.as_slice())
            .bind(now)
            .execute(&mut **tx)
            .await?;
    if inserted.rows_affected() == 0 {
        // A concurrent registration created this user first; resolve to it.
        return lookup_root_user(tx, state.root.as_slice())
            .await?
            .ok_or_else(|| anyhow!("the root user vanished after a registration conflict"));
    }
    let user_id = inserted.last_insert_rowid() as u64;

    let role = if existing_users == 0 {
        "admin"
    } else {
        "member"
    };
    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES (?, (SELECT id FROM roles WHERE name = ?))")
        .bind(user_id as i64)
        .bind(role)
        .execute(&mut **tx)
        .await?;

    // Waiting room (M5): with the setting on, a brand-new user waits for admin
    // approval instead of joining directly. The bootstrap admin is never held.
    if existing_users > 0 {
        let waiting_room: Option<String> =
            sqlx::query("SELECT value FROM settings WHERE key = 'waiting_room'")
                .fetch_optional(&mut **tx)
                .await?
                .map(|r| r.get("value"));
        if waiting_room.as_deref() == Some("1") {
            sqlx::query(
                "INSERT INTO pending_users (user_id, requested_at, status) VALUES (?, ?, 'pending')",
            )
            .bind(user_id as i64)
            .bind(now)
            .execute(&mut **tx)
            .await?;
        }
    }

    Ok(user_id)
}

/// The user whose current root is this device — the canonical record of which
/// identity a root device owns.
async fn lookup_root_user(tx: &mut SqliteTransaction<'_>, root: &[u8]) -> Result<Option<UserId>> {
    let row = sqlx::query("SELECT id FROM users WHERE root_device_key = ? ORDER BY id LIMIT 1")
        .bind(root)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|r| r.get::<i64, _>("id") as u64))
}

/// The user the connecting device is currently associated with — the cached
/// `devices.user_id` projection, last fold wins.
async fn lookup_device_user(
    tx: &mut SqliteTransaction<'_>,
    device: &[u8],
) -> Result<Option<UserId>> {
    let row =
        sqlx::query("SELECT user_id FROM devices WHERE public_key = ? AND user_id IS NOT NULL")
            .bind(device)
            .fetch_optional(&mut **tx)
            .await?;
    Ok(row.map(|r| r.get::<i64, _>("user_id") as u64))
}

/// Does the presented chain descend from `user_id`'s stored history? It does
/// when it contains the origin genesis of that history — the genesis the fold
/// bootstrapped the user's root with. A chain without it shares only a
/// fragment of the user's history (some device the user happens to know) and
/// must not resolve into it.
async fn chain_descends_from_stored(
    tx: &mut SqliteTransaction<'_>,
    user_id: UserId,
    presented: &[IdentityEvent],
) -> Result<bool> {
    let stored = load_stored_events(tx, user_id).await?;
    let origin = stored.iter().find_map(|e| match e {
        IdentityEvent::Genesis { .. } => Some(e.event_hash()),
        _ => None,
    });
    Ok(match origin {
        Some(origin) => presented.iter().any(|e| e.event_hash() == origin),
        None => false,
    })
}

/// The user's stored chain in acceptance (`id`) order — the order the fold
/// replays, which is the order the server accepted the events.
async fn load_stored_events(
    tx: &mut SqliteTransaction<'_>,
    user_id: UserId,
) -> Result<Vec<IdentityEvent>> {
    let rows = sqlx::query("SELECT event FROM pairing_chain WHERE user_id = ? ORDER BY id ASC")
        .bind(user_id as i64)
        .fetch_all(&mut **tx)
        .await?;
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        let blob: Vec<u8> = row.get("event");
        let event: IdentityEvent =
            bincode::deserialize(&blob).context("deserialize stored identity event")?;
        events.push(event);
    }
    Ok(events)
}

async fn store_event(
    tx: &mut SqliteTransaction<'_>,
    user_id: UserId,
    event: &IdentityEvent,
    now: i64,
) -> Result<()> {
    let hash = event.event_hash();
    let blob = bincode::serialize(event).context("serialize identity event")?;
    sqlx::query(
        "INSERT OR IGNORE INTO pairing_chain (user_id, event_hash, event, version, accepted_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(user_id as i64)
    .bind(hash.as_slice())
    .bind(blob.as_slice())
    .bind(CHAIN_VERSION)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Apply a pushed identity event to a user's stored history — the live path
/// for an un-pair (M9.5). The fold of the union of the stored history and the
/// event is authoritative: the event is persisted when it is new, and the
/// `user_id` projection of any device the fold no longer authorizes is dropped
/// (its row and committed transfer key stay as history). An event that does not
/// fold against the stored history — a stale parent, a bad signature, an
/// unauthorized signer — is rejected, so a device cannot smuggle in a
/// revocation the server has not seen. Returns the resulting chain state.
pub async fn apply_event(
    pool: &SqlitePool,
    user_id: UserId,
    event: &IdentityEvent,
) -> Result<ChainState> {
    let now = now_millis();
    let mut tx = pool.begin().await?;

    let stored = load_stored_events(&mut tx, user_id).await?;
    let already_stored = stored.iter().any(|e| e.event_hash() == event.event_hash());
    if already_stored {
        // Already known (pushed before, or presented at connect): nothing new to
        // apply; return the current authoritative state so the push is idempotent.
        let state = fold(&stored).context("fold stored identity history")?;
        return Ok(state);
    }

    let mut combined = stored;
    combined.push(event.clone());
    // The fold validates the event against the stored history (signatures,
    // acceptance-time authorization, the target not being the root) and rejects
    // it if it does not chain cleanly.
    let state = fold(&combined).context("fold stored identity history with the pushed event")?;

    store_event(&mut tx, user_id, event, now).await?;

    // Drop the user link of any device the fold no longer authorizes (the
    // un-paired device); keep its row — its committed transfer key is a
    // historical fact — but clear `user_id` so the projection matches the fold.
    // This mirrors the reconciliation in `reconcile`.
    let associated: Vec<Vec<u8>> = sqlx::query("SELECT public_key FROM devices WHERE user_id = ?")
        .bind(user_id as i64)
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|row| row.get::<Vec<u8>, _>("public_key"))
        .collect();
    for key in associated {
        if !state.authorized.contains(&key) {
            sqlx::query("UPDATE devices SET user_id = NULL WHERE public_key = ?")
                .bind(&key)
                .execute(&mut *tx)
                .await?;
        }
    }

    tx.commit().await?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use harmony_crypto::{generate_signing_key, public_key_bytes, sign, DeviceSigningKey};

    use super::*;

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

    /// A pairing merge-commit joining `a` and `b` with `root` named, co-signed.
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

    /// An un-pair of `target` signed by `signer`.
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

    /// A fresh temp DB + pool. The tempdir is returned so it outlives the pool.
    async fn test_pool() -> (tempfile::TempDir, SqlitePool) {
        let tmp = tempfile::tempdir().unwrap();
        let db = crate::db::Db::connect(&format!("sqlite://{}", tmp.path().join("t.db").display()))
            .await
            .unwrap();
        (tmp, db.pool().clone())
    }

    /// The full handshake semantics for the key-server tests: resolve the
    /// presented identity, registering it when unknown. Mirrors what the
    /// handshake and the client's explicit consent now do together; the
    /// production path splits this into `resolve_identity` and
    /// `register_identity`.
    async fn authenticate(
        pool: &SqlitePool,
        public_key: &[u8],
        chain: &[IdentityEvent],
    ) -> Result<(UserId, ChainState)> {
        match resolve_identity(pool, public_key, chain).await? {
            Resolution::Known(user_id, state) => Ok((user_id, state)),
            Resolution::Unknown => register_identity(pool, public_key, chain).await,
        }
    }

    #[tokio::test]
    async fn a_new_device_registers_and_creates_a_user() {
        let (_tmp, pool) = test_pool().await;
        let d1 = Device::new();

        let (user_id, state) = authenticate(&pool, &d1.public, &[genesis(&d1)])
            .await
            .unwrap();

        assert_eq!(state.root, d1.public);
        assert!(state.authorized.contains(&d1.public));

        // The device projection links d1 to the new user.
        let row = sqlx::query("SELECT user_id FROM devices WHERE public_key = ?")
            .bind(&d1.public)
            .fetch_one(&pool)
            .await
            .unwrap();
        let linked: Option<i64> = row.get("user_id");
        assert_eq!(linked, Some(user_id as i64));
    }

    #[tokio::test]
    async fn a_paired_device_joins_the_same_user() {
        let (_tmp, pool) = test_pool().await;
        let d1 = Device::new();
        let d2 = Device::new();

        let (user1, _) = authenticate(&pool, &d1.public, &[genesis(&d1)])
            .await
            .unwrap();

        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let pair = pairing(&d1, &d2, &d1, &g1.event_hash(), &g2.event_hash());
        let chain = vec![g1, g2, pair];
        let (user2, state) = authenticate(&pool, &d2.public, &chain).await.unwrap();

        assert_eq!(user1, user2, "d2 joins d1's user");
        assert_eq!(state.root, d1.public);
        assert!(state.authorized.contains(&d1.public));
        assert!(state.authorized.contains(&d2.public));
    }

    #[tokio::test]
    async fn a_device_hiding_a_revocation_is_rejected() {
        let (_tmp, pool) = test_pool().await;
        let d1 = Device::new();
        let d2 = Device::new();

        // d1 registers, pairs d2, then un-pairs d2 — all accepted and stored.
        authenticate(&pool, &d1.public, &[genesis(&d1)])
            .await
            .unwrap();
        let g1 = genesis(&d1);
        let g2 = genesis(&d2);
        let pair = pairing(&d1, &d2, &d1, &g1.event_hash(), &g2.event_hash());
        let chain_ab = vec![g1.clone(), g2.clone(), pair.clone()];
        authenticate(&pool, &d2.public, &chain_ab).await.unwrap();

        let unpair_evt = unpair(&d1, &d2, &pair.event_hash());
        let chain_unpaired = vec![g1.clone(), g2.clone(), pair.clone(), unpair_evt.clone()];
        let (_, state) = authenticate(&pool, &d1.public, &chain_unpaired)
            .await
            .unwrap();
        assert!(!state.authorized.contains(&d2.public), "d2 is un-paired");

        // d2 reconnects with the chain WITHOUT the un-pair, hoping the server
        // only sees what it is shown. The server's stored history is
        // authoritative, so d2 is rejected.
        let err = authenticate(&pool, &d2.public, &chain_ab)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not authorized"),
            "expected an authorization rejection, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn an_unauthorized_connecting_device_is_rejected() {
        let (_tmp, pool) = test_pool().await;
        let d1 = Device::new();
        let stranger = Device::new();

        // d1 registers alone.
        authenticate(&pool, &d1.public, &[genesis(&d1)])
            .await
            .unwrap();

        // The stranger presents d1's genesis but is not in it: not authorized.
        let err = authenticate(&pool, &stranger.public, &[genesis(&d1)])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not authorized"));
    }

    #[tokio::test]
    async fn the_waiting_room_holds_new_users_pending() {
        let (_tmp, pool) = test_pool().await;
        // Turn the waiting room on.
        sqlx::query("INSERT INTO settings (key, value) VALUES ('waiting_room', '1')")
            .execute(&pool)
            .await
            .unwrap();

        // The bootstrap admin is never pending.
        let d1 = Device::new();
        let (admin_id, _) = authenticate(&pool, &d1.public, &[genesis(&d1)])
            .await
            .unwrap();
        let pending: i64 = sqlx::query("SELECT COUNT(*) AS n FROM pending_users")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(pending, 0, "the bootstrap admin is not pending");

        // A second, unrelated user arrives while the waiting room is on: held.
        let d2 = Device::new();
        let (user2, _) = authenticate(&pool, &d2.public, &[genesis(&d2)])
            .await
            .unwrap();
        assert_ne!(user2, admin_id);
        let row = sqlx::query("SELECT status FROM pending_users WHERE user_id = ?")
            .bind(user2 as i64)
            .fetch_one(&pool)
            .await
            .unwrap();
        let status: String = row.get("status");
        assert_eq!(status, "pending", "the new user awaits approval");

        // Their role is the baseline member, not admin.
        let role: String = sqlx::query(
            "SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = ?",
        )
        .bind(user2 as i64)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("name");
        assert_eq!(role, "member");
    }
}

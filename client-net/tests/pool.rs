//! Multi-server pool integration tests (desktop transport).
//!
//! The web pool differs only in socket plumbing and is exercised in the browser;
//! these run on the host against real servers, so they cover the desktop pool.

use anyhow::Result;
use harmony_client_lib::{setup_device, ConnectionEvent};
use harmony_client_net::{ServerPool, ServerRegistry};
use harmony_server::{db::Db, AppState};
use sqlx::sqlite::SqliteConnectOptions;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::timeout;

/// How long to wait for any single step, so a hang fails loudly.
const STEP: Duration = Duration::from_secs(5);

/// Confirm every pending join: the app would prompt the user before joining a
/// server; the test consents directly so each connection reaches a confirmed
/// identity and the server's first pushes flow.
async fn confirm_joins(pool: &mut ServerPool) -> Result<()> {
    for id in pool.server_ids().collect::<Vec<_>>() {
        if let Some(conn) = pool.conn_mut(id) {
            if conn.is_identity_unknown() {
                timeout(STEP, conn.register_identity())
                    .await
                    .expect("register timed out")?;
            }
        }
    }
    Ok(())
}

/// Spawn a fresh harmony server on an ephemeral port; return its address.
async fn spawn_server(tmp: &tempfile::TempDir, name: &str) -> Result<SocketAddr> {
    let db_path = tmp.path().join(format!("{name}.db"));
    let db = Db::from_options(
        SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true),
    )
    .await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = AppState::new(db, 256);
    tokio::spawn(harmony_server::serve(listener, state));
    Ok(addr)
}

#[tokio::test]
async fn a_pool_connects_to_every_server_and_tags_events_by_server() -> Result<()> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let addr_a = spawn_server(&tmp, "a").await?;
    let addr_b = spawn_server(&tmp, "b").await?;

    let mut registry = ServerRegistry::new();
    let id_a = registry.add("alpha", addr_a.to_string());
    let id_b = registry.add("beta", addr_b.to_string());

    let device = setup_device(b"a client-net pool secret");
    let mut pool = timeout(STEP, ServerPool::connect_all(&registry, device))
        .await
        .expect("connect_all timed out")?;
    confirm_joins(&mut pool).await?;

    // Both servers are connected, each an unrelated user for this device.
    assert!(pool.conn(id_a).is_some(), "connected to server A");
    assert!(pool.conn(id_b).is_some(), "connected to server B");
    assert!(pool.user_id(id_a).is_some(), "server A assigned a user");
    assert!(pool.user_id(id_b).is_some(), "server B assigned a user");

    // Each fresh server pushed a reconnect summary right after the handshake;
    // the pool surfaces both, tagged with the server each came from.
    let mut seen = HashSet::new();
    for _ in 0..8 {
        if seen.len() == 2 {
            break;
        }
        let (id, event) = timeout(STEP, pool.next_event())
            .await
            .expect("next_event timed out")?;
        match event {
            ConnectionEvent::SyncSummaryReceived { .. }
            | ConnectionEvent::HandlesReceived { .. } => {
                seen.insert(id);
            }
            other => panic!(
                "a fresh server's first pushes are the reconnect summary and handle list, got {other:?}"
            ),
        }
    }
    assert!(seen.contains(&id_a), "saw an event tagged with server A");
    assert!(seen.contains(&id_b), "saw an event tagged with server B");
    Ok(())
}

#[tokio::test]
async fn a_pool_can_join_servers_after_starting_empty() -> Result<()> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let addr_a = spawn_server(&tmp, "a").await?;
    let addr_b = spawn_server(&tmp, "b").await?;

    // Start with an empty registry, then join servers one at a time — the
    // "join a server" path a running client uses.
    let device = setup_device(b"a client-net pool secret");
    let mut registry = ServerRegistry::new();
    let mut pool = timeout(STEP, ServerPool::connect_all(&registry, device.clone()))
        .await
        .expect("connect_all timed out")?;
    assert_eq!(pool.server_ids().count(), 0, "the pool started empty");

    let id_a = registry.add("alpha", addr_a.to_string());
    let id_b = registry.add("beta", addr_b.to_string());
    timeout(
        STEP,
        pool.connect_one(registry.get(id_a).expect("entry a"), &device),
    )
    .await
    .expect("connect_one A timed out")?;
    timeout(
        STEP,
        pool.connect_one(registry.get(id_b).expect("entry b"), &device),
    )
    .await
    .expect("connect_one B timed out")?;
    confirm_joins(&mut pool).await?;

    assert!(pool.conn(id_a).is_some(), "joined server A");
    assert!(pool.conn(id_b).is_some(), "joined server B");

    let mut seen = HashSet::new();
    for _ in 0..8 {
        if seen.len() == 2 {
            break;
        }
        let (id, event) = timeout(STEP, pool.next_event())
            .await
            .expect("next_event timed out")?;
        match event {
            ConnectionEvent::SyncSummaryReceived { .. }
            | ConnectionEvent::HandlesReceived { .. } => {
                seen.insert(id);
            }
            other => panic!(
                "a freshly joined server's first pushes are the reconnect summary and handle list, got {other:?}"
            ),
        }
    }
    assert!(seen.contains(&id_a), "saw an event tagged with server A");
    assert!(seen.contains(&id_b), "saw an event tagged with server B");
    Ok(())
}

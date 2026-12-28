//! Desktop voice e2e: two clients, one server, the real signaling path and
//! the real codec chain — everything the standalone spike could not cover.
//!
//! The mesh *policy* (glare, dedup, unknown-peer signals) has its own unit
//! tests in `voice/mod.rs`; this test drives the two backends directly and
//! checks the pieces that only exist once the backends ride real
//! connections: signals crossing the server's relay in order, offer/answer
//! over the wire, payload-type resolution after negotiation, and encoded
//! Opus arriving at the far side's playback ring. The mic is fed
//! synthetically through the test seam — no audio hardware, no permissions.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use harmony_client_lib::{setup_device, ConnectionEvent};
use harmony_client_net::{DesktopConnection, DesktopVoiceBackend, VoiceBackend};
use harmony_protocol::UserId;
use harmony_server::{db::Db, AppState};
use sqlx::sqlite::SqliteConnectOptions;
use tokio::net::TcpListener;

/// How long to wait for any single step, so a hang fails loudly.
const STEP: Duration = Duration::from_secs(10);
/// Negotiation plus a few Opus frames over loopback should be quick; this
/// bounds the wait so a failure fails rather than hangs.
const AUDIO_DEADLINE: Duration = Duration::from_secs(30);

/// Spawn a fresh harmony server on an ephemeral port; return its address.
async fn spawn_server(tmp: &tempfile::TempDir) -> Result<SocketAddr> {
    let db_path = tmp.path().join("voice.db");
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

/// 20 ms of 48 kHz mono sine — synthetic "speech" for the capture path, at
/// the cadence the capture task consumes it.
fn sine_20ms(phase: &mut f64) -> Vec<f32> {
    (0..960)
        .map(|_| {
            let v = (440.0 * 2.0 * std::f64::consts::PI * *phase).sin() as f32 * 0.3;
            *phase += 1.0 / 48_000.0;
            v.clamp(-1.0, 1.0)
        })
        .collect()
}

/// Fold a server event into the far backend's signaling. With two clients on
/// one voice channel every relayed signal is addressed to the peer, so the
/// mesh check the session would perform reduces to "it is the peer's signal".
async fn route(
    event: &ConnectionEvent,
    backend: &mut DesktopVoiceBackend,
    peer: UserId,
) -> Result<()> {
    if let ConnectionEvent::SignalReceived { from, payload, .. } = event {
        assert_eq!(*from, peer, "a signal arrived from a stranger");
        backend.handle_signal(*from, payload).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_desktop_clients_exchange_voice_audio() -> Result<()> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let addr = spawn_server(&tmp).await?;

    let mut conn_a = DesktopConnection::connect(addr, setup_device(b"voice e2e client a")).await?;
    let mut conn_b = DesktopConnection::connect(addr, setup_device(b"voice e2e client b")).await?;
    let a_id = conn_a.user_id();
    let b_id = conn_b.user_id();

    // A voice channel both clients join. The join is confirmed by the
    // broadcast, so wait for the member rosters to converge.
    let channel = conn_a.create_channel("voice", "voice").await?.id;
    conn_a.voice_join(channel).await?;
    conn_b.voice_join(channel).await?;
    let mut converged = false;
    for _ in 0..(STEP.as_millis() / 50) {
        let (members_a, members_b) =
            tokio::try_join!(conn_a.voice_members(channel), conn_b.voice_members(channel))?;
        if members_a.contains(&b_id) && members_b.contains(&a_id) {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(converged, "the voice rosters never converged");

    // One backend per client, signaling through its connection's relay. The
    // mesh is tiny and fixed, so the test applies the session's rules inline
    // (the lower user id offers) rather than through `VoiceSession` — the
    // policy has its own unit tests.
    let mut backend_a =
        DesktopVoiceBackend::new_for_tests(conn_a.voice_signal_handle(channel), vec![])?;
    let mut backend_b =
        DesktopVoiceBackend::new_for_tests(conn_b.voice_signal_handle(channel), vec![])?;
    backend_a.add_peer(b_id).await?;
    backend_b.add_peer(a_id).await?;
    if a_id < b_id {
        backend_a.offer(b_id).await;
    } else {
        backend_b.offer(a_id).await;
    }

    // Drive both connections until decoded audio sits in B's playback ring:
    // relay each side's signals into the far backend and feed A's mic at the
    // Opus cadence.
    let mut phase = 0.0f64;
    let deadline = Instant::now() + AUDIO_DEADLINE;
    let mut buffered = 0;
    while Instant::now() < deadline {
        buffered = backend_b.playback_samples(a_id);
        if buffered > 0 {
            break;
        }
        tokio::select! {
            event = conn_a.next_event() => {
                // Signals arriving on A's connection come from B, and A's
                // backend applies them.
                route(&event?, &mut backend_a, b_id).await?;
            }
            event = conn_b.next_event() => {
                route(&event?, &mut backend_b, a_id).await?;
            }
            _ = tokio::time::sleep(Duration::from_millis(20)) => {
                backend_a.push_mic_samples(&sine_20ms(&mut phase));
            }
        }
    }
    assert!(
        buffered > 0,
        "no decoded audio reached B's playback ring within {AUDIO_DEADLINE:?}"
    );

    // Leaving closes both sessions; the rosters converge back.
    backend_a.shutdown().await;
    backend_b.shutdown().await;
    Ok(())
}

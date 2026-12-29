//! Live desktop voice acceptance harness: two clients on real audio devices,
//! one server, the full production audio path.
//!
//! Unlike `tests/voice.rs` (synthetic mic through a test seam), this runs the
//! real [`DesktopVoiceBackend::new`]: the actual microphone feeds the capture
//! task and the actual speaker plays the decoded audio. Both clients share
//! this machine's devices, so it behaves like two computers in the same room:
//! speak into the microphone and you should hear your own voice come back
//! through the speaker with a little latency (keep the volume moderate to
//! avoid howling).
//!
//! Run: `cargo run -p harmony-client-net --example voice_accept`
//! (macOS asks for microphone permission the first time.)
//!
//! `--mute-b` runs one-sided: participant B sends nothing, so the only audio
//! in the room is A's microphone played back through B's speaker — the
//! control for the double-playback reverb question (one machine hosts both
//! participants and shares one microphone, so the default run hears the mic
//! twice, at slightly different latencies).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use harmony_client_lib::{setup_device, ConnectionEvent};
use harmony_client_net::{DesktopConnection, DesktopVoiceBackend, VoiceBackend};
use harmony_protocol::UserId;
use harmony_server::{db::Db, AppState};
use tokio::net::TcpListener;

/// How long the rosters may take to converge after the joins.
const ROSTER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the session runs, so there is a window to speak and listen.
const RUN_SECONDS: u64 = 60;
/// How often the harness reports decoded-audio flow.
const REPORT_EVERY: Duration = Duration::from_secs(2);

/// Spawn a fresh harmony server on an ephemeral port; return its address.
async fn spawn_server() -> Result<SocketAddr> {
    let db = Db::from_options(
        sqlx::sqlite::SqliteConnectOptions::new()
            .in_memory(true)
            .create_if_missing(true),
    )
    .await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = AppState::new(db, 256);
    tokio::spawn(harmony_server::serve(listener, state));
    Ok(addr)
}

/// Fold a server event into the far backend's signaling. With two clients on
/// one voice channel every relayed signal is addressed to the peer.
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

#[tokio::main]
async fn main() -> Result<()> {
    // `--mute-b` runs one-sided: participant B sends nothing, so the only
    // audio in the room is A's microphone played back through B's speaker —
    // the control for the double-playback reverb question.
    let mute_b = std::env::args().any(|arg| arg == "--mute-b");

    let addr = spawn_server().await?;
    println!("voice acceptance: server at {addr}");

    let mut conn_a =
        DesktopConnection::connect(addr, setup_device(b"voice acceptance client a")).await?;
    let mut conn_b =
        DesktopConnection::connect(addr, setup_device(b"voice acceptance client b")).await?;
    // Fresh clients on a fresh server: give the explicit consent a new identity
    // needs (the join prompt's confirmation, stood in for here).
    if conn_a.is_identity_unknown() {
        conn_a.register_identity().await?;
    }
    if conn_b.is_identity_unknown() {
        conn_b.register_identity().await?;
    }
    let a_id = conn_a.user_id().unwrap();
    let b_id = conn_b.user_id().unwrap();

    // A voice channel both clients join; the join is confirmed by the
    // broadcast, so wait for the member rosters to converge.
    let channel = conn_a.create_channel("voice", "voice").await?.id;
    conn_a.voice_join(channel).await?;
    conn_b.voice_join(channel).await?;
    let mut converged = false;
    for _ in 0..(ROSTER_TIMEOUT.as_millis() / 50) {
        let (members_a, members_b) =
            tokio::try_join!(conn_a.voice_members(channel), conn_b.voice_members(channel))?;
        if members_a.contains(&b_id) && members_b.contains(&a_id) {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::ensure!(converged, "the voice rosters never converged");
    println!("voice acceptance: rosters converged (a={a_id}, b={b_id}, channel={channel})");

    // The real audio path: microphone capture and speaker playback on both
    // sides. macOS may prompt for microphone permission here.
    let mut backend_a = DesktopVoiceBackend::new(conn_a.voice_signal_handle(channel), vec![])?;
    let mut backend_b = DesktopVoiceBackend::new(conn_b.voice_signal_handle(channel), vec![])?;
    if mute_b {
        backend_b.set_muted(true);
        println!(
            "voice acceptance: participant B is muted (sends nothing) — \
             you should hear the microphone exactly once, through B"
        );
    }
    println!(
        "voice acceptance: audio devices open — SPEAK into the microphone now; \
         you should hear yourself through the speaker"
    );

    // The mesh is tiny and fixed, so the harness applies the session's rules
    // inline (the lower user id offers) rather than through `VoiceSession`.
    backend_a.add_peer(b_id).await?;
    backend_b.add_peer(a_id).await?;
    if a_id < b_id {
        backend_a.offer(b_id).await;
    } else {
        backend_b.offer(a_id).await;
    }

    let deadline = Instant::now() + Duration::from_secs(RUN_SECONDS);
    let mut last_report = Instant::now();
    let mut last_total = 0u64;
    while Instant::now() < deadline {
        tokio::select! {
            event = conn_a.next_event() => {
                route(&event?, &mut backend_a, b_id).await?;
            }
            event = conn_b.next_event() => {
                route(&event?, &mut backend_b, a_id).await?;
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if last_report.elapsed() >= REPORT_EVERY {
                    let total = backend_b.playback_total(a_id);
                    println!(
                        "voice acceptance: mic RMS {:.4} | B decoded {total} samples \
                         (+{} in {}s)",
                        backend_a.mic_level(),
                        total - last_total,
                        last_report.elapsed().as_secs()
                    );
                    last_total = total;
                    last_report = Instant::now();
                }
            }
        }
    }

    backend_a.shutdown().await;
    backend_b.shutdown().await;
    println!("voice acceptance: done");
    Ok(())
}

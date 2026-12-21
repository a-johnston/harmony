//! Validates the runtime model the WebRTC end-to-end test relies on: a Harmony
//! server and WebSocket test clients coexisting under webrtc's runtime. If this
//! passes, the e2e test's premise (server-relayed signaling driving real
//! `PeerConnection`s in one process) is sound.

use harmony_server::{db::Db, AppState};
use harmony_testing::webrtc::drive;
use harmony_testing::ws::TestClient;
use tokio::net::TcpListener;

#[test]
fn server_and_ws_clients_run_under_webrtc_runtime() {
    drive(async {
        // Fresh temp DB + server on an ephemeral port. `tmp` is kept alive for
        // the life of the async block so the DB file is not unlinked early.
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("spike.db");
        let db = Db::connect(&format!("sqlite://{}", db_path.display())).await?;
        let state = AppState::new(db, 256);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(harmony_server::serve(listener, state));

        // Two clients authenticate; the server is live under this runtime.
        let a = TestClient::connect(addr).await?;
        let b = TestClient::connect(addr).await?;
        assert_ne!(a.user_id, b.user_id, "each device is its own user");

        Ok(())
    });
}

use anyhow::{Context, Result};
use harmony_protocol::TurnServer;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let mut args = std::env::args().skip(1);
    // `harmony-server backup <dest>` takes an online, consistent snapshot of
    // the database and exits, so it can run by hand or from cron while the
    // server keeps serving.
    if args.next().as_deref() == Some("backup") {
        let dest = args
            .next()
            .context("usage: harmony-server backup <destination>")?;
        let db_url = std::env::var("HARMONY_DB").unwrap_or_else(|_| "harmony.db".into());
        return harmony_server::db::backup(&db_url, &dest).await;
    }

    let db_url = std::env::var("HARMONY_DB").unwrap_or_else(|_| "harmony.db".into());
    let addr = std::env::var("HARMONY_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());

    let db = harmony_server::db::Db::connect(&db_url).await?;
    let mut state = harmony_server::AppState::new(db, 256);

    // Optional TURN relay for hard-NAT peers. Set HARMONY_TURN_URL (plus
    // HARMONY_TURN_USER / HARMONY_TURN_PASS for an authenticated relay) and the
    // server pushes it to every client on connect; without it clients use STUN
    // only.
    if let Ok(url) = std::env::var("HARMONY_TURN_URL") {
        state.turn_servers.push(TurnServer {
            url,
            username: std::env::var("HARMONY_TURN_USER").ok(),
            credential: std::env::var("HARMONY_TURN_PASS").ok(),
        });
    }

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "harmony server listening");
    harmony_server::serve(listener, state).await
}

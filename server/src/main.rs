use anyhow::{Context, Result};
use std::sync::Arc;
use std::time::Duration;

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

    // Optional TURN relay for hard-NAT peers. coturn runs in its
    // `use-auth-secret` mode; set HARMONY_TURN_URL plus HARMONY_TURN_SECRET
    // (the same secret coturn is configured with) and the server mints a
    // short-lived credential per connection. HARMONY_TURN_TTL overrides the
    // credential lifetime in seconds (default 24h). Without these, clients
    // use STUN only.
    if let (Ok(url), Ok(secret)) = (
        std::env::var("HARMONY_TURN_URL"),
        std::env::var("HARMONY_TURN_SECRET"),
    ) {
        let ttl_secs: u64 = std::env::var("HARMONY_TURN_TTL")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(24 * 60 * 60);
        state.turn_provider = Some(Arc::new(harmony_server::turn::CoturnProvider::new(
            url,
            secret.into_bytes(),
            Duration::from_secs(ttl_secs),
        )));
    }

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "harmony server listening");
    harmony_server::serve(listener, state).await
}

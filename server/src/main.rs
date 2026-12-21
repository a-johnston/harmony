use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let db_url = std::env::var("HARMONY_DB").unwrap_or_else(|_| "harmony.db".into());
    let addr = std::env::var("HARMONY_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());

    let db = harmony_server::db::Db::connect(&db_url).await?;
    let state = harmony_server::AppState::new(db, 256);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "harmony server listening");
    harmony_server::serve(listener, state).await
}

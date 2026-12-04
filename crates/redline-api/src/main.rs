use redline_api::build_router;
use redline_events_sqlite::SqliteEventStore;
use std::{env, net::SocketAddr, path::PathBuf};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = env::var("REDLINE_API_TOKEN")
        .map_err(|_| "REDLINE_API_TOKEN must be set to a strong random token")?;
    if token.len() < 32 {
        return Err("REDLINE_API_TOKEN must contain at least 32 bytes".into());
    }

    let address: SocketAddr = env::var("REDLINE_API_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8765".to_owned())
        .parse()?;
    if !address.ip().is_loopback() {
        return Err("REDLINE_API_ADDR must use a loopback IP address".into());
    }

    let database = env::var_os("REDLINE_EVENTS_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("redline-events.sqlite"));
    let store = SqliteEventStore::open(database)?;
    store.verify_integrity()?;

    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("REDLINE local API listening on http://{address}");
    axum::serve(
        listener,
        build_router(store, token.into_bytes()).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

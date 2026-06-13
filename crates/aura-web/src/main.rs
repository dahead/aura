//! aura-web — HTTP server that exposes the aura PKGBUILD scanner.
//!
//! Endpoints:
//!   GET  /              built-in web UI
//!   POST /api/scan      body {"pkgbuild": "<text>"} -> report JSON
//!   POST /api/scan/aur  body {"name": "<pkg>"}      -> report JSON
//!
//! aura never executes a PKGBUILD (it only parses and runs heuristics), so
//! analyzing untrusted input is safe.

mod api;
mod fetch;

use anyhow::{Context, Result};

const DEFAULT_ADDR: &str = "127.0.0.1:8080";

#[tokio::main]
async fn main() -> Result<()> {
    let addr = resolve_addr();
    let app = api::router();

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind {addr}"))?;

    eprintln!(
        "aura-web - {} listening on http://{addr}",
        env!("CARGO_PKG_VERSION")
    );
    axum::serve(listener, app)
        .await
        .context("server error")?;
    Ok(())
}

/// Bind address: `--addr <a>` arg wins, else `AURA_WEB_ADDR`, else the default.
fn resolve_addr() -> String {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--addr" {
            if let Some(value) = args.next() {
                return value;
            }
        } else if let Some(value) = arg.strip_prefix("--addr=") {
            return value.to_string();
        }
    }
    std::env::var("AURA_WEB_ADDR").unwrap_or_else(|_| DEFAULT_ADDR.to_string())
}

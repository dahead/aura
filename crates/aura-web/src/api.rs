//! HTTP routes and handlers.

use std::time::Duration;

use axum::{
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use aura_core::Report;

use crate::fetch;

/// Maximum accepted request body (1 MiB) — PKGBUILDs are tiny.
const MAX_BODY: usize = 1024 * 1024;
/// Larger body limit for archive uploads (tarballs).
const MAX_ARCHIVE_BODY: usize = 16 * 1024 * 1024;
/// Cap on concurrent in-flight requests.
const MAX_CONCURRENCY: usize = 64;
/// Per-request timeout (returns 408 if exceeded).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Embedded web UI assets (compiled into the binary).
#[derive(RustEmbed)]
#[folder = "static/"]
struct Assets;

/// Builds the application router.
pub fn router() -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/scan", post(scan))
        .route("/api/scan/aur", post(scan_aur))
        .route("/api/scan/url", post(scan_url))
        .route(
            "/api/scan/archive",
            post(scan_archive).layer(DefaultBodyLimit::max(MAX_ARCHIVE_BODY)),
        )
        .fallback(static_asset)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENCY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
}

/// Response envelope: the report plus the analyzed source text, so the UI can
/// render the PKGBUILD with finding lines highlighted for every input mode.
#[derive(Serialize)]
struct ScanResponse {
    report: Report,
    pkgbuild: String,
}

#[derive(Deserialize)]
struct ScanRequest {
    pkgbuild: String,
}

#[derive(Deserialize)]
struct AurRequest {
    name: String,
}

#[derive(Deserialize)]
struct UrlRequest {
    url: String,
}

async fn index() -> Response {
    serve_asset("index.html")
}

/// Serves an embedded static asset for any unmatched path.
async fn static_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    serve_asset(path)
}

fn serve_asset(path: &str) -> Response {
    match Assets::get(path) {
        Some(file) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            (
                [(header::CONTENT_TYPE, mime.as_ref())],
                file.data.into_owned(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

/// Scans pasted/uploaded PKGBUILD text.
async fn scan(Json(req): Json<ScanRequest>) -> Result<Json<ScanResponse>, AppError> {
    let pkgbuild = req.pkgbuild;
    let report = tokio::task::spawn_blocking({
        let pkgbuild = pkgbuild.clone();
        move || aura_core::scan("(pasted)", &pkgbuild, Vec::new())
    })
    .await
    .map_err(AppError::task)?
    .map_err(|e| AppError::new(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(ScanResponse { report, pkgbuild }))
}

/// Loads a PKGBUILD from the AUR by package name and scans it.
async fn scan_aur(Json(req): Json<AurRequest>) -> Result<Json<ScanResponse>, AppError> {
    let loaded = tokio::task::spawn_blocking(move || aura_core::input::aur::load(&req.name))
        .await
        .map_err(AppError::task)?
        .map_err(|e| AppError::new(StatusCode::BAD_GATEWAY, e))?;
    scan_loaded(loaded.source_name, loaded.content, loaded.extra_scripts).await
}

/// Fetches a PKGBUILD from an allowlisted URL and scans it.
async fn scan_url(Json(req): Json<UrlRequest>) -> Result<Json<ScanResponse>, AppError> {
    // AUR package URLs are routed through the regular AUR fetch.
    if let Some(name) = fetch::detect_aur_package(&req.url) {
        let loaded = tokio::task::spawn_blocking(move || aura_core::input::aur::load(&name))
            .await
            .map_err(AppError::task)?
            .map_err(|e| AppError::new(StatusCode::BAD_GATEWAY, e))?;
        return scan_loaded(loaded.source_name, loaded.content, loaded.extra_scripts).await;
    }

    let url = req.url;
    let pkgbuild = tokio::task::spawn_blocking({
        let url = url.clone();
        move || fetch::fetch_pkgbuild(&url)
    })
    .await
    .map_err(AppError::task)?
    .map_err(|e| AppError::new(StatusCode::BAD_REQUEST, e))?;
    scan_loaded(format!("url:{url}"), pkgbuild, Vec::new()).await
}

/// Scans an uploaded archive (.tar.gz/.tar.zst/.tar.xz) — extracts the PKGBUILD
/// and any install scripts and scans them together.
async fn scan_archive(body: Bytes) -> Result<Json<ScanResponse>, AppError> {
    let loaded = tokio::task::spawn_blocking(move || {
        aura_core::archive::load_archive("(upload)", body.as_ref())
    })
    .await
    .map_err(AppError::task)?
    .map_err(|e| AppError::new(StatusCode::BAD_REQUEST, e))?;
    scan_loaded(loaded.source_name, loaded.content, loaded.extra_scripts).await
}

/// Shared tail: analyze already-loaded content and build the envelope.
async fn scan_loaded(
    source: String,
    pkgbuild: String,
    extra_scripts: Vec<(String, String)>,
) -> Result<Json<ScanResponse>, AppError> {
    let report = tokio::task::spawn_blocking({
        let pkgbuild = pkgbuild.clone();
        move || aura_core::scan(source, &pkgbuild, extra_scripts)
    })
    .await
    .map_err(AppError::task)?
    .map_err(|e| AppError::new(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(ScanResponse { report, pkgbuild }))
}

/// An error response carrying an HTTP status and a message.
struct AppError {
    status: StatusCode,
    message: String,
}

impl AppError {
    fn new(status: StatusCode, err: anyhow::Error) -> Self {
        AppError {
            status,
            message: format!("{err:#}"),
        }
    }

    fn task(err: tokio::task::JoinError) -> Self {
        AppError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("task failed: {err}"),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt; // for `oneshot`

    async fn post_json(uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let resp = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn scan_returns_envelope_and_flags_supplychain() {
        let pkgbuild = "pkgname=x\npackage(){ npm install -g evil; }\n";
        let (status, json) = post_json("/api/scan", json!({ "pkgbuild": pkgbuild })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["pkgbuild"], pkgbuild);
        let ids: Vec<&str> = json["report"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap())
            .collect();
        assert!(
            ids.contains(&"supplychain/runtime-package-install"),
            "{json}"
        );
    }

    #[tokio::test]
    async fn scan_clean_has_no_findings() {
        let pkgbuild = "pkgname=x\nbuild(){ make; }\n";
        let (status, json) = post_json("/api/scan", json!({ "pkgbuild": pkgbuild })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["report"]["findings"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn scan_url_rejects_non_allowlisted() {
        let (status, json) =
            post_json("/api/scan/url", json!({ "url": "http://localhost/PKGBUILD" })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(json["error"].is_string(), "{json}");
    }

    fn make_targz(files: &[(&str, &str)]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut enc);
            for (name, content) in files {
                let data = content.as_bytes();
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, name, data).unwrap();
            }
            builder.finish().unwrap();
        }
        enc.finish().unwrap()
    }

    #[tokio::test]
    async fn scan_archive_endpoint_flags_install_payload() {
        let tar = make_targz(&[
            ("pkg/PKGBUILD", "pkgname=x\n"),
            ("pkg/x.install", "post_install() {\n  bun add evil\n}\n"),
        ]);
        let resp = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/scan/archive")
                    .header("content-type", "application/octet-stream")
                    .body(Body::from(tar))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let ids: Vec<&str> = json["report"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap())
            .collect();
        assert!(
            ids.contains(&"supplychain/runtime-package-install"),
            "{json}"
        );
    }

    #[tokio::test]
    async fn serves_embedded_index() {
        let resp = router()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

use std::{
    io::Write,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::UNIX_EPOCH,
};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderName, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use flate2::{write::GzEncoder, Compression};
use serde_json::{json, Value};

use crate::AppState;

const HEADER_X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
const HEADER_REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");
const HEADER_X_FRAME_OPTIONS: HeaderName = HeaderName::from_static("x-frame-options");
const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

fn with_admin_csp(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static(ADMIN_CSP),
    );
    resp
}

const BRAND_ICON_SVG: &str = include_str!("../../admin-web/public/favicon.svg");

/// Unauthenticated brand icon SVG for Citadel app registration and browser favicons.
pub async fn brand_icon() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(HEADER_REFERRER_POLICY, "strict-origin-when-cross-origin")
        .body(Body::from(BRAND_ICON_SVG))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Unauthenticated health check probe for Docker HEALTHCHECK and reverse proxies.
pub async fn healthz() -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "omnivault",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

pub fn content_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json" | "webmanifest") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        _ => "application/octet-stream",
    }
}

fn is_compressible(content_type: &str) -> bool {
    content_type.starts_with("text/")
        || content_type.starts_with("application/javascript")
        || content_type.starts_with("application/json")
        || content_type == "application/wasm"
        || content_type == "image/svg+xml"
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|val| {
            val.split(',').any(|part| {
                part.split(';')
                    .next()
                    .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"))
            })
        })
}

pub fn sanitize_relative_path(raw_uri_path: &str) -> Option<String> {
    if raw_uri_path.contains('\\') || raw_uri_path.contains('\0') {
        return None;
    }
    let trimmed = raw_uri_path.trim_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => return None,
        }
    }
    Some(trimmed.to_string())
}

fn cache_control_for(rel_path: &str) -> &'static str {
    if rel_path.starts_with("assets/") || rel_path.starts_with("pdfjs/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

async fn resolve_regular_file(web_dir: &Path, candidate: &Path) -> Option<PathBuf> {
    let meta = tokio::fs::metadata(candidate).await.ok()?;
    if !meta.is_file() {
        return None;
    }
    let canon = tokio::fs::canonicalize(candidate).await.ok()?;
    if canon.starts_with(web_dir) {
        Some(canon)
    } else {
        None
    }
}

fn compute_etag(len: u64, mtime_nanos: u128, gzipped: bool) -> String {
    if gzipped {
        format!("\"{len}-{mtime_nanos}-gz\"")
    } else {
        format!("\"{len}-{mtime_nanos}\"")
    }
}

fn matches_if_none_match(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| {
            h.split(',').any(|token| {
                let t = token.trim();
                t == etag || t == "*" || t.strip_prefix("W/") == Some(etag)
            })
        })
}

async fn build_file_response(
    file_path: &Path,
    content_type: &'static str,
    cache_control: &'static str,
    req_headers: &HeaderMap,
    is_head: bool,
) -> Response {
    let Ok(meta) = tokio::fs::metadata(file_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let len = meta.len();
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let want_gzip =
        !is_head && len >= 512 && is_compressible(content_type) && accepts_gzip(req_headers);
    let candidate_etag = compute_etag(len, mtime_nanos, want_gzip);
    let identity_etag = compute_etag(len, mtime_nanos, false);

    if matches_if_none_match(req_headers, &candidate_etag)
        || matches_if_none_match(req_headers, &identity_etag)
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, candidate_etag)
            .header(header::CACHE_CONTROL, cache_control)
            .header(header::VARY, "Accept-Encoding")
            .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(HEADER_REFERRER_POLICY, "strict-origin-when-cross-origin")
            .header(HEADER_X_FRAME_OPTIONS, "DENY")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    if is_head {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, len)
            .header(header::ETAG, identity_etag)
            .header(header::CACHE_CONTROL, cache_control)
            .header(header::VARY, "Accept-Encoding")
            .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(HEADER_REFERRER_POLICY, "strict-origin-when-cross-origin")
            .header(HEADER_X_FRAME_OPTIONS, "DENY")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let Ok(bytes) = tokio::fs::read(file_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };

    if want_gzip {
        let compressed = tokio::task::spawn_blocking(move || {
            let mut encoder =
                GzEncoder::new(Vec::with_capacity(bytes.len() / 2), Compression::fast());
            if encoder.write_all(&bytes).is_ok() {
                if let Ok(out) = encoder.finish() {
                    if out.len() < bytes.len() {
                        return (out, true);
                    }
                }
            }
            (bytes, false)
        })
        .await;

        if let Ok((body_bytes, true)) = compressed {
            let body_len = body_bytes.len();
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CONTENT_ENCODING, "gzip")
                .header(header::CONTENT_LENGTH, body_len)
                .header(header::ETAG, candidate_etag)
                .header(header::CACHE_CONTROL, cache_control)
                .header(header::VARY, "Accept-Encoding")
                .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(HEADER_REFERRER_POLICY, "strict-origin-when-cross-origin")
                .header(HEADER_X_FRAME_OPTIONS, "DENY")
                .body(Body::from(body_bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        } else if let Ok((raw_bytes, false)) = compressed {
            let body_len = raw_bytes.len();
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CONTENT_LENGTH, body_len)
                .header(header::ETAG, identity_etag)
                .header(header::CACHE_CONTROL, cache_control)
                .header(header::VARY, "Accept-Encoding")
                .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(HEADER_REFERRER_POLICY, "strict-origin-when-cross-origin")
                .header(HEADER_X_FRAME_OPTIONS, "DENY")
                .body(Body::from(raw_bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let body_len = bytes.len();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body_len)
        .header(header::ETAG, identity_etag)
        .header(header::CACHE_CONTROL, cache_control)
        .header(header::VARY, "Accept-Encoding")
        .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(HEADER_REFERRER_POLICY, "strict-origin-when-cross-origin")
        .header(HEADER_X_FRAME_OPTIONS, "DENY")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Serve the OmniVault Admin Console SPA mounted under `/admin` & `/admin/*`.
pub async fn serve_admin(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method();
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::NOT_FOUND.into_response();
    }
    let is_head = method == Method::HEAD;

    let Some(admin_dir) = state.admin_dir.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let raw_path = req.uri().path();
    let stripped = raw_path.strip_prefix("/admin").unwrap_or(raw_path);
    if stripped == "/api" || stripped.starts_with("/api/") {
        return StatusCode::NOT_FOUND.into_response();
    }

    let Some(rel_path) = sanitize_relative_path(stripped) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let headers = req.headers();
    if !rel_path.is_empty() {
        let candidate = admin_dir.join(&rel_path);
        if let Some(canon) = resolve_regular_file(admin_dir, &candidate).await {
            return with_admin_csp(
                build_file_response(
                    &canon,
                    content_type_for_path(&canon),
                    cache_control_for(&rel_path),
                    headers,
                    is_head,
                )
                .await,
            );
        }
    }

    let has_extension = Path::new(&rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.contains('.'));

    if rel_path.is_empty() || !has_extension {
        let index_candidate = admin_dir.join("index.html");
        if let Some(canon_index) = resolve_regular_file(admin_dir, &index_candidate).await {
            return with_admin_csp(
                build_file_response(
                    &canon_index,
                    "text/html; charset=utf-8",
                    "no-cache",
                    headers,
                    is_head,
                )
                .await,
            );
        }
    }

    StatusCode::NOT_FOUND.into_response()
}

/// Optional All-in-One static asset + SPA fallback handler when `--web-dir` is set.
pub async fn serve_static(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method();
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::NOT_FOUND.into_response();
    }
    let is_head = method == Method::HEAD;

    let raw_path = req.uri().path();
    if raw_path == "/api"
        || raw_path.starts_with("/api/")
        || raw_path == "/protocol"
        || raw_path.starts_with("/protocol/")
        || raw_path == "/admin"
        || raw_path.starts_with("/admin/")
        || raw_path.starts_with("/.well-known/")
    {
        return StatusCode::NOT_FOUND.into_response();
    }

    let Some(web_dir) = state.web_dir.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let Some(rel_path) = sanitize_relative_path(raw_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let headers = req.headers();

    if !rel_path.is_empty() {
        let candidate = web_dir.join(&rel_path);
        if let Some(canon) = resolve_regular_file(web_dir, &candidate).await {
            return build_file_response(
                &canon,
                content_type_for_path(&canon),
                cache_control_for(&rel_path),
                headers,
                is_head,
            )
            .await;
        }
    }

    let has_extension = Path::new(&rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.contains('.'));

    if rel_path.is_empty() || !has_extension {
        let index_candidate = web_dir.join("index.html");
        if let Some(canon_index) = resolve_regular_file(web_dir, &index_candidate).await {
            return build_file_response(
                &canon_index,
                "text/html; charset=utf-8",
                "no-cache",
                headers,
                is_head,
            )
            .await;
        }
    }

    StatusCode::NOT_FOUND.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_static_content_types() {
        assert_eq!(
            content_type_for_path(Path::new("index.html")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path(Path::new("assets/app.JS")),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path(Path::new("assets/style.css")),
            "text/css; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path(Path::new("pdfjs/wasm/openjpeg.wasm")),
            "application/wasm"
        );
        assert_eq!(
            content_type_for_path(Path::new("manifest.webmanifest")),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path(Path::new("favicon.svg")),
            "image/svg+xml"
        );
        assert_eq!(
            content_type_for_path(Path::new("fonts/serif.woff2")),
            "font/woff2"
        );
        assert_eq!(
            content_type_for_path(Path::new("data.bin")),
            "application/octet-stream"
        );
    }

    #[test]
    fn rejects_traversal_and_normalizes_paths() {
        assert_eq!(sanitize_relative_path("/"), Some(String::new()));
        assert_eq!(
            sanitize_relative_path("/assets/index.js"),
            Some("assets/index.js".to_string())
        );
        assert_eq!(sanitize_relative_path("/shelf/"), Some("shelf".to_string()));
        assert_eq!(sanitize_relative_path("/../etc/passwd"), None);
        assert_eq!(sanitize_relative_path("/assets/../secret"), None);
        assert_eq!(sanitize_relative_path("/assets\\app.js"), None);
        assert_eq!(sanitize_relative_path("/./index.html"), None);
    }
}

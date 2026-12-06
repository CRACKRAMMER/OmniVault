use crate::{
    auth::Principal,
    blob_store::{ResolvedBackend, LOCAL_BACKEND_ID},
    error::AppError,
    file_ops, AppState,
};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderName, Response, StatusCode},
    Extension,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

const HEADER_X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
const HEADER_CONTENT_SECURITY_POLICY: HeaderName =
    HeaderName::from_static("content-security-policy");
const HEADER_DELIVERY_MODE: HeaderName = HeaderName::from_static("x-omnivault-delivery");

#[derive(Deserialize, Default)]
pub struct ContentQuery {
    #[serde(default)]
    pub delivery: Option<String>,
}

pub fn content_disposition_attachment(filename: &str) -> String {
    let base = std::path::Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("book");
    let mut ascii = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' ') {
            ascii.push(ch);
        } else {
            ascii.push('_');
        }
    }
    let ascii = ascii.trim_matches(|c| c == '.' || c == ' ');
    let ascii = if ascii.is_empty() { "book" } else { ascii };

    let mut encoded = String::with_capacity(base.len() * 3);
    for byte in base.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            encoded.push(*byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

pub fn mime_for_filename(filename: &str) -> &'static str {
    match filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "pdf" => "application/pdf",
        "epub" => "application/epub+zip",
        _ => "application/octet-stream",
    }
}

fn parse_range(value: &str, size: u64) -> Option<(u64, u64)> {
    let value = value.strip_prefix("bytes=")?;
    if value.contains(',') || size == 0 {
        return None;
    }
    let (start, end) = value.split_once('-')?;
    if start.is_empty() {
        let suffix = end.parse::<u64>().ok()?;
        if suffix == 0 {
            return None;
        }
        return Some((size.saturating_sub(suffix), size - 1));
    }
    let start = start.parse::<u64>().ok()?;
    let end = if end.is_empty() {
        size - 1
    } else {
        end.parse::<u64>().ok()?.min(size - 1)
    };
    (start < size && start <= end).then_some((start, end))
}

struct BookContentMeta {
    filename: String,
    relpath: String,
    hash: String,
    backend_id: String,
    remote_key: String,
}

/// `GET /protocol/v1/books/:id/content` — serves bytes from whichever storage pool holds the blob
/// (Local FS streaming, S3/R2 302 short-lived presigned redirect, or S3/R2 stream proxy via pool
/// setting or `?delivery=proxy`) after strictly enforcing multi-library access control.
pub async fn by_id(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    Query(query): Query<ContentQuery>,
    headers: HeaderMap,
) -> Result<Response<Body>, AppError> {
    principal.require_perm("books:read")?;

    let state_db = state.clone();
    let p = principal.clone();
    let meta: BookContentMeta = tokio::task::spawn_blocking(move || {
        let conn = state_db.db.read()?;
        let accessible = crate::db::accessible_library_ids(&conn, &p)?;
        let accessible_json = serde_json::to_string(&accessible).unwrap_or_else(|_| "[]".into());
        conn.query_row(
            "SELECT b.filename, bl.blob_relpath, b.content_hash, bl.storage_backend_id, bl.remote_key
             FROM books b
             INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
             WHERE b.public_id = ?1 AND b.deleted_at IS NULL
               AND EXISTS (
                   SELECT 1 FROM library_books lb
                   WHERE lb.book_id = b.id
                     AND lb.library_id IN (SELECT value FROM json_each(?2))
               )",
            params![public_id, accessible_json],
            |r| {
                Ok(BookContentMeta {
                    filename: r.get(0)?,
                    relpath: r.get(1)?,
                    hash: r.get(2)?,
                    backend_id: r.get(3)?,
                    remote_key: r.get(4)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("Book not found".into()))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let disposition = content_disposition_attachment(&meta.filename);
    let mime = mime_for_filename(&meta.filename);

    // Remote S3 / Cloudflare R2 delivery path
    if !meta.backend_id.is_empty() && meta.backend_id != LOCAL_BACKEND_ID {
        let backend = state.storage_registry.get(&meta.backend_id)?;
        if let ResolvedBackend::S3(ref cfg) = *backend {
            let force_proxy = query
                .delivery
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("proxy"));
            let use_proxy = force_proxy || cfg.delivery_mode == "proxy_stream";

            if !use_proxy {
                let (presigned_url, _ttl) = state.storage_registry.presign_get(
                    &backend,
                    &meta.remote_key,
                    Some(&disposition),
                    Some(mime),
                )?;
                return Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, presigned_url)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .header(HEADER_DELIVERY_MODE, "presign-redirect")
                    .body(Body::empty())
                    .unwrap());
            }

            let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
            let streamed = state
                .storage_registry
                .get_stream(&backend, &meta.remote_key, range_hdr)
                .await?
                .ok_or_else(|| {
                    AppError::NotFound("Book object missing in remote storage".into())
                })?;

            let status = StatusCode::from_u16(streamed.status).unwrap_or(StatusCode::OK);
            let mut builder = Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, mime)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CACHE_CONTROL, "private, no-cache")
                .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(HEADER_CONTENT_SECURITY_POLICY, "sandbox")
                .header(HEADER_DELIVERY_MODE, "proxy-stream")
                .header(header::CONTENT_DISPOSITION, disposition);
            if let Some(len) = streamed.content_length {
                builder = builder.header(header::CONTENT_LENGTH, len);
            }
            if let Some(cr) = streamed.content_range {
                builder = builder.header(header::CONTENT_RANGE, cr);
            }
            if let Some(etag) = streamed.etag {
                builder = builder.header(header::ETAG, etag);
            } else {
                builder = builder.header(header::ETAG, format!("\"{}\"", meta.hash));
            }
            return Ok(builder.body(Body::from_stream(streamed.stream)).unwrap());
        }
    }

    // Local filesystem delivery path
    let state_open = state.clone();
    let relpath = meta.relpath;
    let (std_file, size, stamp) = tokio::task::spawn_blocking(move || {
        let path = file_ops::checked_path(&state_open.storage_dir, std::path::Path::new(&relpath))?;
        if !path.exists() {
            return Err(AppError::NotFound("Book file is missing".into()));
        }
        let missing = |error: std::io::Error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                AppError::NotFound("Book file is missing".into())
            } else {
                error.into()
            }
        };
        let canonical = path.canonicalize().map_err(missing)?;
        if !canonical.starts_with(&state_open.storage_dir) {
            return Err(AppError::BadRequest("File outside storage".into()));
        }

        let std_file = std::fs::File::open(canonical).map_err(missing)?;
        let file_meta = std_file.metadata()?;
        let size = file_meta.len();
        let stamp = file_meta
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Ok::<_, AppError>((std_file, size, stamp))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let etag = format!("\"{}-{size}-{stamp}\"", meta.hash);

    let mut response = Response::builder()
        .header(header::ETAG, &etag)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, "private, no-cache")
        .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(HEADER_CONTENT_SECURITY_POLICY, "sandbox")
        .header(HEADER_DELIVERY_MODE, "local")
        .header(header::CONTENT_DISPOSITION, disposition);

    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| {
            h.split(',').any(|t| {
                t.trim() == etag || t.trim() == "*" || t.trim().strip_prefix("W/") == Some(&etag)
            })
        })
    {
        return Ok(response
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap());
    }

    let requested = headers
        .get(header::RANGE)
        .and_then(|h| h.to_str().ok())
        .filter(|_| {
            headers
                .get(header::IF_RANGE)
                .is_none_or(|h| h.to_str().ok() == Some(&etag))
        });

    let (start, length) = if let Some(value) = requested {
        let Some((start, end)) = parse_range(value, size) else {
            return Ok(response
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{size}"))
                .body(Body::empty())
                .unwrap());
        };
        response = response
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}"));
        (start, end - start + 1)
    } else {
        (0, size)
    };

    let mut file = tokio::fs::File::from_std(std_file);
    file.seek(std::io::SeekFrom::Start(start)).await?;
    Ok(response
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, length)
        .body(Body::from_stream(ReaderStream::new(file.take(length))))
        .unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_cover_suffix_open_and_invalid() {
        assert_eq!(parse_range("bytes=2-5", 10), Some((2, 5)));
        assert_eq!(parse_range("bytes=-4", 10), Some((6, 9)));
        assert_eq!(parse_range("bytes=8-", 10), Some((8, 9)));
        for value in [
            "bytes=10-",
            "bytes=-0",
            "bytes=4-2",
            "bytes=0-1,3-4",
            "bogus",
        ] {
            assert_eq!(parse_range(value, 10), None);
        }
        assert_eq!(parse_range("bytes=0-", 0), None);
    }

    #[test]
    fn attachment_header_sanitizes_quotes_and_encodes_utf8() {
        let header = content_disposition_attachment("红楼梦 \"vol1\".epub");
        assert!(header.starts_with("attachment; filename=\""));
        assert!(!header.contains("\"vol1\""));
        assert!(header.contains("filename*=UTF-8''%E7%BA%A2%E6%A5%BC%E6%A2%A6%20%22vol1%22.epub"));
    }
}

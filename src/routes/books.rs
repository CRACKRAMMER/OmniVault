use crate::{
    auth::Principal,
    db,
    error::AppError,
    file_ops, metadata,
    models::{AdminBookRow, CatalogBook},
    storage, AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderName, Response, StatusCode},
    Extension, Json,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    path::Path as FilePath,
    sync::Arc,
};

const HEADER_X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
const HEADER_CSP: HeaderName = HeaderName::from_static("content-security-policy");

#[derive(Deserialize, Default)]
pub struct BookListFilters {
    pub page: Option<usize>,
    pub page_size: Option<usize>,
    pub q: Option<String>,
    pub format: Option<String>,
    pub visibility: Option<String>,
    pub library_id: Option<String>,
    pub tag: Option<String>,
    pub sort: Option<String>,
}

/// `GET /protocol/v1/books` — visible books across libraries the caller is authorized to read.
pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(filter): Query<BookListFilters>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:read")?;

    let page = filter.page.unwrap_or(1).clamp(1, 1_000_000);
    let page_size = filter.page_size.unwrap_or(48).clamp(1, 200);
    let q = filter.q.unwrap_or_default().trim().to_owned();
    let format = filter.format.unwrap_or_default().trim().to_lowercase();
    let visibility = filter
        .visibility
        .unwrap_or_else(|| "all".into())
        .trim()
        .to_lowercase();
    if !matches!(visibility.as_str(), "all" | "public" | "private") {
        return Err(AppError::BadRequest(
            "visibility must be all, public, or private".into(),
        ));
    }
    let library_id_req = filter
        .library_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let tag = filter.tag.unwrap_or_default().trim().to_owned();
    let order_by = match filter.sort.as_deref() {
        Some("added") | Some("uploaded_desc") => "b.uploaded_at DESC, b.id DESC",
        Some("title") | Some("title_asc") => "b.title COLLATE NOCASE ASC, b.id DESC",
        Some("size") | Some("size_desc") => "bl.size DESC, b.id DESC",
        _ => "b.updated_at DESC, b.id DESC",
    };

    let p = principal.clone();
    let payload = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        let conn = state.db.read()?;
        let accessible = db::accessible_library_ids(&conn, &p)?;
        let accessible_set: HashSet<String> = accessible.iter().cloned().collect();

        let scoped_libs: Vec<String> = if let Some(ref lid) = library_id_req {
            if !accessible_set.contains(lid) {
                return Err(AppError::Forbidden(
                    "You do not have access to this library".into(),
                ));
            }
            vec![lid.clone()]
        } else {
            accessible.clone()
        };

        let scoped_json = serde_json::to_string(&scoped_libs).unwrap_or_else(|_| "[]".into());
        let accessible_json = serde_json::to_string(&accessible).unwrap_or_else(|_| "[]".into());

        let predicate = "
            b.deleted_at IS NULL
            AND EXISTS (
                SELECT 1 FROM library_books lb
                INNER JOIN libraries l ON l.id = lb.library_id
                WHERE lb.book_id = b.id
                  AND lb.library_id IN (SELECT value FROM json_each(?1))
                  AND (
                      ?5 = 'all'
                      OR (?5 = 'public' AND l.visibility = 'public')
                      OR (?5 = 'private' AND l.visibility = 'private')
                  )
            )
            AND (?2 = '' OR instr(lower(b.title || ' ' || b.author || ' ' || b.filename || ' ' || b.tags_json), lower(?2)) > 0)
            AND (?3 = '' OR bl.format = ?3)
            AND (?4 = '' OR EXISTS (SELECT 1 FROM json_each(b.tags_json) WHERE value = ?4))
        ";

        let total: i64 = conn.query_row(
            &format!(
                "SELECT count(*) {} WHERE {predicate}",
                storage::CATALOG_FROM_JOIN
            ),
            params![scoped_json, q, format, tag, visibility],
            |r| r.get(0),
        )?;

        let offset = ((page - 1) * page_size) as i64;
        let query_sql = format!(
            "SELECT {} {} WHERE {predicate} ORDER BY {order_by} LIMIT ?6 OFFSET ?7",
            storage::CATALOG_SELECT_COLUMNS,
            storage::CATALOG_FROM_JOIN
        );
        let mut stmt = conn.prepare(&query_sql)?;
        let mut items = stmt
            .query_map(
                params![
                    scoped_json,
                    q,
                    format,
                    tag,
                    visibility,
                    page_size as i64,
                    offset
                ],
                |r| {
                    let mut book = storage::catalog_book_row(r, &p)?;
                    book.can_edit = false;
                    book.can_delete = false;
                    Ok(book)
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;

        // Filter each book's returned `library_ids` strictly to libraries this caller can read,
        // and compute exact per-book client edit/delete permissions.
        storage::attach_library_ids_for_books(&conn, &mut items, Some(&accessible_set))?;
        if !db::is_client_upload_token_blocked(&p) {
            for book in items.iter_mut() {
                if let Some(row_id) = conn
                    .query_row(
                        "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                        [&book.id],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
                {
                    let access =
                        db::resolve_client_book_write_access(&conn, &p, row_id, &book.owner_id)?;
                    book.can_edit = access.can_edit;
                    book.can_delete = access.can_delete;
                }
            }
        }

        let mut tag_set = BTreeSet::new();
        let mut tag_stmt = conn.prepare(
            "SELECT b.tags_json FROM books b
             WHERE b.deleted_at IS NULL
               AND EXISTS (
                   SELECT 1 FROM library_books lb
                   WHERE lb.book_id = b.id
                     AND lb.library_id IN (SELECT value FROM json_each(?1))
               )",
        )?;
        for row in tag_stmt.query_map([&accessible_json], |r| r.get::<_, String>(0))? {
            if let Ok(parsed) = serde_json::from_str::<Vec<String>>(&row?) {
                for t in parsed {
                    if !t.is_empty() {
                        tag_set.insert(t);
                    }
                }
            }
        }

        let mut format_counts: BTreeMap<String, i64> = BTreeMap::from([
            ("txt".to_owned(), 0),
            ("md".to_owned(), 0),
            ("epub".to_owned(), 0),
            ("pdf".to_owned(), 0),
        ]);
        let mut fmt_stmt = conn.prepare(
            "SELECT bl.format, COUNT(*)
             FROM books b
             INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
             WHERE b.deleted_at IS NULL
               AND EXISTS (
                   SELECT 1 FROM library_books lb
                   WHERE lb.book_id = b.id
                     AND lb.library_id IN (SELECT value FROM json_each(?1))
               )
             GROUP BY bl.format",
        )?;
        for row in fmt_stmt.query_map([&accessible_json], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (fmt, count) = row?;
            format_counts.insert(fmt, count);
        }

        let vis_public: i64 = conn.query_row(
            "SELECT COUNT(*) FROM books b
             WHERE b.deleted_at IS NULL
               AND EXISTS (
                   SELECT 1 FROM library_books lb
                   INNER JOIN libraries l ON l.id = lb.library_id
                   WHERE lb.book_id = b.id
                     AND lb.library_id IN (SELECT value FROM json_each(?1))
                     AND l.visibility = 'public'
               )",
            [&accessible_json],
            |r| r.get(0),
        )?;
        let vis_private: i64 = conn.query_row(
            "SELECT COUNT(*) FROM books b
             WHERE b.deleted_at IS NULL
               AND EXISTS (
                   SELECT 1 FROM library_books lb
                   INNER JOIN libraries l ON l.id = lb.library_id
                   WHERE lb.book_id = b.id
                     AND lb.library_id IN (SELECT value FROM json_each(?1))
                     AND l.visibility = 'private'
               )",
            [&accessible_json],
            |r| r.get(0),
        )?;

        let (public_seq, user_seq) = db::get_catalog_seqs(&conn, &p.user_id)?;
        Ok(json!({
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "catalog_version": db::format_catalog_version(public_seq, user_seq),
            "public_catalog_seq": public_seq,
            "user_catalog_seq": user_seq,
            "tags": tag_set.into_iter().collect::<Vec<_>>(),
            "format_counts": format_counts,
            "visibility_counts": {
                "public": vis_public,
                "private": vis_private,
            },
        }))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(payload))
}

#[derive(Deserialize)]
pub struct BooksExistsRequest {
    pub hashes: Vec<String>,
    #[serde(default)]
    pub library_id: Option<String>,
}

/// `POST /protocol/v1/books/exists` — batch content-hash lookup within caller's accessible
/// libraries (or scoped to a specific target `library_id` for pre-upload deduplication without
/// leaking hashes from other libraries).
pub async fn exists(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<BooksExistsRequest>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:read")?;
    if req.hashes.len() > 500 {
        return Err(AppError::BadRequest(
            "At most 500 content hashes may be checked per request".into(),
        ));
    }

    let target_library_id = req
        .library_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut normalized = BTreeSet::new();
    for raw in req.hashes {
        let h = raw.trim().to_ascii_lowercase();
        let h = h.strip_prefix("sha256:").unwrap_or(&h).to_owned();
        if !h.is_empty() && h.len() <= 128 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
            normalized.insert(h);
        }
    }

    let p = principal.clone();
    let existing =
        tokio::task::spawn_blocking(move || -> Result<BTreeMap<String, Value>, AppError> {
            let conn = state.db.read()?;
            let accessible = db::accessible_library_ids(&conn, &p)?;
            let scoped_libs: Vec<String> = if let Some(ref lid) = target_library_id {
                let accessible_set: HashSet<&str> = accessible.iter().map(String::as_str).collect();
                let uploadable = db::uploadable_library_ids(&conn, &p)?;
                let uploadable_set: HashSet<&str> = uploadable.iter().map(String::as_str).collect();
                if !accessible_set.contains(lid.as_str()) && !uploadable_set.contains(lid.as_str())
                {
                    return Err(AppError::Forbidden(
                        "You do not have access to this library".into(),
                    ));
                }
                vec![lid.clone()]
            } else {
                accessible
            };
            let scoped_json = serde_json::to_string(&scoped_libs).unwrap_or_else(|_| "[]".into());
            let mut stmt = conn.prepare(
                "SELECT b.public_id, b.book_key, b.visibility, b.title, bl.format
                 FROM books b
                 INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                 WHERE b.content_hash = ?1
                   AND b.deleted_at IS NULL
                   AND EXISTS (
                       SELECT 1 FROM library_books lb
                       WHERE lb.book_id = b.id
                         AND lb.library_id IN (SELECT value FROM json_each(?2))
                   )
                 ORDER BY b.updated_at DESC
                 LIMIT 1",
            )?;
            let mut out = BTreeMap::new();
            for hash in normalized {
                let found: Option<(String, String, String, String, String)> = stmt
                    .query_row(params![&hash, &scoped_json], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })
                    .optional()?;
                if let Some((id, book_key, visibility, title, format)) = found {
                    out.insert(
                        hash,
                        json!({
                            "id": id,
                            "book_key": book_key,
                            "visibility": visibility,
                            "title": title,
                            "format": format,
                        }),
                    );
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "existing": existing })))
}

/// `GET /protocol/v1/books/:id`
pub async fn get_one(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
) -> Result<Json<CatalogBook>, AppError> {
    principal.require_perm("books:read")?;
    let p = principal.clone();
    let book = tokio::task::spawn_blocking(move || -> Result<CatalogBook, AppError> {
        let conn = state.db.read()?;
        let accessible = db::accessible_library_ids(&conn, &p)?;
        let accessible_set: HashSet<String> = accessible.iter().cloned().collect();
        let accessible_json = serde_json::to_string(&accessible).unwrap_or_else(|_| "[]".into());
        let sql = format!(
            "SELECT {} {} WHERE b.public_id = ?1 AND b.deleted_at IS NULL
             AND EXISTS (
                 SELECT 1 FROM library_books lb
                 WHERE lb.book_id = b.id
                   AND lb.library_id IN (SELECT value FROM json_each(?2))
             )",
            storage::CATALOG_SELECT_COLUMNS,
            storage::CATALOG_FROM_JOIN
        );
        let mut book = conn
            .query_row(&sql, params![public_id, accessible_json], |r| {
                let mut b = storage::catalog_book_row(r, &p)?;
                b.can_edit = false;
                b.can_delete = false;
                Ok(b)
            })
            .optional()?
            .ok_or_else(|| AppError::NotFound("Book not found".into()))?;
        let mut slice = [book];
        storage::attach_library_ids_for_books(&conn, &mut slice, Some(&accessible_set))?;
        book = slice.into_iter().next().unwrap();
        if !db::is_client_upload_token_blocked(&p) {
            if let Some(row_id) = conn
                .query_row(
                    "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&book.id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            {
                let access =
                    db::resolve_client_book_write_access(&conn, &p, row_id, &book.owner_id)?;
                book.can_edit = access.can_edit;
                book.can_delete = access.can_delete;
            }
        }
        Ok(book)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(book))
}

#[derive(Deserialize)]
pub struct UpdateBook {
    pub title: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
    pub tags: Option<Vec<String>>,
    pub visibility: Option<String>,
}

fn validate_update(update: &UpdateBook) -> Result<(), AppError> {
    if update
        .title
        .as_ref()
        .is_some_and(|s| s.trim().is_empty() || s.len() > 1000)
        || update.author.as_ref().is_some_and(|s| s.len() > 1000)
        || update.description.as_ref().is_some_and(|s| s.len() > 4000)
        || update
            .tags
            .as_ref()
            .is_some_and(|tags| tags.len() > 30 || tags.iter().any(|tag| tag.len() > 100))
        || update
            .visibility
            .as_ref()
            .is_some_and(|v| !matches!(v.as_str(), "public" | "private"))
    {
        return Err(AppError::BadRequest("Invalid book metadata".into()));
    }
    Ok(())
}

#[derive(Deserialize, Default)]
pub struct DeleteBookQuery {
    pub library_id: Option<String>,
}

/// `PATCH /protocol/v1/books/:id` — allowed for Super Admins, Managers, or Contributors editing
/// their own books (strictly when all linked libraries fall within caller's writable scope and
/// never via scoped `ov2_*` tokens).
pub async fn update(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    Json(req): Json<UpdateBook>,
) -> Result<Json<CatalogBook>, AppError> {
    if db::is_client_upload_token_blocked(&principal) || !principal.has_perm("books:read") {
        return Err(AppError::Forbidden(
            "Editing book metadata requires a primary signed-in account with write permission"
                .into(),
        ));
    }
    validate_update(&req)?;

    let p = principal.clone();
    let updated = tokio::task::spawn_blocking(move || -> Result<CatalogBook, AppError> {
        state.db.write(|conn| {
            let Some((row_id, owner_id)) = conn
                .query_row(
                    "SELECT id, owner_id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&public_id],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?
            else {
                return Err(AppError::NotFound("Book not found".into()));
            };

            let access = db::resolve_client_book_write_access(conn, &p, row_id, &owner_id)?;
            if !access.can_edit {
                return Err(AppError::Forbidden(
                    "You do not have permission to edit this book".into(),
                ));
            }

            let now = db::now_ms();
            let title = req.title.map(|s| s.trim().to_owned());
            let author = req.author.map(|s| s.trim().to_owned());
            let description = req.description.map(|s| s.trim().to_owned());
            let tags_json = req
                .tags
                .map(|v| serde_json::to_string(&v).unwrap_or_else(|_| "[]".into()));

            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE books
                 SET title = COALESCE(?1, title),
                     author = COALESCE(?2, author),
                     description = COALESCE(?3, description),
                     tags_json = COALESCE(?4, tags_json),
                     updated_at = ?5
                 WHERE id = ?6",
                params![title, author, description, tags_json, now, row_id],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            let sql = format!(
                "SELECT {} {} WHERE b.id = ?1",
                storage::CATALOG_SELECT_COLUMNS,
                storage::CATALOG_FROM_JOIN
            );
            let mut book = conn.query_row(&sql, [row_id], |r| storage::catalog_book_row(r, &p))?;
            book.can_edit = access.can_edit;
            book.can_delete = access.can_delete;
            let accessible: HashSet<String> =
                db::accessible_library_ids(conn, &p)?.into_iter().collect();
            book.library_ids = access
                .all_library_ids
                .into_iter()
                .filter(|id| accessible.contains(id))
                .collect();
            Ok(book)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(updated))
}

/// `DELETE /protocol/v1/books/:id` — unlinks the book from caller's authorized writable library(ies);
/// soft-deletes the canonical book row ONLY when zero libraries remain linked (so books shared
/// with other libraries are never harmed by a contributor removing their copy).
pub async fn delete(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    Query(query): Query<DeleteBookQuery>,
) -> Result<Json<Value>, AppError> {
    if db::is_client_upload_token_blocked(&principal) || !principal.has_perm("books:read") {
        return Err(AppError::Forbidden(
            "Removing books requires a primary signed-in account with write permission".into(),
        ));
    }

    let req_lib_id = query
        .library_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let p = principal.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        state.db.write(|conn| {
            let Some((row_id, owner_id)) = conn
                .query_row(
                    "SELECT id, owner_id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&public_id],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?
            else {
                return Err(AppError::NotFound("Book not found".into()));
            };

            let access = db::resolve_client_book_write_access(conn, &p, row_id, &owner_id)?;
            if !access.can_delete {
                return Err(AppError::Forbidden(
                    "You do not have permission to remove this book".into(),
                ));
            }

            let target_unlink: Vec<String> = if let Some(ref lid) = req_lib_id {
                if !access.removable_library_ids.iter().any(|x| x == lid) {
                    return Err(AppError::Forbidden(
                        "You are not authorized to remove this book from the specified library"
                            .into(),
                    ));
                }
                vec![lid.clone()]
            } else {
                access.removable_library_ids.clone()
            };

            let now = db::now_ms();
            let tx = conn.transaction()?;
            for lid in &target_unlink {
                tx.execute(
                    "DELETE FROM library_books WHERE library_id = ?1 AND book_id = ?2",
                    params![lid, row_id],
                )?;
            }
            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM library_books WHERE book_id = ?1",
                [row_id],
                |r| r.get(0),
            )?;
            let soft_deleted = if remaining == 0 {
                tx.execute(
                    "UPDATE books SET deleted_at = ?1, updated_at = ?1 WHERE id = ?2",
                    params![now, row_id],
                )?;
                true
            } else {
                let _ = db::sync_book_visibility_from_libraries(&tx, row_id)?;
                false
            };
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            Ok(json!({
                "deleted": true,
                "unlinked_libraries": target_unlink,
                "soft_deleted": soft_deleted,
            }))
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(result))
}

async fn serve_cover_bytes(
    state: &Arc<AppState>,
    chosen_file: String,
    chosen_mime: String,
    chosen_backend: String,
    chosen_remote_key: String,
    headers: &HeaderMap,
) -> Result<Response<axum::body::Body>, AppError> {
    let bytes = if !chosen_backend.is_empty()
        && chosen_backend != crate::blob_store::LOCAL_BACKEND_ID
        && !chosen_remote_key.is_empty()
    {
        let backend = state.storage_registry.get(&chosen_backend)?;
        match state
            .storage_registry
            .get_bytes(&backend, &chosen_remote_key)
            .await?
        {
            Some((b, _)) => b,
            None => {
                return Err(AppError::NotFound(
                    "Cover object missing in remote storage".into(),
                ))
            }
        }
    } else {
        let storage_dir = state.storage_dir.clone();
        let cover_name = chosen_file.clone();
        tokio::task::spawn_blocking(move || {
            let cover_path =
                file_ops::checked_path(&storage_dir, &FilePath::new(".covers").join(&cover_name))?;
            std::fs::read(&cover_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AppError::NotFound("Cover file missing".into())
                } else {
                    e.into()
                }
            })
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??
    };

    let etag = format!("\"{:x}\"", Sha256::digest(&bytes));
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == etag)
    {
        return Ok(Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(HEADER_CSP, "default-src 'none'; sandbox")
            .body(axum::body::Body::empty())
            .unwrap());
    }

    let mime = if chosen_mime.is_empty() {
        if chosen_file.ends_with(".png") {
            "image/png"
        } else if chosen_file.ends_with(".webp") {
            "image/webp"
        } else if chosen_file.ends_with(".svg") {
            "image/svg+xml"
        } else {
            "image/jpeg"
        }
    } else {
        chosen_mime.as_str()
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, "private, max-age=86400")
        .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(HEADER_CSP, "default-src 'none'; sandbox")
        .body(axum::body::Body::from(bytes))
        .unwrap())
}

/// `GET /protocol/v1/books/:id/cover` — resolves `books.custom_cover_file` first, falling back to
/// `book_blobs.extracted_cover_file`. Supports both local `.covers/` and remote S3/R2 cover objects
/// (always served via stream/bytes proxy with private cache headers). Enforces multi-library read access.
pub async fn get_cover(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response<axum::body::Body>, AppError> {
    principal.require_perm("books:read")?;

    let state_db = state.clone();
    let p = principal.clone();
    let (chosen_file, chosen_mime, chosen_backend, chosen_remote_key): (
        String,
        String,
        String,
        String,
    ) = tokio::task::spawn_blocking(move || {
        let conn = state_db.db.read()?;
        let accessible = db::accessible_library_ids(&conn, &p)?;
        let accessible_json = serde_json::to_string(&accessible).unwrap_or_else(|_| "[]".into());
        let row: (String, String, String, String, String, String, String, String) = conn
            .query_row(
                "SELECT b.custom_cover_file, b.custom_cover_mime, b.custom_cover_backend_id, b.custom_cover_remote_key,
                        bl.extracted_cover_file, bl.extracted_cover_mime, bl.cover_backend_id, bl.cover_remote_key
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
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("Book not found".into()))?;

        let (file, mime, backend, rkey) = if !row.0.is_empty() {
            (row.0, row.1, row.2, row.3)
        } else {
            (row.4, row.5, row.6, row.7)
        };
        if file.is_empty() {
            return Err(AppError::NotFound("Book has no cover".into()));
        }
        Ok::<_, AppError>((file, mime, backend, rkey))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    serve_cover_bytes(
        &state,
        chosen_file,
        chosen_mime,
        chosen_backend,
        chosen_remote_key,
        &headers,
    )
    .await
}

/// `GET /admin/api/books/:id/cover` — authenticated Admin Console cover thumbnail proxy
/// (same-origin under Admin CSP `img-src 'self'`, supporting local & remote S3/R2 pools).
pub async fn admin_get_cover(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response<axum::body::Body>, AppError> {
    principal.require_perm("books:write_public")?;

    let state_db = state.clone();
    let p = principal.clone();
    let (chosen_file, chosen_mime, chosen_backend, chosen_remote_key): (
        String,
        String,
        String,
        String,
    ) = tokio::task::spawn_blocking(move || {
        let conn = state_db.db.read()?;
        let is_super = p.has_perm("admin:*");
        let row: (String, String, String, String, String, String, String, String) = if is_super {
            conn.query_row(
                "SELECT b.custom_cover_file, b.custom_cover_mime, b.custom_cover_backend_id, b.custom_cover_remote_key,
                        bl.extracted_cover_file, bl.extracted_cover_mime, bl.cover_backend_id, bl.cover_remote_key
                 FROM books b
                 INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                 WHERE b.public_id = ?1",
                params![public_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("Book not found".into()))?
        } else {
            let manageable = db::manageable_library_ids(&conn, &p)?;
            let manageable_json =
                serde_json::to_string(&manageable).unwrap_or_else(|_| "[]".into());
            conn.query_row(
                "SELECT b.custom_cover_file, b.custom_cover_mime, b.custom_cover_backend_id, b.custom_cover_remote_key,
                        bl.extracted_cover_file, bl.extracted_cover_mime, bl.cover_backend_id, bl.cover_remote_key
                 FROM books b
                 INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                 WHERE b.public_id = ?1 AND b.deleted_at IS NULL
                   AND EXISTS (
                       SELECT 1 FROM library_books lb
                       WHERE lb.book_id = b.id
                         AND lb.library_id IN (SELECT value FROM json_each(?2))
                   )",
                params![public_id, manageable_json],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("Book not found".into()))?
        };

        let (file, mime, backend, rkey) = if !row.0.is_empty() {
            (row.0, row.1, row.2, row.3)
        } else {
            (row.4, row.5, row.6, row.7)
        };
        if file.is_empty() {
            return Err(AppError::NotFound("Book has no cover".into()));
        }
        Ok::<_, AppError>((file, mime, backend, rkey))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    serve_cover_bytes(
        &state,
        chosen_file,
        chosen_mime,
        chosen_backend,
        chosen_remote_key,
        &headers,
    )
    .await
}

fn detect_image_mime_and_ext(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.len() >= 8 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(("image/png", "png"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    None
}

/// `PUT /protocol/v1/books/:id/cover` — allowed only when caller holds `can_edit` on the book.
/// Stores custom covers in the same storage pool as the book's blob (local or S3/R2).
pub async fn put_cover(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, AppError> {
    if db::is_client_upload_token_blocked(&principal) || !principal.has_perm("books:read") {
        return Err(AppError::Forbidden(
            "Updating book covers requires a primary signed-in account with write permission"
                .into(),
        ));
    }
    if body.len() > 5 * 1024 * 1024 {
        return Err(AppError::PayloadTooLarge("Cover exceeds 5 MiB".into()));
    }

    let state_chk = state.clone();
    let p_chk = principal.clone();
    let pid_chk = public_id.clone();
    let (row_id, old_cover, old_backend, old_remote_key, blob_backend_id): (
        i64,
        String,
        String,
        String,
        String,
    ) = tokio::task::spawn_blocking(move || {
        let conn = state_chk.db.read()?;
        let Some((row_id, owner_id, old_cover, old_backend, old_rkey, blob_bid)) = conn
            .query_row(
                "SELECT b.id, b.owner_id, b.custom_cover_file, b.custom_cover_backend_id,
                        b.custom_cover_remote_key, bl.storage_backend_id
                 FROM books b
                 INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                 WHERE b.public_id = ?1 AND b.deleted_at IS NULL",
                [&pid_chk],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(AppError::NotFound("Book not found".into()));
        };
        let access = db::resolve_client_book_write_access(&conn, &p_chk, row_id, &owner_id)?;
        if !access.can_edit {
            return Err(AppError::Forbidden(
                "You do not have permission to update this book's cover".into(),
            ));
        }
        Ok::<_, AppError>((row_id, old_cover, old_backend, old_rkey, blob_bid))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let now = db::now_ms();
    if body.is_empty() {
        let st = state.clone();
        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            st.db.write(|conn| {
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE books
                     SET custom_cover_file = '', custom_cover_mime = '',
                         custom_cover_backend_id = 'local', custom_cover_remote_key = '',
                         updated_at = ?1
                     WHERE id = ?2",
                    params![now, row_id],
                )?;
                db::bump_public_catalog_seq(&tx)?;
                tx.commit()?;
                Ok(())
            })
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

        if old_backend == crate::blob_store::LOCAL_BACKEND_ID || old_backend.is_empty() {
            storage::remove_cover_file_if_exists(&state.storage_dir, &old_cover);
        } else if !old_remote_key.is_empty() {
            if let Ok(b) = state.storage_registry.get(&old_backend) {
                if let Err(err) = state.storage_registry.delete(&b, &old_remote_key).await {
                    let _ = state.db.write(|conn| {
                        crate::blob_store::enqueue_pending_delete(
                            conn,
                            &old_backend,
                            &old_remote_key,
                            &err.to_string(),
                        );
                        Ok(())
                    });
                }
            }
        }
        return Ok(Json(json!({ "ok": true, "has_cover": false })));
    }

    let Some((mime, ext)) = detect_image_mime_and_ext(&body) else {
        return Err(AppError::BadRequest(
            "Cover must be a valid JPEG, PNG, or WebP image".into(),
        ));
    };
    let cover_filename = format!("custom-{public_id}-{now}.{ext}");

    let target_backend = state
        .storage_registry
        .get(&blob_backend_id)
        .unwrap_or_else(|_| {
            state
                .storage_registry
                .get(crate::blob_store::LOCAL_BACKEND_ID)
                .unwrap()
        });
    let (new_backend_id, new_remote_key) = if target_backend.is_local() {
        let storage_dir = state.storage_dir.clone();
        let fname = cover_filename.clone();
        let data = body.to_vec();
        tokio::task::spawn_blocking(move || storage::write_cover_file(&storage_dir, &fname, &data))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??;
        (
            crate::blob_store::LOCAL_BACKEND_ID.to_owned(),
            String::new(),
        )
    } else {
        let rkey = target_backend.remote_key_for_cover(&cover_filename);
        state
            .storage_registry
            .put_bytes(&target_backend, &rkey, body.to_vec(), mime)
            .await?;
        (target_backend.id().to_owned(), rkey)
    };

    let st_w = state.clone();
    let fname_db = cover_filename.clone();
    let new_bid_db = new_backend_id.clone();
    let new_rkey_db = new_remote_key.clone();
    let commit_res = tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        st_w.db.write(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE books
                 SET custom_cover_file = ?1, custom_cover_mime = ?2,
                     custom_cover_backend_id = ?3, custom_cover_remote_key = ?4,
                     updated_at = ?5
                 WHERE id = ?6",
                params![fname_db, mime, new_bid_db, new_rkey_db, now, row_id],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    if let Err(err) = commit_res {
        if !target_backend.is_local() && !new_remote_key.is_empty() {
            let _ = state
                .storage_registry
                .delete(&target_backend, &new_remote_key)
                .await;
        }
        return Err(err);
    }

    if !old_cover.is_empty() && old_cover != cover_filename {
        if old_backend == crate::blob_store::LOCAL_BACKEND_ID || old_backend.is_empty() {
            storage::remove_cover_file_if_exists(&state.storage_dir, &old_cover);
        } else if !old_remote_key.is_empty() {
            if let Ok(b) = state.storage_registry.get(&old_backend) {
                if let Err(err) = state.storage_registry.delete(&b, &old_remote_key).await {
                    let _ = state.db.write(|conn| {
                        crate::blob_store::enqueue_pending_delete(
                            conn,
                            &old_backend,
                            &old_remote_key,
                            &err.to_string(),
                        );
                        Ok(())
                    });
                }
            }
        }
    }

    Ok(Json(
        json!({ "ok": true, "has_cover": true, "cover_mime": mime }),
    ))
}

// ---------------------------------------------------------------------------
// Admin Console APIs (`/admin/api/*`) — Fine-Grained Per-Route Permissions
// ---------------------------------------------------------------------------

/// `GET /admin/api/overview` — requires any admin/librarian permission (`has_any_admin_perm`).
pub async fn admin_overview(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    if !principal.has_any_admin_perm() {
        return Err(AppError::Forbidden(
            "Insufficient permissions to access admin overview".into(),
        ));
    }

    let citadel_info = state.citadel.as_ref().map(|c| {
        let base = c.config.public_url.trim_end_matches('/');
        json!({
            "enabled": true,
            "public_url": c.config.public_url,
            "app_id": c.config.app_id,
            "apps_url": format!("{base}/apps"),
            "users_url": format!("{base}/users"),
            "security_url": format!("{base}/security"),
        })
    });
    let ftp_enabled = state.enable_ftp;
    let effective_cfg = state.runtime_settings.snapshot();
    let p = principal.clone();

    let payload = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        let conn = state.db.read()?;
        let is_full_admin = p.has_perm("admin:*");
        let (public_count, private_count, trash_count, logical_bytes, public_libs, private_libs, blob_count, physical_bytes, user_count, session_count, storage_pools_total): (
            i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64,
        ) = if is_full_admin {
            let (pub_c, priv_c, tr_c, log_b): (i64, i64, i64, i64) = conn.query_row(
                "SELECT
                    COUNT(CASE WHEN b.deleted_at IS NULL AND b.visibility = 'public' THEN 1 END),
                    COUNT(CASE WHEN b.deleted_at IS NULL AND b.visibility = 'private' THEN 1 END),
                    COUNT(CASE WHEN b.deleted_at IS NOT NULL THEN 1 END),
                    COALESCE(SUM(CASE WHEN b.deleted_at IS NULL THEN bl.size ELSE 0 END), 0)
                 FROM books b
                 INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            let (pub_l, priv_l): (i64, i64) = conn.query_row(
                "SELECT
                    COUNT(CASE WHEN visibility = 'public' THEN 1 END),
                    COUNT(CASE WHEN visibility = 'private' THEN 1 END)
                 FROM libraries",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let (bc, pb): (i64, i64) = conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM book_blobs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let uc: i64 = conn.query_row(
                "SELECT COUNT(*) FROM users WHERE id NOT IN ('system_public', 'public_guest')",
                [],
                |r| r.get(0),
            )?;
            let sc: i64 = conn.query_row(
                "SELECT COUNT(*) FROM device_sessions WHERE revoked_at IS NULL",
                [],
                |r| r.get(0),
            )?;
            let spt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM storage_backends WHERE enabled = 1",
                [],
                |r| r.get(0),
            )?;
            (pub_c, priv_c, tr_c, log_b, pub_l, priv_l, bc, pb, uc, sc, spt)
        } else {
            let manageable = db::manageable_library_ids(&conn, &p)?;
            if manageable.is_empty() {
                (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            } else {
                let placeholders: String = (0..manageable.len())
                    .map(|i| format!("?{}", i + 1))
                    .collect::<Vec<_>>()
                    .join(", ");
                let lib_sql = format!(
                    "SELECT
                        COUNT(CASE WHEN visibility = 'public' THEN 1 END),
                        COUNT(CASE WHEN visibility = 'private' THEN 1 END)
                     FROM libraries WHERE id IN ({placeholders})"
                );
                let (pub_l, priv_l): (i64, i64) = conn.query_row(
                    &lib_sql,
                    rusqlite::params_from_iter(manageable.iter()),
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let books_sql = format!(
                    "SELECT
                        COUNT(DISTINCT CASE WHEN b.deleted_at IS NULL AND b.visibility = 'public' THEN b.id END),
                        COUNT(DISTINCT CASE WHEN b.deleted_at IS NULL AND b.visibility = 'private' THEN b.id END),
                        COUNT(DISTINCT CASE WHEN b.deleted_at IS NULL THEN b.content_hash END),
                        COALESCE(SUM(CASE WHEN b.deleted_at IS NULL THEN bl.size ELSE 0 END), 0)
                     FROM (
                        SELECT DISTINCT lb.book_id FROM library_books lb WHERE lb.library_id IN ({placeholders})
                     ) scoped
                     INNER JOIN books b ON b.id = scoped.book_id
                     INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash"
                );
                let (pub_c, priv_c, bc, log_b): (i64, i64, i64, i64) = conn.query_row(
                    &books_sql,
                    rusqlite::params_from_iter(manageable.iter()),
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
                (pub_c, priv_c, 0, log_b, pub_l, priv_l, bc, log_b, 0, 0, 0)
            }
        };
        let (public_catalog_seq, _): (i64, i64) = db::get_catalog_seqs(&conn, &p.user_id)?;
        let storage_cfg = if is_full_admin {
            let default_pool: (String, String, String) = conn
                .query_row(
                    "SELECT id, name, kind FROM storage_backends WHERE is_default = 1 LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?
                .unwrap_or_else(|| {
                    (
                        "local".to_owned(),
                        "Local Disk".to_owned(),
                        "local".to_owned(),
                    )
                });
            let backup_pool: Option<(String, String)> = conn
                .query_row(
                    "SELECT id, name FROM storage_backends WHERE is_backup_target = 1 AND enabled = 1 LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            json!({
                "default_backend_id": default_pool.0,
                "default_backend_name": default_pool.1,
                "default_backend_kind": default_pool.2,
                "backup_target_id": backup_pool.as_ref().map(|b| b.0.as_str()),
                "backup_target_name": backup_pool.as_ref().map(|b| b.1.as_str()),
            })
        } else {
            json!(null)
        };

        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "principal": {
                "id": p.user_id,
                "email": p.email,
                "name": p.name,
                "role": p.role,
                "permissions": p.permissions,
                "auth_mode": p.auth_mode,
            },
            "stats": {
                "public_books": public_count,
                "private_books": private_count,
                "trash_books": trash_count,
                "libraries_total": public_libs + private_libs,
                "public_libraries": public_libs,
                "private_libraries": private_libs,
                "blob_count": blob_count,
                "logical_bytes": logical_bytes,
                "physical_bytes": physical_bytes,
                "users": user_count,
                "active_sessions": session_count,
                "public_catalog_seq": public_catalog_seq,
                "storage_pools_total": storage_pools_total,
            },
            "config": {
                "server_name": effective_cfg.server_name,
                "ftp_enabled": ftp_enabled,
                "backup_retention": effective_cfg.backup_retention,
                "default_library_max_books": effective_cfg.default_library_max_books,
                "default_library_max_bytes": effective_cfg.default_library_max_bytes,
                "storage": storage_cfg,
                "auth_modes": {
                    "public_catalog": effective_cfg.public_catalog,
                    "private_catalog": state.catalog_token.is_some() || state.legacy_token.is_some() || state.citadel.is_some(),
                    "sync_enabled": state.sync_token.is_some() || state.legacy_token.is_some() || state.citadel.is_some(),
                    "admin_isolated": state.admin_token.is_some(),
                    "legacy_fallback": state.legacy_token.is_some(),
                },
                "citadel": citadel_info.unwrap_or_else(|| json!({ "enabled": false })),
            }
        }))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(payload))
}

#[derive(Deserialize, Default)]
pub struct AdminBookFilters {
    pub q: Option<String>,
    pub visibility: Option<String>,
    pub library_id: Option<String>,
}

/// `GET /admin/api/books` — Super Admin sees all books; Librarians see only books in their assigned libraries.
pub async fn admin_list_books(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(filter): Query<AdminBookFilters>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:write_public")?;

    let q = filter.q.unwrap_or_default().trim().to_owned();
    let vis = filter
        .visibility
        .unwrap_or_else(|| "all".into())
        .trim()
        .to_lowercase();
    let library_id_req = filter
        .library_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let p = principal.clone();
    let items = tokio::task::spawn_blocking(move || -> Result<Vec<AdminBookRow>, AppError> {
        let conn = state.db.read()?;
        let is_super = p.has_perm("admin:*");
        let manageable = db::manageable_library_ids(&conn, &p)?;
        let manageable_set: HashSet<String> = manageable.iter().cloned().collect();

        if let Some(ref lid) = library_id_req {
            if lid == "unassigned" {
                if !is_super {
                    return Ok(Vec::new());
                }
            } else if !is_super && !manageable_set.contains(lid) {
                return Err(AppError::Forbidden(
                    "You are not authorized to view books in this library".into(),
                ));
            }
        }
        if !is_super && manageable.is_empty() {
            return Ok(Vec::new());
        }

        let manageable_json = serde_json::to_string(&manageable).unwrap_or_else(|_| "[]".into());
        let lib_filter = library_id_req.unwrap_or_default();

        let sql = format!(
            "SELECT {}, COALESCE(u.name, b.owner_id), bl.blob_relpath, b.custom_cover_file, b.deleted_at, bl.storage_backend_id
             {}
             LEFT JOIN users u ON u.id = b.owner_id
             WHERE b.deleted_at IS NULL
               AND (?1 = 'all' OR b.visibility = ?1)
               AND (?2 = '' OR instr(lower(b.title || ' ' || b.author || ' ' || b.filename || ' ' || b.owner_id), lower(?2)) > 0)
               AND (
                   (?3 = 1 AND ?4 = '')
                   OR (?3 = 1 AND ?4 = 'unassigned' AND NOT EXISTS (SELECT 1 FROM library_books lb WHERE lb.book_id = b.id))
                   OR (?4 <> '' AND ?4 <> 'unassigned' AND EXISTS (SELECT 1 FROM library_books lb WHERE lb.book_id = b.id AND lb.library_id = ?4))
                   OR (?3 = 0 AND ?4 = '' AND EXISTS (SELECT 1 FROM library_books lb WHERE lb.book_id = b.id AND lb.library_id IN (SELECT value FROM json_each(?5))))
               )
             ORDER BY b.updated_at DESC, b.id DESC",
            storage::CATALOG_SELECT_COLUMNS,
            storage::CATALOG_FROM_JOIN
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt
            .query_map(
                params![vis, q, if is_super { 1 } else { 0 }, lib_filter, manageable_json],
                |r| storage::admin_book_row(r, &p),
            )?
            .collect::<Result<Vec<_>, _>>()?;

        let mut books_only: Vec<CatalogBook> = rows.iter().map(|r| r.book.clone()).collect();
        let filter_ref = if is_super {
            None
        } else {
            Some(&manageable_set)
        };
        storage::attach_library_ids_for_books(&conn, &mut books_only, filter_ref)?;
        for (row, book) in rows.iter_mut().zip(books_only.into_iter()) {
            row.book.library_ids = book.library_ids;
        }
        Ok(rows)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "items": items })))
}

/// `PATCH /admin/api/books/:id` — requires `books:write_public` (or `admin:*`).
pub async fn admin_update_book(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    Json(update): Json<UpdateBook>,
) -> Result<Json<CatalogBook>, AppError> {
    principal.require_perm("books:write_public")?;
    validate_update(&update)?;

    let now = db::now_ms();
    let p = principal.clone();
    let updated = tokio::task::spawn_blocking(move || -> Result<CatalogBook, AppError> {
        state.db.write(|conn| {
            let row_id: i64 = conn
                .query_row(
                    "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&public_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Book not found".into()))?;

            let is_super = p.has_perm("admin:*");
            let manageable: HashSet<String> = if is_super {
                HashSet::new()
            } else {
                db::manageable_library_ids(conn, &p)?.into_iter().collect()
            };
            if !is_super {
                let book_libs = db::book_library_ids(conn, row_id)?;
                if book_libs.is_empty() || !book_libs.iter().all(|lid| manageable.contains(lid)) {
                    return Err(AppError::Forbidden(
                        "Cannot edit metadata of a book shared with libraries outside your assigned scope"
                            .into(),
                    ));
                }
            }

            let title = update.title.as_deref().map(str::trim).map(str::to_owned);
            let tags_json = update
                .tags
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap());

            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE books
                 SET title = COALESCE(?1, title),
                     author = COALESCE(?2, author),
                     description = COALESCE(?3, description),
                     tags_json = COALESCE(?4, tags_json),
                     updated_at = ?5
                 WHERE id = ?6",
                params![
                    title,
                    update.author,
                    update.description,
                    tags_json,
                    now,
                    row_id,
                ],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            let sql = format!(
                "SELECT {} {} WHERE b.id = ?1",
                storage::CATALOG_SELECT_COLUMNS,
                storage::CATALOG_FROM_JOIN
            );
            let mut book = conn.query_row(&sql, [row_id], |r| storage::catalog_book_row(r, &p))?;
            book.library_ids = db::book_library_ids(conn, row_id)?
                .into_iter()
                .filter(|lid| is_super || manageable.contains(lid))
                .collect();
            Ok(book)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(updated))
}

/// `DELETE /admin/api/books/:id` — soft-delete into trash.
/// Super Admin can trash any book; Librarians can trash ONLY if all libraries containing the book
/// are within their assigned libraries (otherwise they must remove it from their library instead).
pub async fn admin_delete_book(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:write_public")?;
    let now = db::now_ms();
    let p = principal.clone();
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        state.db.write(|conn| {
            let row_id: i64 = conn
                .query_row(
                    "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&public_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Book not found".into()))?;

            if !p.has_perm("admin:*") {
                let manageable: HashSet<String> =
                    db::manageable_library_ids(conn, &p)?.into_iter().collect();
                let book_libs = db::book_library_ids(conn, row_id)?;
                if book_libs.is_empty()
                    || !book_libs.iter().all(|lid| manageable.contains(lid))
                {
                    return Err(AppError::Forbidden(
                        "This book belongs to another library you do not manage; remove it from your library instead of trashing it"
                            .into(),
                    ));
                }
            }

            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE books SET deleted_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![now, row_id],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "deleted": true })))
}

/// `POST /admin/api/books/:id/reextract` — requires `vault:scan` permission.
pub async fn admin_reextract(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
) -> Result<Json<CatalogBook>, AppError> {
    principal.require_perm("vault:scan")?;
    let state_read = state.clone();
    let p_read = principal.clone();
    let pid_read = public_id.clone();
    let (row_id, filename, relpath, backend_id, remote_key): (i64, String, String, String, String) =
        tokio::task::spawn_blocking(move || {
            let conn = state_read.db.read()?;
            let found = conn
                .query_row(
                    "SELECT b.id, b.filename, bl.blob_relpath, bl.storage_backend_id, bl.remote_key
                     FROM books b
                     INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                     WHERE b.public_id = ?1 AND b.deleted_at IS NULL",
                    [&pid_read],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Book not found".into()))?;
            if !p_read.has_perm("admin:*") {
                let manageable: HashSet<String> =
                    db::manageable_library_ids(&conn, &p_read)?.into_iter().collect();
                let book_libs = db::book_library_ids(&conn, found.0)?;
                if book_libs.is_empty() || !book_libs.iter().all(|lid| manageable.contains(lid)) {
                    return Err(AppError::Forbidden(
                        "Cannot re-extract metadata of a book shared with libraries outside your assigned scope"
                            .into(),
                    ));
                }
            }
            Ok::<_, AppError>(found)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    // If blob lives on remote S3/R2, stream to an RAII-guarded temporary local file for metadata inspection
    static REEXTRACT_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    struct ReextractTempGuard(Option<std::path::PathBuf>);
    impl Drop for ReextractTempGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    let mut _temp_download_guard = ReextractTempGuard(None);
    let inspect_path = if !backend_id.is_empty()
        && backend_id != crate::blob_store::LOCAL_BACKEND_ID
        && !remote_key.is_empty()
    {
        let backend = state.storage_registry.get(&backend_id)?;
        let streamed = state
            .storage_registry
            .get_stream(&backend, &remote_key, None)
            .await?
            .ok_or_else(|| AppError::NotFound("Book object missing in remote storage".into()))?;
        let seq = REEXTRACT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = state.storage_dir.join(format!(
            ".reextract-{}-{}-{}",
            std::process::id(),
            db::now_ms(),
            seq
        ));
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await?;
        _temp_download_guard = ReextractTempGuard(Some(tmp.clone()));
        let mut body = streamed.stream;
        use futures_util::StreamExt as _;
        use tokio::io::AsyncWriteExt as _;
        while let Some(chunk) = body.next().await {
            let bytes = chunk?;
            out.write_all(&bytes).await?;
        }
        out.flush().await?;
        tmp
    } else {
        file_ops::checked_path(&state.storage_dir, FilePath::new(&relpath))?
    };

    let filename_clone = filename.clone();
    let inspect_res =
        tokio::task::spawn_blocking(move || metadata::inspect(&inspect_path, &filename_clone))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
    drop(_temp_download_guard);
    let meta = inspect_res?;

    let mut extracted_cover = String::new();
    let mut cover_backend_id = crate::blob_store::LOCAL_BACKEND_ID.to_owned();
    let mut cover_remote_key = String::new();
    if let Some(ref bytes) = meta.cover_bytes {
        let candidate = format!("{}.{}", meta.hash, metadata::cover_ext(&meta.cover_mime));
        if !backend_id.is_empty() && backend_id != crate::blob_store::LOCAL_BACKEND_ID {
            if let Ok(backend) = state.storage_registry.get(&backend_id) {
                let rkey = backend.remote_key_for_cover(&candidate);
                if state
                    .storage_registry
                    .put_bytes(&backend, &rkey, bytes.clone(), &meta.cover_mime)
                    .await
                    .is_ok()
                {
                    extracted_cover = candidate;
                    cover_backend_id = backend.id().to_owned();
                    cover_remote_key = rkey;
                }
            }
        } else {
            let sdir = state.storage_dir.clone();
            let cand = candidate.clone();
            let b = bytes.clone();
            if tokio::task::spawn_blocking(move || storage::write_cover_file(&sdir, &cand, &b))
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?
                .is_ok()
            {
                extracted_cover = candidate;
            }
        }
    }

    let now = db::now_ms();
    let p = principal.clone();
    let refreshed = tokio::task::spawn_blocking(move || -> Result<CatalogBook, AppError> {
        state.db.write(|conn| {
            let is_super = p.has_perm("admin:*");
            let manageable: HashSet<String> = if is_super {
                HashSet::new()
            } else {
                db::manageable_library_ids(conn, &p)?.into_iter().collect()
            };
            if !is_super {
                let book_libs = db::book_library_ids(conn, row_id)?;
                if book_libs.is_empty() || !book_libs.iter().all(|lid| manageable.contains(lid)) {
                    return Err(AppError::Forbidden(
                        "Cannot re-extract metadata of a book shared with libraries outside your assigned scope"
                            .into(),
                    ));
                }
            }
            let tx = conn.transaction()?;
            if !extracted_cover.is_empty() {
                tx.execute(
                    "UPDATE book_blobs
                     SET extracted_cover_file = ?1, extracted_cover_mime = ?2,
                         cover_backend_id = ?3, cover_remote_key = ?4
                     WHERE content_hash = ?5",
                    params![
                        extracted_cover,
                        meta.cover_mime,
                        cover_backend_id,
                        cover_remote_key,
                        meta.hash
                    ],
                )?;
            }
            tx.execute(
                "UPDATE books SET title = ?1, author = ?2, description = ?3, page_count = ?4, metadata_error = ?5, updated_at = ?6 WHERE id = ?7",
                params![
                    meta.title,
                    meta.author,
                    meta.description,
                    meta.page_count,
                    meta.warning,
                    now,
                    row_id,
                ],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            let sql = format!(
                "SELECT {} {} WHERE b.id = ?1",
                storage::CATALOG_SELECT_COLUMNS,
                storage::CATALOG_FROM_JOIN
            );
            let mut book = conn.query_row(&sql, [row_id], |r| storage::catalog_book_row(r, &p))?;
            book.library_ids = db::book_library_ids(conn, row_id)?
                .into_iter()
                .filter(|lid| is_super || manageable.contains(lid))
                .collect();
            Ok(book)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(refreshed))
}

/// `GET /admin/api/trash` — requires `vault:trash` permission.
pub async fn admin_list_trash(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("vault:trash")?;
    let p = principal.clone();
    let items = tokio::task::spawn_blocking(move || -> Result<Vec<AdminBookRow>, AppError> {
        let conn = state.db.read()?;
        let sql = format!(
            "SELECT {}, COALESCE(u.name, b.owner_id), bl.blob_relpath, b.custom_cover_file, b.deleted_at, bl.storage_backend_id
             {}
             LEFT JOIN users u ON u.id = b.owner_id
             WHERE b.deleted_at IS NOT NULL
             ORDER BY b.deleted_at DESC, b.id DESC",
            storage::CATALOG_SELECT_COLUMNS,
            storage::CATALOG_FROM_JOIN
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], |r| storage::admin_book_row(r, &p))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "items": items })))
}

/// `POST /admin/api/trash/:id/restore` — requires `vault:trash` permission.
pub async fn admin_restore_trash(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
) -> Result<Json<CatalogBook>, AppError> {
    principal.require_perm("vault:trash")?;
    let now = db::now_ms();
    let p = principal.clone();
    let restored = tokio::task::spawn_blocking(move || -> Result<CatalogBook, AppError> {
        state.db.write(|conn| {
            let row_id: i64 = conn
                .query_row(
                    "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NOT NULL",
                    [&public_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Book not found in trash".into()))?;

            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE books SET deleted_at = NULL, updated_at = ?1 WHERE id = ?2",
                params![now, row_id],
            )?;
            let _ = db::sync_book_visibility_from_libraries(&tx, row_id)?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            let sql = format!(
                "SELECT {} {} WHERE b.id = ?1",
                storage::CATALOG_SELECT_COLUMNS,
                storage::CATALOG_FROM_JOIN
            );
            let mut book = conn.query_row(&sql, [row_id], |r| storage::catalog_book_row(r, &p))?;
            book.library_ids = db::book_library_ids(conn, row_id)?;
            Ok(book)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(restored))
}

/// `DELETE /admin/api/trash/:id` — permanent purge + zero-reference physical blob GC across local & remote S3/R2 pools.
pub async fn admin_purge_trash(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("vault:trash")?;
    let st_db = state.clone();
    let (blob_deleted, mut remote_deletes): (bool, Vec<(String, String)>) =
        tokio::task::spawn_blocking(move || {
            st_db.db.write(|conn| {
                let (row_id, content_hash, custom_cover, custom_backend, custom_rkey): (
                    i64,
                    String,
                    String,
                    String,
                    String,
                ) = conn
                    .query_row(
                        "SELECT id, content_hash, custom_cover_file, custom_cover_backend_id, custom_cover_remote_key
                         FROM books WHERE public_id = ?1 AND deleted_at IS NOT NULL",
                        [&public_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?
                    .ok_or_else(|| AppError::NotFound("Book not found in trash".into()))?;

                let tx = conn.transaction()?;
                tx.execute("DELETE FROM books WHERE id = ?1", [row_id])?;
                let outcome =
                    storage::gc_blob_if_unreferenced(&tx, &st_db.storage_dir, &content_hash)?;
                tx.commit()?;

                let mut pending = outcome.remote_deletes;
                if custom_backend == crate::blob_store::LOCAL_BACKEND_ID || custom_backend.is_empty() {
                    storage::remove_cover_file_if_exists(&st_db.storage_dir, &custom_cover);
                } else if !custom_rkey.is_empty() {
                    pending.push((custom_backend, custom_rkey));
                }
                Ok::<_, AppError>((outcome.blob_deleted, pending))
            })
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    for (backend_id, rkey) in remote_deletes.drain(..) {
        if let Ok(backend) = state.storage_registry.get(&backend_id) {
            if let Err(err) = state.storage_registry.delete(&backend, &rkey).await {
                let msg = err.to_string();
                let _ = state.db.write(|conn| {
                    crate::blob_store::enqueue_pending_delete(conn, &backend_id, &rkey, &msg);
                    Ok(())
                });
            }
        }
    }

    Ok(Json(
        json!({ "purged": true, "blob_deleted": blob_deleted }),
    ))
}

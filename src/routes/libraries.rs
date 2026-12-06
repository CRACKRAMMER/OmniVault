use crate::{
    auth::Principal,
    db,
    error::AppError,
    models::{AdminLibraryRow, AdminUserInfo, LibraryGrantInfo, LibraryInfo, UserLibraryGrant},
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

fn slugify(name: &str, fallback_id: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace()) && !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback_id.to_owned()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn validate_visibility(vis: &str) -> Result<&'static str, AppError> {
    match vis.trim().to_ascii_lowercase().as_str() {
        "public" => Ok("public"),
        "private" => Ok("private"),
        _ => Err(AppError::BadRequest(
            "visibility must be 'public' or 'private'".into(),
        )),
    }
}

fn validate_grant_role(role: &str) -> Result<&'static str, AppError> {
    match role.trim().to_ascii_lowercase().as_str() {
        "reader" => Ok("reader"),
        "contributor" => Ok("contributor"),
        "manager" => Ok("manager"),
        _ => Err(AppError::BadRequest(
            "role must be 'reader', 'contributor', or 'manager'".into(),
        )),
    }
}

fn validate_quota_non_negative(val: i64, field: &str) -> Result<i64, AppError> {
    if val < 0 {
        return Err(AppError::BadRequest(format!(
            "{field} must be 0 (unlimited) or a positive integer"
        )));
    }
    Ok(val)
}

/// `GET /protocol/v1/libraries` — returns libraries accessible to the caller (respecting
/// public visibility, explicit user grants, scoped `ov2_*` token allow-lists, and per-library
/// client upload flags + quota usage).
pub async fn list_protocol(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:read")?;

    let p = principal.clone();
    let libraries = tokio::task::spawn_blocking(move || -> Result<Vec<LibraryInfo>, AppError> {
        let conn = state.db.read()?;
        let allowed = db::accessible_library_ids(&conn, &p)?;
        if allowed.is_empty() {
            return Ok(Vec::new());
        }
        let allowed_set: HashSet<&str> = allowed.iter().map(String::as_str).collect();
        let uploadable = db::uploadable_library_ids(&conn, &p)?;
        let uploadable_set: HashSet<&str> = uploadable.iter().map(String::as_str).collect();

        let mut stmt = conn.prepare(
            "SELECT l.id, l.slug, l.name, l.description, l.visibility, l.sort_order,
                    COUNT(CASE WHEN b.deleted_at IS NULL THEN b.id END) AS book_count,
                    l.allow_client_upload, l.max_books, l.max_bytes,
                    COALESCE(SUM(CASE WHEN b.deleted_at IS NULL THEN bl.size ELSE 0 END), 0) AS used_bytes,
                    l.created_at, l.updated_at
             FROM libraries l
             LEFT JOIN library_books lb ON lb.library_id = l.id
             LEFT JOIN books b ON b.id = lb.book_id
             LEFT JOIN book_blobs bl ON bl.content_hash = b.content_hash
             GROUP BY l.id
             ORDER BY l.sort_order ASC, l.created_at ASC, l.id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                let allow_client_upload = r.get::<_, i64>(7)? != 0;
                let can_upload = uploadable_set.contains(id.as_str());
                Ok(LibraryInfo {
                    id,
                    slug: r.get(1)?,
                    name: r.get(2)?,
                    description: r.get(3)?,
                    visibility: r.get(4)?,
                    sort_order: r.get(5)?,
                    book_count: r.get(6)?,
                    allow_client_upload,
                    can_upload,
                    max_books: r.get(8)?,
                    max_bytes: r.get(9)?,
                    used_bytes: r.get(10)?,
                    created_at: r.get(11)?,
                    updated_at: r.get(12)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(rows
            .into_iter()
            .filter(|lib| allowed_set.contains(lib.id.as_str()))
            .collect())
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "libraries": libraries })))
}

/// `GET /admin/api/libraries` — Super Admin sees all libraries; Librarians see only their assigned libraries.
pub async fn admin_list(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:write_public")?;

    let p = principal.clone();
    let libraries = tokio::task::spawn_blocking(move || -> Result<Vec<AdminLibraryRow>, AppError> {
        let conn = state.db.read()?;
        let manageable = db::manageable_library_ids(&conn, &p)?;
        let manageable_set: HashSet<String> = manageable.into_iter().collect();
        let uploadable = db::uploadable_library_ids(&conn, &p)?;
        let uploadable_set: HashSet<String> = uploadable.into_iter().collect();
        let is_super = p.has_perm("admin:*");

        let mut stmt = conn.prepare(
            "SELECT l.id, l.slug, l.name, l.description, l.visibility, l.sort_order,
                    (SELECT COUNT(*) FROM library_books lb INNER JOIN books b ON b.id = lb.book_id WHERE lb.library_id = l.id AND b.deleted_at IS NULL) AS book_count,
                    (SELECT COUNT(*) FROM library_grants lg WHERE lg.library_id = l.id)
                      + (SELECT COUNT(*) FROM library_email_grants leg WHERE leg.library_id = l.id) AS grant_count,
                    l.allow_client_upload, l.max_books, l.max_bytes,
                    (SELECT COALESCE(SUM(bl.size), 0)
                     FROM library_books lb
                     INNER JOIN books b ON b.id = lb.book_id
                     INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                     WHERE lb.library_id = l.id AND b.deleted_at IS NULL) AS used_bytes,
                    l.created_at, l.updated_at, l.storage_backend_id
             FROM libraries l
             ORDER BY l.sort_order ASC, l.created_at ASC, l.id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                let can_manage = is_super || manageable_set.contains(&id);
                let allow_client_upload = r.get::<_, i64>(8)? != 0;
                let can_upload = uploadable_set.contains(&id);
                Ok(AdminLibraryRow {
                    library: LibraryInfo {
                        id,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        description: r.get(3)?,
                        visibility: r.get(4)?,
                        sort_order: r.get(5)?,
                        book_count: r.get(6)?,
                        allow_client_upload,
                        can_upload,
                        max_books: r.get(9)?,
                        max_bytes: r.get(10)?,
                        used_bytes: r.get(11)?,
                        created_at: r.get(12)?,
                        updated_at: r.get(13)?,
                    },
                    grant_count: r.get(7)?,
                    can_manage,
                    storage_backend_id: r.get(14)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(rows
            .into_iter()
            .filter(|row| is_super || row.can_manage)
            .collect())
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "libraries": libraries })))
}

#[derive(Deserialize)]
pub struct CreateLibraryRequest {
    pub name: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_private_vis")]
    pub visibility: String,
    #[serde(default)]
    pub sort_order: Option<i64>,
    #[serde(default)]
    pub allow_client_upload: Option<bool>,
    #[serde(default)]
    pub max_books: Option<i64>,
    #[serde(default)]
    pub max_bytes: Option<i64>,
    #[serde(default)]
    pub storage_backend_id: Option<String>,
}

fn default_private_vis() -> String {
    "private".to_owned()
}

/// `POST /admin/api/libraries` — requires `admin:*`.
pub async fn admin_create(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<CreateLibraryRequest>,
) -> Result<(StatusCode, Json<LibraryInfo>), AppError> {
    principal.require_perm("admin:*")?;

    let name = req.name.trim().to_owned();
    if name.is_empty() || name.len() > 120 {
        return Err(AppError::BadRequest(
            "Library name must be between 1 and 120 characters".into(),
        ));
    }
    let description = req.description.unwrap_or_default().trim().to_owned();
    if description.len() > 1000 {
        return Err(AppError::BadRequest("Description is too long".into()));
    }
    let visibility = validate_visibility(&req.visibility)?.to_owned();
    let allow_client_upload = req.allow_client_upload.unwrap_or(false);
    let max_books = validate_quota_non_negative(
        req.max_books
            .unwrap_or_else(|| state.runtime_settings.default_library_max_books()),
        "max_books",
    )?;
    let max_bytes = validate_quota_non_negative(
        req.max_bytes
            .unwrap_or_else(|| state.runtime_settings.default_library_max_bytes()),
        "max_bytes",
    )?;
    let id = db::generate_library_id()?;
    let base_slug = req
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| slugify(s, &id))
        .unwrap_or_else(|| slugify(&name, &id));
    let sort_order = req.sort_order.unwrap_or(50);
    let storage_backend_id = req.storage_backend_id.unwrap_or_default().trim().to_owned();
    let now = db::now_ms();

    let created = tokio::task::spawn_blocking(move || -> Result<LibraryInfo, AppError> {
        state.db.write(|conn| {
            if !storage_backend_id.is_empty() {
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM storage_backends WHERE id = ?1 AND enabled = 1)",
                    [&storage_backend_id],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(AppError::BadRequest(format!(
                        "Unknown or disabled storage backend '{storage_backend_id}'"
                    )));
                }
            }
            let mut slug = base_slug.clone();
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM libraries WHERE slug = ?1)",
                [&slug],
                |r| r.get(0),
            )?;
            if exists {
                slug = format!("{}-{}", slug, &id[4..10]);
            }

            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO libraries(id, slug, name, description, visibility, sort_order, allow_client_upload, max_books, max_bytes, storage_backend_id, created_at, updated_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    id,
                    slug,
                    name,
                    description,
                    visibility,
                    sort_order,
                    if allow_client_upload { 1i64 } else { 0i64 },
                    max_books,
                    max_bytes,
                    storage_backend_id,
                    now,
                    now
                ],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            Ok(LibraryInfo {
                id,
                slug,
                name,
                description,
                visibility,
                sort_order,
                book_count: 0,
                allow_client_upload,
                can_upload: allow_client_upload,
                max_books,
                max_bytes,
                used_bytes: 0,
                created_at: now,
                updated_at: now,
            })
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok((StatusCode::CREATED, Json(created)))
}

#[derive(Deserialize)]
pub struct UpdateLibraryRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub visibility: Option<String>,
    pub sort_order: Option<i64>,
    pub allow_client_upload: Option<bool>,
    pub max_books: Option<i64>,
    pub max_bytes: Option<i64>,
    pub storage_backend_id: Option<String>,
}

/// `PATCH /admin/api/libraries/:id` — requires `admin:*`. Supports toggling public <-> private,
/// toggling client upload permission, and updating per-library book/storage quotas.
pub async fn admin_update(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(library_id): Path<String>,
    Json(req): Json<UpdateLibraryRequest>,
) -> Result<Json<LibraryInfo>, AppError> {
    principal.require_perm("admin:*")?;

    let name = match req.name {
        Some(n) => {
            let trimmed = n.trim().to_owned();
            if trimmed.is_empty() || trimmed.len() > 120 {
                return Err(AppError::BadRequest(
                    "Library name must be between 1 and 120 characters".into(),
                ));
            }
            Some(trimmed)
        }
        None => None,
    };
    let description = match req.description {
        Some(d) => {
            let trimmed = d.trim().to_owned();
            if trimmed.len() > 1000 {
                return Err(AppError::BadRequest("Description is too long".into()));
            }
            Some(trimmed)
        }
        None => None,
    };
    let visibility = match req.visibility {
        Some(v) => Some(validate_visibility(&v)?.to_owned()),
        None => None,
    };
    let sort_order = req.sort_order;
    let allow_client_upload_int = req.allow_client_upload.map(|b| if b { 1i64 } else { 0i64 });
    let max_books = match req.max_books {
        Some(v) => Some(validate_quota_non_negative(v, "max_books")?),
        None => None,
    };
    let max_bytes = match req.max_bytes {
        Some(v) => Some(validate_quota_non_negative(v, "max_bytes")?),
        None => None,
    };
    let storage_backend_id = req.storage_backend_id.map(|s| s.trim().to_owned());
    let now = db::now_ms();

    let updated = tokio::task::spawn_blocking(move || -> Result<LibraryInfo, AppError> {
        state.db.write(|conn| {
            if let Some(ref bid) = storage_backend_id {
                if !bid.is_empty() {
                    let exists: bool = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM storage_backends WHERE id = ?1 AND enabled = 1)",
                        [bid],
                        |r| r.get(0),
                    )?;
                    if !exists {
                        return Err(AppError::BadRequest(format!(
                            "Unknown or disabled storage backend '{bid}'"
                        )));
                    }
                }
            }
            let cur_vis: Option<String> = conn
                .query_row(
                    "SELECT visibility FROM libraries WHERE id = ?1",
                    [&library_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(cur_vis) = cur_vis else {
                return Err(AppError::NotFound("Library not found".into()));
            };

            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE libraries
                 SET name = COALESCE(?1, name),
                     description = COALESCE(?2, description),
                     visibility = COALESCE(?3, visibility),
                     sort_order = COALESCE(?4, sort_order),
                     allow_client_upload = COALESCE(?5, allow_client_upload),
                     max_books = COALESCE(?6, max_books),
                     max_bytes = COALESCE(?7, max_bytes),
                     storage_backend_id = COALESCE(?8, storage_backend_id),
                     updated_at = ?9
                 WHERE id = ?10",
                params![
                    name,
                    description,
                    visibility,
                    sort_order,
                    allow_client_upload_int,
                    max_books,
                    max_bytes,
                    storage_backend_id,
                    now,
                    library_id
                ],
            )?;
            if visibility.as_deref().is_some_and(|v| v != cur_vis) {
                db::recompute_all_visibilities_for_library(&tx, &library_id)?;
            } else {
                db::bump_public_catalog_seq(&tx)?;
            }
            tx.commit()?;

            let info = conn.query_row(
                "SELECT l.id, l.slug, l.name, l.description, l.visibility, l.sort_order,
                        (SELECT COUNT(*) FROM library_books lb INNER JOIN books b ON b.id = lb.book_id WHERE lb.library_id = l.id AND b.deleted_at IS NULL),
                        l.allow_client_upload, l.max_books, l.max_bytes,
                        (SELECT COALESCE(SUM(bl.size), 0)
                         FROM library_books lb
                         INNER JOIN books b ON b.id = lb.book_id
                         INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                         WHERE lb.library_id = l.id AND b.deleted_at IS NULL),
                        l.created_at, l.updated_at
                 FROM libraries l WHERE l.id = ?1",
                [&library_id],
                |r| {
                    let allow = r.get::<_, i64>(7)? != 0;
                    Ok(LibraryInfo {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        description: r.get(3)?,
                        visibility: r.get(4)?,
                        sort_order: r.get(5)?,
                        book_count: r.get(6)?,
                        allow_client_upload: allow,
                        can_upload: allow,
                        max_books: r.get(8)?,
                        max_bytes: r.get(9)?,
                        used_bytes: r.get(10)?,
                        created_at: r.get(11)?,
                        updated_at: r.get(12)?,
                    })
                },
            )?;
            Ok(info)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(updated))
}

/// `DELETE /admin/api/libraries/:id` — requires `admin:*`.
/// Removes the library and its memberships/grants without deleting book blobs (books in other
/// libraries remain unaffected; orphaned books stay accessible in Admin Catalog).
pub async fn admin_delete(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(library_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;

    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        state.db.write(|conn| {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                [&library_id],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(AppError::NotFound("Library not found".into()));
            }

            let tx = conn.transaction()?;
            let affected_books: Vec<i64> = {
                let mut stmt =
                    tx.prepare("SELECT book_id FROM library_books WHERE library_id = ?1")?;
                let rows = stmt
                    .query_map([&library_id], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };
            tx.execute("DELETE FROM libraries WHERE id = ?1", [&library_id])?;
            for bid in affected_books {
                let _ = db::sync_book_visibility_from_libraries(&tx, bid)?;
            }
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "deleted": true })))
}

/// `GET /admin/api/libraries/:id/grants` — requires `admin:*`.
pub async fn admin_list_grants(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(library_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;

    let grants = tokio::task::spawn_blocking(move || -> Result<Vec<LibraryGrantInfo>, AppError> {
        let conn = state.db.read()?;
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
            [&library_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(AppError::NotFound("Library not found".into()));
        }

        let mut out = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT lg.user_id, COALESCE(u.email, ''), COALESCE(u.name, lg.user_id), lg.role, lg.granted_by, lg.created_at
                 FROM library_grants lg
                 LEFT JOIN users u ON u.id = lg.user_id
                 WHERE lg.library_id = ?1
                 ORDER BY lg.created_at DESC",
            )?;
            for row in stmt.query_map([&library_id], |r| {
                Ok(LibraryGrantInfo {
                    library_id: library_id.clone(),
                    user_id: Some(r.get(0)?),
                    email: r.get(1)?,
                    name: r.get(2)?,
                    role: r.get(3)?,
                    is_pending_email: false,
                    granted_by: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })? {
                out.push(row?);
            }
        }
        {
            let mut estmt = conn.prepare(
                "SELECT email_lower, role, granted_by, created_at
                 FROM library_email_grants
                 WHERE library_id = ?1
                 ORDER BY created_at DESC",
            )?;
            for row in estmt.query_map([&library_id], |r| {
                let email: String = r.get(0)?;
                Ok(LibraryGrantInfo {
                    library_id: library_id.clone(),
                    user_id: None,
                    email: email.clone(),
                    name: email,
                    role: r.get(1)?,
                    is_pending_email: true,
                    granted_by: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })? {
                out.push(row?);
            }
        }
        Ok(out)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "grants": grants })))
}

#[derive(Deserialize)]
pub struct UpsertGrantRequest {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default = "default_reader_role")]
    pub role: String,
}

fn default_reader_role() -> String {
    "reader".to_owned()
}

/// `POST /admin/api/libraries/:id/grants` — requires `admin:*`.
/// Authorizes a registered user (by `user_id` or `email`) or pre-authorizes an `email` before
/// their first login to access (`reader`) or manage (`manager`) the specified library.
pub async fn admin_upsert_grant(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(library_id): Path<String>,
    Json(req): Json<UpsertGrantRequest>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;

    let role = validate_grant_role(&req.role)?.to_owned();
    let user_id_req = req
        .user_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let email_req = req
        .email
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if user_id_req.is_none() && email_req.is_none() {
        return Err(AppError::BadRequest(
            "Provide either user_id or email to grant library access".into(),
        ));
    }
    if let Some(ref em) = email_req {
        if !em.contains('@') || em.len() > 254 {
            return Err(AppError::BadRequest("Invalid email address".into()));
        }
    }

    let granted_by = principal.user_id.clone();
    let now = db::now_ms();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        state.db.write(|conn| {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                [&library_id],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(AppError::NotFound("Library not found".into()));
            }

            // Resolve user_id either directly or via existing email match in `users`.
            let resolved_uid: Option<String> = if let Some(uid) = user_id_req {
                if matches!(
                    uid.as_str(),
                    db::SYSTEM_PUBLIC_USER_ID | db::PUBLIC_GUEST_USER_ID
                ) {
                    return Err(AppError::BadRequest(
                        "Cannot grant library access to system guest principal".into(),
                    ));
                }
                let ok: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1)",
                    [&uid],
                    |r| r.get(0),
                )?;
                if !ok {
                    return Err(AppError::NotFound("User not found".into()));
                }
                Some(uid)
            } else if let Some(ref em) = email_req {
                conn.query_row(
                    "SELECT id FROM users WHERE trim(lower(email)) = ?1 AND id NOT IN ('system_public', 'public_guest') LIMIT 1",
                    [em],
                    |r| r.get(0),
                )
                .optional()?
            } else {
                None
            };

            let tx = conn.transaction()?;
            let result = if let Some(uid) = resolved_uid {
                tx.execute(
                    "INSERT INTO library_grants(library_id, user_id, role, granted_by, created_at)
                     VALUES(?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(library_id, user_id) DO UPDATE SET role = excluded.role, granted_by = excluded.granted_by",
                    params![library_id, uid, role, granted_by, now],
                )?;
                if let Some(ref em) = email_req {
                    tx.execute(
                        "DELETE FROM library_email_grants WHERE library_id = ?1 AND email_lower = ?2",
                        params![library_id, em],
                    )?;
                }
                db::bump_user_catalog_seq(&tx, &uid)?;
                json!({
                    "library_id": library_id,
                    "user_id": uid,
                    "role": role,
                    "pending_email": false,
                })
            } else {
                let em = email_req.unwrap();
                tx.execute(
                    "INSERT INTO library_email_grants(library_id, email_lower, role, granted_by, created_at)
                     VALUES(?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(library_id, email_lower) DO UPDATE SET role = excluded.role, granted_by = excluded.granted_by",
                    params![library_id, em, role, granted_by, now],
                )?;
                json!({
                    "library_id": library_id,
                    "email": em,
                    "role": role,
                    "pending_email": true,
                })
            };
            tx.commit()?;
            Ok(result)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(outcome))
}

#[derive(Deserialize, Default)]
pub struct DeleteGrantQuery {
    pub user_id: Option<String>,
    pub email: Option<String>,
}

/// `DELETE /admin/api/libraries/:id/grants?user_id=...&email=...` — requires `admin:*`.
pub async fn admin_delete_grant(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(library_id): Path<String>,
    Query(q): Query<DeleteGrantQuery>,
) -> Result<StatusCode, AppError> {
    principal.require_perm("admin:*")?;

    let uid = q
        .user_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let email = q
        .email
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if uid.is_none() && email.is_none() {
        return Err(AppError::BadRequest(
            "Provide user_id or email query parameter".into(),
        ));
    }

    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        state.db.write(|conn| {
            let tx = conn.transaction()?;
            if let Some(ref u) = uid {
                tx.execute(
                    "DELETE FROM library_grants WHERE library_id = ?1 AND user_id = ?2",
                    params![library_id, u],
                )?;
                db::bump_user_catalog_seq(&tx, u)?;
            }
            if let Some(ref em) = email {
                tx.execute(
                    "DELETE FROM library_email_grants WHERE library_id = ?1 AND email_lower = ?2",
                    params![library_id, em],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /admin/api/users` — lists all known users + their library grants & pending email grants.
pub async fn admin_list_users(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;

    let payload = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        let conn = state.db.read()?;
        let mut grants_by_user: HashMap<String, Vec<UserLibraryGrant>> = HashMap::new();
        {
            let mut gstmt = conn.prepare(
                "SELECT lg.user_id, lg.library_id, l.name, l.visibility, lg.role
                 FROM library_grants lg
                 INNER JOIN libraries l ON l.id = lg.library_id
                 ORDER BY l.sort_order ASC, l.created_at ASC",
            )?;
            for row in gstmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    UserLibraryGrant {
                        library_id: r.get(1)?,
                        library_name: r.get(2)?,
                        library_visibility: r.get(3)?,
                        role: r.get(4)?,
                    },
                ))
            })? {
                let (uid, grant) = row?;
                grants_by_user.entry(uid).or_default().push(grant);
            }
        }

        let mut ustmt = conn.prepare(
            "SELECT id, email, name, role, last_seen_at
             FROM users
             WHERE id NOT IN ('system_public', 'public_guest')
             ORDER BY last_seen_at DESC, id ASC",
        )?;
        let users = ustmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                Ok(AdminUserInfo {
                    grants: grants_by_user.remove(&id).unwrap_or_default(),
                    id,
                    email: r.get(1)?,
                    name: r.get(2)?,
                    role: r.get(3)?,
                    last_seen_at: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut estmt = conn.prepare(
            "SELECT leg.library_id, leg.email_lower, leg.role, leg.granted_by, leg.created_at
             FROM library_email_grants leg
             ORDER BY leg.created_at DESC",
        )?;
        let pending_email_grants = estmt
            .query_map([], |r| {
                let email: String = r.get(1)?;
                Ok(LibraryGrantInfo {
                    library_id: r.get(0)?,
                    user_id: None,
                    email: email.clone(),
                    name: email,
                    role: r.get(2)?,
                    is_pending_email: true,
                    granted_by: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(json!({
            "users": users,
            "pending_email_grants": pending_email_grants,
        }))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(payload))
}

#[derive(Deserialize)]
pub struct SetBookLibrariesRequest {
    pub library_ids: Vec<String>,
}

/// `PUT /admin/api/books/:id/libraries` — sets many-to-many library memberships with zero disk duplication.
/// Super Admin can assign any libraries; Librarians can only mutate memberships within their managed libraries.
pub async fn admin_set_book_libraries(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(public_id): Path<String>,
    Json(req): Json<SetBookLibrariesRequest>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:write_public")?;

    let p = principal.clone();
    let now = db::now_ms();
    let result = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        state.db.write(|conn| {
            let book_row_id: i64 = conn
                .query_row(
                    "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&public_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Book not found".into()))?;

            let is_super = p.has_perm("admin:*");
            let manageable: HashSet<String> =
                db::manageable_library_ids(conn, &p)?.into_iter().collect();
            if !is_super {
                if manageable.is_empty() {
                    return Err(AppError::Forbidden(
                        "No libraries are assigned to your manager role".into(),
                    ));
                }
                let current_libs = db::book_library_ids(conn, book_row_id)?;
                if !current_libs.iter().any(|lid| manageable.contains(lid)) {
                    return Err(AppError::Forbidden(
                        "You are not authorized to reassign books outside your assigned libraries"
                            .into(),
                    ));
                }
            }

            let requested: Vec<String> = req
                .library_ids
                .into_iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();

            for lid in &requested {
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                    [lid],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(AppError::BadRequest(format!("Unknown library id '{lid}'")));
                }
                if !is_super && !manageable.contains(lid) {
                    return Err(AppError::Forbidden(format!(
                        "You are not authorized to manage library '{lid}'"
                    )));
                }
            }

            let tx = conn.transaction()?;
            if is_super {
                tx.execute(
                    "DELETE FROM library_books WHERE book_id = ?1",
                    [book_row_id],
                )?;
                for lid in &requested {
                    tx.execute(
                        "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at) VALUES(?1, ?2, ?3)",
                        params![lid, book_row_id, now],
                    )?;
                }
            } else {
                // Only update links for libraries this librarian is authorized to manage.
                let requested_set: HashSet<&str> = requested.iter().map(String::as_str).collect();
                for lid in &manageable {
                    if requested_set.contains(lid.as_str()) {
                        tx.execute(
                            "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at) VALUES(?1, ?2, ?3)",
                            params![lid, book_row_id, now],
                        )?;
                    } else {
                        tx.execute(
                            "DELETE FROM library_books WHERE library_id = ?1 AND book_id = ?2",
                            params![lid, book_row_id],
                        )?;
                    }
                }
            }
            let vis = db::sync_book_visibility_from_libraries(&tx, book_row_id)?;
            tx.execute(
                "UPDATE books SET updated_at = ?1 WHERE id = ?2",
                params![now, book_row_id],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            let final_libs: Vec<String> = db::book_library_ids(conn, book_row_id)?
                .into_iter()
                .filter(|lid| is_super || manageable.contains(lid))
                .collect();
            Ok(json!({
                "id": public_id,
                "library_ids": final_libs,
                "visibility": vis,
            }))
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(result))
}

/// `POST /admin/api/libraries/:lib_id/books/:book_id` — add book to a library (many-to-many, zero disk dup).
pub async fn admin_add_book_to_library(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((library_id, public_id)): Path<(String, String)>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:write_public")?;
    let p = principal.clone();
    let now = db::now_ms();

    let result = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        state.db.write(|conn| {
            let is_super = p.has_perm("admin:*");
            let manageable: HashSet<String> =
                db::manageable_library_ids(conn, &p)?.into_iter().collect();
            if !is_super && !manageable.contains(&library_id) {
                return Err(AppError::Forbidden(
                    "You are not authorized to manage this library".into(),
                ));
            }
            let lib_exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                [&library_id],
                |r| r.get(0),
            )?;
            if !lib_exists {
                return Err(AppError::NotFound("Library not found".into()));
            }
            let book_row_id: i64 = conn
                .query_row(
                    "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&public_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Book not found".into()))?;
            if !is_super {
                let current_libs = db::book_library_ids(conn, book_row_id)?;
                if !current_libs.iter().any(|lid| manageable.contains(lid)) {
                    return Err(AppError::Forbidden(
                        "You are not authorized to add books outside your assigned libraries"
                            .into(),
                    ));
                }
            }

            let tx = conn.transaction()?;
            tx.execute(
                "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at) VALUES(?1, ?2, ?3)",
                params![library_id, book_row_id, now],
            )?;
            let vis = db::sync_book_visibility_from_libraries(&tx, book_row_id)?;
            tx.execute(
                "UPDATE books SET updated_at = ?1 WHERE id = ?2",
                params![now, book_row_id],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            let libs: Vec<String> = db::book_library_ids(conn, book_row_id)?
                .into_iter()
                .filter(|lid| is_super || manageable.contains(lid))
                .collect();
            Ok(json!({ "id": public_id, "library_ids": libs, "visibility": vis }))
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(result))
}

/// `DELETE /admin/api/libraries/:lib_id/books/:book_id` — remove book from a library without deleting its blob.
pub async fn admin_remove_book_from_library(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((library_id, public_id)): Path<(String, String)>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("books:write_public")?;
    let p = principal.clone();
    let now = db::now_ms();

    let result = tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
        state.db.write(|conn| {
            let is_super = p.has_perm("admin:*");
            let manageable: HashSet<String> =
                db::manageable_library_ids(conn, &p)?.into_iter().collect();
            if !is_super && !manageable.contains(&library_id) {
                return Err(AppError::Forbidden(
                    "You are not authorized to manage this library".into(),
                ));
            }
            let book_row_id: i64 = conn
                .query_row(
                    "SELECT id FROM books WHERE public_id = ?1 AND deleted_at IS NULL",
                    [&public_id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| AppError::NotFound("Book not found".into()))?;
            if !is_super {
                let current_libs = db::book_library_ids(conn, book_row_id)?;
                if !current_libs.contains(&library_id) {
                    return Err(AppError::NotFound(
                        "Book is not linked to this library".into(),
                    ));
                }
            }

            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM library_books WHERE library_id = ?1 AND book_id = ?2",
                params![library_id, book_row_id],
            )?;
            let vis = db::sync_book_visibility_from_libraries(&tx, book_row_id)?;
            tx.execute(
                "UPDATE books SET updated_at = ?1 WHERE id = ?2",
                params![now, book_row_id],
            )?;
            db::bump_public_catalog_seq(&tx)?;
            tx.commit()?;

            let libs: Vec<String> = db::book_library_ids(conn, book_row_id)?
                .into_iter()
                .filter(|lid| is_super || manageable.contains(lid))
                .collect();
            Ok(json!({ "id": public_id, "library_ids": libs, "visibility": vis }))
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(result))
}

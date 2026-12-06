use crate::{
    auth::Principal, db, error::AppError, file_ops, metadata, models::CatalogBook, storage,
    AppState,
};
use axum::{
    extract::{multipart::Field, Multipart, State},
    http::StatusCode,
    Extension, Json,
};
use rusqlite::{params, OptionalExtension};
use std::{
    collections::HashSet,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::io::AsyncWriteExt;

static UPLOAD_ID: AtomicU64 = AtomicU64::new(0);

const MAX_TEXT_FIELD_BYTES: usize = 16 * 1024;
const MAX_TITLE_LEN: usize = 1000;
const MAX_AUTHOR_LEN: usize = 1000;
const MAX_DESC_LEN: usize = 4000;
const MAX_TAGS_COUNT: usize = 30;
const MAX_TAG_LEN: usize = 100;
const MAX_LIBRARY_IDS: usize = 50;

/// RAII guard that always removes a temporary `.upload-*` file on early return, error, or Future
/// cancellation (client TCP abort), preventing orphaned disk bloat.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("TempFileGuard path missing")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

async fn read_bounded_text(field: &mut Field<'_>, max_bytes: usize) -> Result<String, AppError> {
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| AppError::BadRequest(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::BadRequest(
                "Upload metadata field exceeds maximum allowed length".into(),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|_| AppError::BadRequest("Upload metadata field must be valid UTF-8".into()))
}

fn parse_library_ids_field(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(parsed) = serde_json::from_str::<Vec<String>>(trimmed) {
        return parsed
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
    }
    trimmed
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn validate_upload_metadata(
    title: &Option<String>,
    author: &Option<String>,
    description: &Option<String>,
    tags: &Option<Vec<String>>,
    library_ids: &[String],
) -> Result<(), AppError> {
    if library_ids.len() > MAX_LIBRARY_IDS {
        return Err(AppError::BadRequest(
            "Too many library_ids specified".into(),
        ));
    }
    if let Some(t) = title {
        if t.chars().count() > MAX_TITLE_LEN {
            return Err(AppError::BadRequest("Title too long".into()));
        }
    }
    if let Some(a) = author {
        if a.chars().count() > MAX_AUTHOR_LEN {
            return Err(AppError::BadRequest("Author too long".into()));
        }
    }
    if let Some(d) = description {
        if d.chars().count() > MAX_DESC_LEN {
            return Err(AppError::BadRequest("Description too long".into()));
        }
    }
    if let Some(list) = tags {
        if list.len() > MAX_TAGS_COUNT {
            return Err(AppError::BadRequest("At most 30 tags are allowed".into()));
        }
        if list.iter().any(|t| t.chars().count() > MAX_TAG_LEN) {
            return Err(AppError::BadRequest("Tag too long".into()));
        }
    }
    Ok(())
}

/// Strict magic-byte & structural integrity validation so renamed binaries/executables or non-EPUB
/// ZIP archives cannot be smuggled in as EPUB, PDF, TXT, or Markdown files.
fn validate_file_magic(path: &Path, filename: &str) -> Result<(), AppError> {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut file = std::fs::File::open(path)?;
    let mut header = vec![0u8; 8192];
    let n = file.read(&mut header)?;
    header.truncate(n);

    if header.is_empty() {
        return Err(AppError::BadRequest("Uploaded file is empty".into()));
    }

    match ext.as_str() {
        "epub" => {
            let is_zip = header.len() >= 4
                && header[0] == b'P'
                && header[1] == b'K'
                && matches!((header[2], header[3]), (3, 4) | (5, 6) | (7, 8));
            if !is_zip {
                return Err(AppError::BadRequest(
                    "Invalid EPUB file: missing ZIP header signature".into(),
                ));
            }
            // Verify archive actually contains an EPUB `META-INF/container.xml` entry so arbitrary
            // `.zip`/`.jar`/`.apk`/`.docx` archives renamed to `.epub` are rejected.
            let mut archive = zip::ZipArchive::new(std::fs::File::open(path)?)
                .map_err(|_| AppError::BadRequest("Invalid EPUB archive".into()))?;
            if archive.by_name("META-INF/container.xml").is_err() {
                return Err(AppError::BadRequest(
                    "Invalid EPUB file: missing META-INF/container.xml".into(),
                ));
            }
        }
        "pdf" => {
            let probe = &header[..header.len().min(32)];
            let has_pdf = probe.windows(5).any(|w| w == b"%PDF-");
            if !has_pdf {
                return Err(AppError::BadRequest(
                    "Invalid PDF file: missing %PDF- header signature".into(),
                ));
            }
        }
        "txt" | "md" | "markdown" => {
            let is_utf16_le = header.len() >= 2 && header[0] == 0xFF && header[1] == 0xFE;
            let is_utf16_be = header.len() >= 2 && header[0] == 0xFE && header[1] == 0xFF;
            if is_utf16_le || is_utf16_be {
                let body = &header[2..];
                // Must contain even number of bytes (ignoring odd tail caused by 8192 truncation)
                // and decode cleanly as UTF-16 without embedded NUL code units.
                let even_len = body.len() - (body.len() % 2);
                let units: Vec<u16> = body[..even_len]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| {
                        if is_utf16_le {
                            u16::from_le_bytes(*pair)
                        } else {
                            u16::from_be_bytes(*pair)
                        }
                    })
                    .collect();
                if units.is_empty() || units.contains(&0u16) || String::from_utf16(&units).is_err()
                {
                    return Err(AppError::BadRequest(
                        "Invalid UTF-16 text/Markdown file: binary content detected".into(),
                    ));
                }
            } else if header.contains(&0u8) {
                return Err(AppError::BadRequest(
                    "Invalid text/Markdown file: binary content detected".into(),
                ));
            }
        }
        _ => {
            return Err(AppError::BadRequest(
                "Supported formats: TXT, Markdown, EPUB, PDF".into(),
            ));
        }
    }
    Ok(())
}

/// `POST /protocol/v1/books/upload` — Per-library opt-in client upload.
pub async fn protocol_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    multipart: Multipart,
) -> Result<(StatusCode, Json<CatalogBook>), AppError> {
    if db::is_client_upload_token_blocked(&principal) || !principal.has_perm("books:read") {
        return Err(AppError::Forbidden(
            "Client book uploads require a primary signed-in account with library upload permission"
                .into(),
        ));
    }

    let now_instant = Instant::now();
    if state
        .upload_limiter
        .is_limited(&principal.user_id, now_instant)
    {
        return Err(AppError::TooManyRequests(
            "Upload rate limit exceeded. Please wait before uploading more books.".into(),
        ));
    }

    // Fail fast before buffering 100 MiB if caller has zero uploadable libraries at all.
    let st_check = state.clone();
    let p_check = principal.clone();
    let uploadable_any = tokio::task::spawn_blocking(move || -> Result<Vec<String>, AppError> {
        let conn = st_check.db.read()?;
        db::uploadable_library_ids(&conn, &p_check)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    if uploadable_any.is_empty() {
        return Err(AppError::Forbidden(
            "No libraries are enabled for client upload for your account".into(),
        ));
    }

    let _ = state
        .upload_limiter
        .record_failure(&principal.user_id, now_instant);

    handle_upload(state, principal, multipart, false).await
}

/// `POST /admin/api/books/upload` — Super Admin or assigned Library Manager upload.
pub async fn handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    multipart: Multipart,
) -> Result<(StatusCode, Json<CatalogBook>), AppError> {
    if !principal.has_perm("books:write_public") && !principal.has_perm("admin:*") {
        return Err(AppError::Forbidden(
            "Uploading books requires library administrator permission".into(),
        ));
    }
    handle_upload(state, principal, multipart, true).await
}

async fn handle_upload(
    state: Arc<AppState>,
    principal: Principal,
    mut multipart: Multipart,
    is_admin_route: bool,
) -> Result<(StatusCode, Json<CatalogBook>), AppError> {
    let mut visibility_hint: Option<String> = None;
    let mut library_ids_req: Vec<String> = Vec::new();
    let mut title_override: Option<String> = None;
    let mut author_override: Option<String> = None;
    let mut desc_override: Option<String> = None;
    let mut tags_override: Option<Vec<String>> = None;
    let mut uploaded_file: Option<(TempFileGuard, String, u64)> = None;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(e.to_string()))?
    {
        match field.name() {
            Some("library_ids") | Some("library_id") => {
                let text = read_bounded_text(&mut field, MAX_TEXT_FIELD_BYTES).await?;
                library_ids_req.extend(parse_library_ids_field(&text));
            }
            Some("visibility") => {
                let text = read_bounded_text(&mut field, 64).await?;
                let v = text.trim().to_lowercase();
                if !v.is_empty() {
                    visibility_hint = Some(v);
                }
            }
            Some("title") => {
                let text = read_bounded_text(&mut field, MAX_TEXT_FIELD_BYTES).await?;
                if !text.trim().is_empty() {
                    title_override = Some(text.trim().to_owned());
                }
            }
            Some("author") => {
                let text = read_bounded_text(&mut field, MAX_TEXT_FIELD_BYTES).await?;
                author_override = Some(text.trim().to_owned());
            }
            Some("description") => {
                let text = read_bounded_text(&mut field, MAX_TEXT_FIELD_BYTES).await?;
                desc_override = Some(text.trim().to_owned());
            }
            Some("tags") => {
                let text = read_bounded_text(&mut field, MAX_TEXT_FIELD_BYTES).await?;
                if let Ok(parsed) = serde_json::from_str::<Vec<String>>(&text) {
                    let cleaned: Vec<String> = parsed
                        .into_iter()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect();
                    tags_override = Some(cleaned);
                } else {
                    let parsed: Vec<String> = text
                        .split(',')
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !parsed.is_empty() {
                        tags_override = Some(parsed);
                    }
                }
            }
            Some("file") => {
                if uploaded_file.is_some() {
                    continue;
                }
                let filename = field
                    .file_name()
                    .ok_or_else(|| AppError::BadRequest("Missing filename".into()))?
                    .to_owned();
                if !storage::safe_filename(&filename) {
                    return Err(AppError::BadRequest(
                        "Supported formats: TXT, Markdown, EPUB, PDF".into(),
                    ));
                }

                let temporary = state.storage_dir.join(format!(
                    ".upload-{}-{}",
                    db::now_ms(),
                    UPLOAD_ID.fetch_add(1, Ordering::Relaxed)
                ));
                let guard = TempFileGuard::new(temporary.clone());
                let mut file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&temporary)
                    .await?;

                let mut size = 0u64;
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|e| AppError::BadRequest(e.to_string()))?
                {
                    size += chunk.len() as u64;
                    if size > 100 * 1024 * 1024 {
                        return Err(AppError::PayloadTooLarge("Book exceeds 100 MiB".into()));
                    }
                    file.write_all(&chunk).await?;
                }
                file.flush().await?;
                file.sync_all().await?;
                drop(file);
                uploaded_file = Some((guard, filename, size));
            }
            _ => {}
        }
    }

    let Some((mut temp_guard, filename, size)) = uploaded_file else {
        return Err(AppError::BadRequest("No file field".into()));
    };

    if let Some(ref v) = visibility_hint {
        if !matches!(v.as_str(), "private" | "public") {
            return Err(AppError::BadRequest(
                "visibility must be 'private' or 'public'".into(),
            ));
        }
    }

    let mut seen_libs = HashSet::new();
    library_ids_req.retain(|id| seen_libs.insert(id.clone()));

    validate_upload_metadata(
        &title_override,
        &author_override,
        &desc_override,
        &tags_override,
        &library_ids_req,
    )?;

    if !is_admin_route && library_ids_req.len() != 1 {
        return Err(AppError::BadRequest(
            "Client uploads must specify a single target library_id".into(),
        ));
    }

    // Preliminary authorization check BEFORE expensive EPUB/PDF (`lopdf`) parsing!
    if !is_admin_route {
        let st_pre = state.clone();
        let p_pre = principal.clone();
        let target_lid = library_ids_req[0].clone();
        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            let conn = st_pre.db.read()?;
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                [&target_lid],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(AppError::NotFound(format!(
                    "Unknown library id '{target_lid}'"
                )));
            }
            let uploadable = db::uploadable_library_ids(&conn, &p_pre)?;
            if !uploadable.iter().any(|id| id == &target_lid) {
                return Err(AppError::Forbidden(
                    "You are not authorized to upload books into this library".into(),
                ));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    }

    let inspect_path = temp_guard.path().to_path_buf();
    let inspect_name = filename.clone();
    let (meta, file_mtime) = tokio::task::spawn_blocking(move || {
        validate_file_magic(&inspect_path, &inspect_name)?;
        let mtime = std::fs::metadata(&inspect_path)
            .map(|m| storage::file_mtime_ns(&m))
            .unwrap_or(0);
        let meta = metadata::inspect(&inspect_path, &inspect_name)?;
        Ok::<_, AppError>((meta, mtime))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let book_key = format!("book:{}:{}", meta.format, meta.hash);
    let now = db::now_ms();
    let blob_rel = storage::blob_relpath_for(&meta.hash, &meta.format);
    let temp_name = temp_guard.path().file_name().unwrap().to_os_string();

    // Phase A: Fast read-only preflight to resolve target backend and check whether this
    // content_hash already exists (so S3/R2 network I/O NEVER holds the SQLite write lock).
    let preflight_st = state.clone();
    let preflight_p = principal.clone();
    let preflight_hash = meta.hash.clone();
    let preflight_libs_req = library_ids_req.clone();
    let preflight_vis_hint = visibility_hint.clone();
    let preflight_target_backend: Option<Arc<crate::blob_store::ResolvedBackend>> =
        tokio::task::spawn_blocking(move || -> Result<Option<Arc<crate::blob_store::ResolvedBackend>>, AppError> {
            let conn = preflight_st.db.read()?;
            let blob_exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM book_blobs WHERE content_hash = ?1)",
                [&preflight_hash],
                |r| r.get(0),
            )?;
            if blob_exists {
                return Ok(None);
            }
            // Verify caller has write access & quota headroom before pushing bytes to S3/R2
            let mut hint_libs = preflight_libs_req.clone();
            if !is_admin_route {
                let uploadable: HashSet<String> = db::uploadable_library_ids(&conn, &preflight_p)?
                    .into_iter()
                    .collect();
                if hint_libs.is_empty() || !uploadable.contains(&hint_libs[0]) {
                    return Ok(None);
                }
                let lib_id = &hint_libs[0];
                let quota: Option<(i64, i64, i64, i64)> = conn
                    .query_row(
                        "SELECT l.max_books, l.max_bytes,
                                (SELECT COUNT(*) FROM library_books lb
                                 INNER JOIN books b ON b.id = lb.book_id
                                 WHERE lb.library_id = l.id AND b.deleted_at IS NULL),
                                (SELECT COALESCE(SUM(bl.size), 0) FROM library_books lb
                                 INNER JOIN books b ON b.id = lb.book_id
                                 INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
                                 WHERE lb.library_id = l.id AND b.deleted_at IS NULL)
                         FROM libraries l
                         WHERE l.id = ?1",
                        [lib_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                if let Some((max_books, max_bytes, cur_books, cur_bytes)) = quota {
                    if max_books > 0 && cur_books >= max_books {
                        return Err(AppError::PayloadTooLarge(format!(
                            "Library has reached its maximum book limit ({max_books})"
                        )));
                    }
                    if max_bytes > 0 && cur_bytes.saturating_add(size as i64) > max_bytes {
                        return Err(AppError::PayloadTooLarge(format!(
                            "Library storage quota ({max_bytes} bytes) would be exceeded"
                        )));
                    }
                }
            } else if !preflight_p.has_perm("admin:*") {
                let manageable: HashSet<String> = db::manageable_library_ids(&conn, &preflight_p)?
                    .into_iter()
                    .collect();
                if manageable.is_empty() {
                    return Ok(None);
                }
                if !hint_libs.is_empty() && !hint_libs.iter().all(|l| manageable.contains(l)) {
                    return Ok(None);
                }
                if hint_libs.is_empty() {
                    hint_libs = db::manageable_library_ids(&conn, &preflight_p)?
                        .into_iter()
                        .take(1)
                        .collect();
                }
            } else if hint_libs.is_empty() {
                if preflight_vis_hint.as_deref() == Some("private") {
                    if let Some(pid) = conn
                        .query_row(
                            "SELECT id FROM libraries WHERE visibility = 'private' ORDER BY sort_order ASC, created_at ASC LIMIT 1",
                            [],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?
                    {
                        hint_libs.push(pid);
                    }
                } else if let Ok(pub_id) = db::default_public_library_id(&conn) {
                    hint_libs.push(pub_id);
                }
            }

            let backend = preflight_st
                .storage_registry
                .resolve_write_backend(&conn, &hint_libs)?;
            if backend.is_local() {
                Ok(None)
            } else {
                Ok(Some(backend))
            }
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    // Phase B: If target backend is S3/R2 and blob does not yet exist, upload blob & extracted cover
    // BEFORE committing SQLite so metadata never points at a missing remote object.
    let mut remote_uploaded: Option<(
        Arc<crate::blob_store::ResolvedBackend>,
        String, // blob remote key
        String, // extracted_cover_file
        String, // cover_backend_id
        String, // cover_remote_key
    )> = None;

    if let Some(backend) = preflight_target_backend {
        let blob_rkey = backend.remote_key_for_blob(&meta.hash, &meta.format);
        let mime = crate::routes::content::mime_for_filename(&filename);
        state
            .storage_registry
            .put_file(
                &backend,
                &blob_rkey,
                temp_guard.path(),
                mime,
                size,
                Some(&meta.hash),
            )
            .await?;

        let mut ext_cover_file = String::new();
        let mut cov_bid = crate::blob_store::LOCAL_BACKEND_ID.to_owned();
        let mut cov_rkey = String::new();
        if let Some(ref bytes) = meta.cover_bytes {
            let candidate = format!("{}.{}", meta.hash, metadata::cover_ext(&meta.cover_mime));
            let rkey = backend.remote_key_for_cover(&candidate);
            if state
                .storage_registry
                .put_bytes(&backend, &rkey, bytes.clone(), &meta.cover_mime)
                .await
                .is_ok()
            {
                ext_cover_file = candidate;
                cov_bid = backend.id().to_owned();
                cov_rkey = rkey;
            }
        }
        remote_uploaded = Some((backend, blob_rkey, ext_cover_file, cov_bid, cov_rkey));
    }

    let remote_for_db = remote_uploaded.as_ref().map(|(b, rk, cf, cbid, crk)| {
        (
            b.id().to_owned(),
            rk.clone(),
            cf.clone(),
            cbid.clone(),
            crk.clone(),
        )
    });
    let st = state.clone();
    let principal_clone = principal.clone();

    let published = tokio::task::spawn_blocking(move || {
        let owner_id = principal_clone.user_id.clone();
        let is_super = principal_clone.has_perm("admin:*");

        st.db.write(|conn| {
            let manageable_set: HashSet<String> = if is_admin_route && !is_super {
                db::manageable_library_ids(conn, &principal_clone)?
                    .into_iter()
                    .collect()
            } else {
                HashSet::new()
            };

            // Resolve target libraries & verify authorization
            let target_libs: Vec<String> = if is_admin_route {
                if !is_super && manageable_set.is_empty() {
                    return Err(AppError::Forbidden(
                        "No libraries are assigned to your manager role".into(),
                    ));
                }
                if !library_ids_req.is_empty() {
                    for lid in &library_ids_req {
                        let exists: bool = conn.query_row(
                            "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                            [lid],
                            |r| r.get(0),
                        )?;
                        if !exists {
                            return Err(AppError::BadRequest(format!(
                                "Unknown library id '{lid}'"
                            )));
                        }
                        if !is_super && !manageable_set.contains(lid) {
                            return Err(AppError::Forbidden(format!(
                                "You are not authorized to upload into library '{lid}'"
                            )));
                        }
                    }
                    library_ids_req
                } else if !is_super {
                    let ordered = db::manageable_library_ids(conn, &principal_clone)?;
                    vec![ordered[0].clone()]
                } else if visibility_hint.as_deref() == Some("private") {
                    let priv_id: Option<String> = conn
                        .query_row(
                            "SELECT id FROM libraries WHERE visibility = 'private' ORDER BY sort_order ASC, created_at ASC LIMIT 1",
                            [],
                            |r| r.get(0),
                        )
                        .optional()?;
                    match priv_id {
                        Some(id) => vec![id],
                        None => {
                            conn.execute(
                                "INSERT OR IGNORE INTO libraries(id, slug, name, description, visibility, sort_order, created_at, updated_at)
                                 VALUES(?1, 'private', '私有书库', '需要管理员授权后方可访问的私有书库', 'private', 10, ?2, ?2)",
                                params![db::DEFAULT_PRIVATE_LIBRARY_ID, now],
                            )?;
                            vec![db::DEFAULT_PRIVATE_LIBRARY_ID.to_owned()]
                        }
                    }
                } else {
                    vec![db::default_public_library_id(conn)?]
                }
            } else {
                let uploadable = db::uploadable_library_ids(conn, &principal_clone)?;
                let uploadable_set: HashSet<&str> = uploadable.iter().map(String::as_str).collect();
                let target_lid = &library_ids_req[0];
                let exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                    [target_lid],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(AppError::NotFound(format!(
                        "Unknown library id '{target_lid}'"
                    )));
                }
                if !uploadable_set.contains(target_lid.as_str()) {
                    return Err(AppError::Forbidden(
                        "You are not authorized to upload books into this library".into(),
                    ));
                }
                vec![target_lid.clone()]
            };

            let accessible_set: HashSet<String> = if !is_admin_route {
                db::accessible_library_ids(conn, &principal_clone)?
                    .into_iter()
                    .collect()
            } else {
                HashSet::new()
            };

            // 1. Check if a non-deleted book with this hash is ALREADY linked into target library (client idempotency)
            if !is_admin_route {
                let target_lid = &target_libs[0];
                let already_row: Option<(i64, String)> = conn
                    .query_row(
                        "SELECT b.id, b.owner_id
                         FROM books b
                         INNER JOIN library_books lb ON lb.book_id = b.id
                         WHERE b.content_hash = ?1 AND b.deleted_at IS NULL AND lb.library_id = ?2
                         ORDER BY b.id ASC
                         LIMIT 1",
                        params![&meta.hash, target_lid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((row_id, existing_owner_id)) = already_row {
                    let sql = format!(
                        "SELECT {} {} WHERE b.id = ?1",
                        storage::CATALOG_SELECT_COLUMNS,
                        storage::CATALOG_FROM_JOIN
                    );
                    let mut book = conn.query_row(&sql, [row_id], |r| {
                        storage::catalog_book_row(r, &principal_clone)
                    })?;
                    let access = db::resolve_client_book_write_access(
                        conn,
                        &principal_clone,
                        row_id,
                        &existing_owner_id,
                    )?;
                    book.can_edit = access.can_edit;
                    book.can_delete = access.can_delete;
                    book.library_ids = access
                        .all_library_ids
                        .into_iter()
                        .filter(|id| accessible_set.contains(id))
                        .collect();
                    return Ok((StatusCode::OK, book));
                }

                // Enforce per-library hard quotas before linking or inserting
                if let Some((book_count, used_bytes, max_books, max_bytes)) =
                    db::library_quota_usage(conn, target_lid)?
                {
                    if max_books > 0 && book_count + 1 > max_books {
                        return Err(AppError::PayloadTooLarge(format!(
                            "Library book quota exceeded ({book_count}/{max_books} books)"
                        )));
                    }
                    if max_bytes > 0 && used_bytes + (size as i64) > max_bytes {
                        let max_mb = (max_bytes as f64) / (1024.0 * 1024.0);
                        return Err(AppError::PayloadTooLarge(format!(
                            "Library storage quota exceeded (limit: {max_mb:.0} MiB)"
                        )));
                    }
                }
            }

            // 2. Find an existing NON-DELETED logical `books` row that this caller is ALREADY
            //    authorized to see (never disclose private metadata/covers from unauthorized
            //    libraries, and never resurrect trashed books across libraries).
            let candidate_rows: Vec<(i64, String)> = {
                let mut stmt = conn.prepare(
                    "SELECT id, owner_id FROM books WHERE content_hash = ?1 AND deleted_at IS NULL ORDER BY id ASC",
                )?;
                let rows = stmt
                    .query_map([&meta.hash], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };
            let mut reusable_active: Option<(i64, String, Vec<String>)> = None;
            for (cid, cowner) in candidate_rows {
                let clibs = db::book_library_ids(conn, cid)?;
                let can_reuse = if is_admin_route && is_super {
                    true
                } else if is_admin_route {
                    clibs.iter().any(|lid| manageable_set.contains(lid))
                } else {
                    cowner == owner_id || clibs.iter().any(|lid| accessible_set.contains(lid))
                };
                if can_reuse {
                    reusable_active = Some((cid, cowner, clibs));
                    break;
                }
            }

            if let Some((row_id, existing_owner_id, existing_libs)) = reusable_active {
                let tx = conn.transaction()?;
                let can_overwrite_meta = is_admin_route
                    && (is_super
                        || (!existing_libs.is_empty()
                            && existing_libs.iter().all(|lid| manageable_set.contains(lid))));
                if can_overwrite_meta
                    && (title_override.is_some()
                        || author_override.is_some()
                        || desc_override.is_some()
                        || tags_override.is_some())
                {
                    let tags_json = tags_override
                        .as_ref()
                        .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()));
                    tx.execute(
                        "UPDATE books
                         SET title = COALESCE(?1, title),
                             author = COALESCE(?2, author),
                             description = COALESCE(?3, description),
                             tags_json = COALESCE(?4, tags_json),
                             updated_at = ?5
                         WHERE id = ?6",
                        params![
                            title_override,
                            author_override,
                            desc_override,
                            tags_json,
                            now,
                            row_id,
                        ],
                    )?;
                }
                for lid in &target_libs {
                    tx.execute(
                        "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at, added_by)
                         VALUES(?1, ?2, ?3, ?4)",
                        params![lid, row_id, now, owner_id],
                    )?;
                }
                let _ = db::sync_book_visibility_from_libraries(&tx, row_id)?;
                db::bump_public_catalog_seq(&tx)?;
                tx.commit()?;

                let sql = format!(
                    "SELECT {} {} WHERE b.id = ?1",
                    storage::CATALOG_SELECT_COLUMNS,
                    storage::CATALOG_FROM_JOIN
                );
                let mut book = conn.query_row(&sql, [row_id], |r| {
                    storage::catalog_book_row(r, &principal_clone)
                })?;
                if is_admin_route {
                    book.library_ids = db::book_library_ids(conn, row_id)?
                        .into_iter()
                        .filter(|lid| is_super || manageable_set.contains(lid))
                        .collect();
                } else {
                    let access = db::resolve_client_book_write_access(
                        conn,
                        &principal_clone,
                        row_id,
                        &existing_owner_id,
                    )?;
                    book.can_edit = access.can_edit;
                    book.can_delete = access.can_delete;
                    book.library_ids = access
                        .all_library_ids
                        .into_iter()
                        .filter(|id| accessible_set.contains(id))
                        .collect();
                }
                return Ok((StatusCode::OK, book));
            }

            // 3. Ensure immutable physical blob exists in `book_blobs` (write local cover ONLY now after
            //    all auth + quota checks passed!).
            let blob_exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM book_blobs WHERE content_hash = ?1)",
                [&meta.hash],
                |r| r.get(0),
            )?;

            let (
                blob_backend_id,
                blob_remote_key,
                extracted_cover,
                cover_backend_id,
                cover_remote_key,
            ) = if blob_exists {
                (
                    crate::blob_store::LOCAL_BACKEND_ID.to_owned(),
                    String::new(),
                    String::new(),
                    crate::blob_store::LOCAL_BACKEND_ID.to_owned(),
                    String::new(),
                )
            } else if let Some((bid, rkey, cf, cbid, crk)) = remote_for_db {
                (bid, rkey, cf, cbid, crk)
            } else {
                let mut local_cover = String::new();
                if let Some(ref bytes) = meta.cover_bytes {
                    let candidate = format!("{}.{}", meta.hash, metadata::cover_ext(&meta.cover_mime));
                    if storage::write_cover_file(&st.storage_dir, &candidate, bytes).is_ok() {
                        local_cover = candidate;
                    }
                }
                (
                    crate::blob_store::LOCAL_BACKEND_ID.to_owned(),
                    String::new(),
                    local_cover,
                    crate::blob_store::LOCAL_BACKEND_ID.to_owned(),
                    String::new(),
                )
            };
            let is_remote_blob = blob_backend_id != crate::blob_store::LOCAL_BACKEND_ID;

            let final_title = title_override.unwrap_or(meta.title);
            let final_author = author_override.unwrap_or(meta.author);
            let final_desc = desc_override.unwrap_or(meta.description);
            let final_tags_json = serde_json::to_string(&tags_override.unwrap_or_default())
                .unwrap_or_else(|_| "[]".into());
            let public_id = db::generate_public_book_id()?;
            let target_libs_for_insert = target_libs.clone();
            let owner_id_for_insert = owner_id.clone();

            // Check if THIS SAME owner previously trashed `(owner_id, content_hash)`. To satisfy
            // `UNIQUE(owner_id, content_hash)` without resurrecting old library memberships, reset
            // that soft-deleted row cleanly and replace all its `library_books` with `target_libs`.
            let own_trashed_row: Option<i64> = conn
                .query_row(
                    "SELECT id FROM books WHERE owner_id = ?1 AND content_hash = ?2 AND deleted_at IS NOT NULL",
                    params![&owner_id, &meta.hash],
                    |r| r.get(0),
                )
                .optional()?;

            let insert_logical = |tx: &rusqlite::Transaction<'_>| -> Result<i64, AppError> {
                tx.execute(
                    "INSERT OR IGNORE INTO book_blobs(
                        content_hash, format, blob_relpath, size,
                        extracted_cover_file, extracted_cover_mime,
                        storage_backend_id, remote_key, cover_backend_id, cover_remote_key,
                        file_mtime, created_at
                     )
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        meta.hash,
                        meta.format,
                        blob_rel,
                        size as i64,
                        extracted_cover,
                        meta.cover_mime,
                        blob_backend_id,
                        blob_remote_key,
                        cover_backend_id,
                        cover_remote_key,
                        file_mtime,
                        now,
                    ],
                )?;
                let row_id = if let Some(trashed_id) = own_trashed_row {
                    tx.execute("DELETE FROM library_books WHERE book_id = ?1", [trashed_id])?;
                    tx.execute(
                        "UPDATE books
                         SET deleted_at = NULL,
                             filename = ?1,
                             title = ?2,
                             author = ?3,
                             description = ?4,
                             page_count = ?5,
                             tags_json = ?6,
                             metadata_error = ?7,
                             custom_cover_file = '',
                             custom_cover_mime = '',
                             custom_cover_backend_id = 'local',
                             custom_cover_remote_key = '',
                             updated_at = ?8
                         WHERE id = ?9",
                        params![
                            filename,
                            final_title,
                            final_author,
                            final_desc,
                            meta.page_count,
                            final_tags_json,
                            meta.warning,
                            now,
                            trashed_id,
                        ],
                    )?;
                    trashed_id
                } else {
                    tx.execute(
                        "INSERT INTO books(public_id, book_key, content_hash, owner_id, visibility, filename, title, author, description, page_count, tags_json, metadata_error, uploaded_at, updated_at)
                         VALUES(?1, ?2, ?3, ?4, 'private', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                        params![
                            public_id,
                            book_key,
                            meta.hash,
                            owner_id_for_insert,
                            filename,
                            final_title,
                            final_author,
                            final_desc,
                            meta.page_count,
                            final_tags_json,
                            meta.warning,
                            now,
                            now,
                        ],
                    )?;
                    tx.last_insert_rowid()
                };
                for lid in &target_libs_for_insert {
                    tx.execute(
                        "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at, added_by)
                         VALUES(?1, ?2, ?3, ?4)",
                        params![lid, row_id, now, owner_id_for_insert],
                    )?;
                }
                let _ = db::sync_book_visibility_from_libraries(tx, row_id)?;
                db::bump_public_catalog_seq(tx)?;
                Ok(row_id)
            };

            let row_id = if blob_exists || is_remote_blob {
                let tx = conn.transaction()?;
                let id = insert_logical(&tx)?;
                tx.commit()?;
                id
            } else {
                storage::ensure_blob_parent(&st.storage_dir, &meta.hash)?;
                let blob_full = file_ops::checked_path(&st.storage_dir, Path::new(&blob_rel))?;
                if blob_full.exists() {
                    let tx = conn.transaction()?;
                    let id = insert_logical(&tx)?;
                    tx.commit()?;
                    id
                } else {
                    file_ops::change_with_hash(
                        conn,
                        &st.storage_dir,
                        Path::new(&temp_name),
                        Path::new(&blob_rel),
                        "link",
                        Some(&meta.hash),
                        insert_logical,
                    )?
                }
            };

            let sql = format!(
                "SELECT {} {} WHERE b.id = ?1",
                storage::CATALOG_SELECT_COLUMNS,
                storage::CATALOG_FROM_JOIN
            );
            let mut book = conn.query_row(&sql, [row_id], |r| {
                storage::catalog_book_row(r, &principal_clone)
            })?;
            if is_admin_route {
                book.library_ids = db::book_library_ids(conn, row_id)?
                    .into_iter()
                    .filter(|lid| is_super || manageable_set.contains(lid))
                    .collect();
            } else {
                let access = db::resolve_client_book_write_access(
                    conn,
                    &principal_clone,
                    row_id,
                    &owner_id,
                )?;
                book.can_edit = access.can_edit;
                book.can_delete = access.can_delete;
                book.library_ids = access
                    .all_library_ids
                    .into_iter()
                    .filter(|id| accessible_set.contains(id))
                    .collect();
            }
            Ok((StatusCode::CREATED, book))
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let _ = tokio::fs::remove_file(temp_guard.path()).await;
    temp_guard.disarm();
    match published {
        Ok((status, book)) => Ok((status, Json(book))),
        Err(err) => {
            // Roll back newly uploaded S3/R2 objects if SQLite failed and nothing references them
            if let Some((backend, blob_rkey, _, _, cov_rkey)) = remote_uploaded {
                let still_referenced: bool = state
                    .db
                    .read()
                    .ok()
                    .and_then(|c| {
                        c.query_row(
                            "SELECT EXISTS(SELECT 1 FROM book_blobs WHERE storage_backend_id = ?1 AND remote_key = ?2)",
                            params![backend.id(), &blob_rkey],
                            |r| r.get(0),
                        )
                        .ok()
                    })
                    .unwrap_or(false);
                if !still_referenced {
                    if let Err(del_err) = state.storage_registry.delete(&backend, &blob_rkey).await
                    {
                        let msg = del_err.to_string();
                        let _ = state.db.write(|conn| {
                            crate::blob_store::enqueue_pending_delete(
                                conn,
                                backend.id(),
                                &blob_rkey,
                                &msg,
                            );
                            Ok(())
                        });
                    }
                    if !cov_rkey.is_empty() {
                        if let Err(del_err) =
                            state.storage_registry.delete(&backend, &cov_rkey).await
                        {
                            let msg = del_err.to_string();
                            let _ = state.db.write(|conn| {
                                crate::blob_store::enqueue_pending_delete(
                                    conn,
                                    backend.id(),
                                    &cov_rkey,
                                    &msg,
                                );
                                Ok(())
                            });
                        }
                    }
                }
            }
            Err(err)
        }
    }
}

use crate::{
    auth::Principal,
    blob_store::{
        enqueue_pending_delete, validate_bucket_name, validate_region, validate_s3_endpoint,
        ResolvedBackend, StorageBackendRow, LOCAL_BACKEND_ID,
    },
    crypto, db,
    error::AppError,
    file_ops, storage, AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use futures_util::StreamExt;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::Read as _,
    path::{Path as FsPath, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use tokio::io::AsyncWriteExt;

static TRANSFER_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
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

#[derive(Debug, Default)]
pub struct TransferController {
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl TransferController {
    fn register(&self, job_id: &str) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = self.cancels.lock() {
            guard.insert(job_id.to_owned(), flag.clone());
        }
        flag
    }

    fn cancel(&self, job_id: &str) -> bool {
        if let Ok(guard) = self.cancels.lock() {
            if let Some(flag) = guard.get(job_id) {
                flag.store(true, Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    fn finish(&self, job_id: &str) {
        if let Ok(mut guard) = self.cancels.lock() {
            guard.remove(job_id);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageTransferJobRow {
    pub id: String,
    pub source_backend_id: String,
    pub target_backend_id: String,
    pub library_id: String,
    pub keep_source: bool,
    pub status: String,
    pub total_blobs: i64,
    pub completed_blobs: i64,
    pub failed_blobs: i64,
    pub transferred_bytes: i64,
    pub total_bytes: i64,
    pub last_error: String,
    pub created_by: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
}

fn generate_id(prefix: &str) -> Result<String, AppError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| AppError::Internal(format!("RNG failed: {e}")))?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("{prefix}_{hex}"))
}

fn query_storage_backends(conn: &rusqlite::Connection) -> Result<Vec<StorageBackendRow>, AppError> {
    let mut stmt = conn.prepare(
        "SELECT sb.id, sb.name, sb.kind, sb.endpoint, sb.region, sb.bucket, sb.key_prefix,
                sb.force_path_style, sb.delivery_mode, sb.presign_ttl_secs, sb.public_download_host,
                sb.access_key_hint, sb.access_key_id_enc, sb.secret_access_key_enc,
                sb.is_default, sb.is_backup_target, sb.enabled,
                (SELECT COUNT(*) FROM book_blobs bl WHERE bl.storage_backend_id = sb.id) AS blob_count,
                (SELECT COALESCE(SUM(bl.size), 0) FROM book_blobs bl WHERE bl.storage_backend_id = sb.id) AS used_bytes,
                sb.created_at, sb.updated_at
         FROM storage_backends sb
         ORDER BY CASE WHEN sb.id = 'local' THEN 0 ELSE 1 END, sb.is_default DESC, sb.created_at ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let ak_enc: String = r.get(12)?;
            let sk_enc: String = r.get(13)?;
            Ok(StorageBackendRow {
                id: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                endpoint: r.get(3)?,
                region: r.get(4)?,
                bucket: r.get(5)?,
                key_prefix: r.get(6)?,
                force_path_style: r.get::<_, i64>(7)? != 0,
                delivery_mode: r.get(8)?,
                presign_ttl_secs: r.get::<_, i64>(9)?.clamp(30, 3600) as u64,
                public_download_host: r.get(10)?,
                access_key_hint: r.get(11)?,
                has_credentials: !ak_enc.is_empty() && !sk_enc.is_empty(),
                is_default: r.get::<_, i64>(14)? != 0,
                is_backup_target: r.get::<_, i64>(15)? != 0,
                enabled: r.get::<_, i64>(16)? != 0,
                blob_count: r.get(17)?,
                used_bytes: r.get(18)?,
                created_at: r.get(19)?,
                updated_at: r.get(20)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn validate_delivery_mode(mode: &str) -> Result<&'static str, AppError> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "presign_redirect" | "" => Ok("presign_redirect"),
        "proxy_stream" => Ok("proxy_stream"),
        _ => Err(AppError::BadRequest(
            "delivery_mode must be 'presign_redirect' or 'proxy_stream'".into(),
        )),
    }
}

fn clean_key_prefix(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.len() > 120 || trimmed.contains("..") || trimmed.contains('\\') {
        return Err(AppError::BadRequest("Invalid key_prefix".into()));
    }
    Ok(trimmed.to_owned())
}

/// `GET /admin/api/storage/backends` — requires `admin:*`.
pub async fn list_backends(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;
    let backends =
        tokio::task::spawn_blocking(move || -> Result<Vec<StorageBackendRow>, AppError> {
            let conn = state.db.read()?;
            query_storage_backends(&conn)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(json!({ "backends": backends })))
}

#[derive(Deserialize)]
pub struct CreateBackendRequest {
    pub name: String,
    #[serde(default = "default_s3_kind")]
    pub kind: String,
    pub endpoint: String,
    #[serde(default = "default_region")]
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub key_prefix: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    #[serde(default = "default_delivery_mode")]
    pub delivery_mode: String,
    #[serde(default = "default_presign_ttl")]
    pub presign_ttl_secs: u64,
    #[serde(default)]
    pub public_download_host: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_backup_target: bool,
}

fn default_s3_kind() -> String {
    "s3".to_owned()
}
fn default_region() -> String {
    "auto".to_owned()
}
fn default_true() -> bool {
    true
}
fn default_delivery_mode() -> String {
    "presign_redirect".to_owned()
}
fn default_presign_ttl() -> u64 {
    120
}

/// `POST /admin/api/storage/backends` — create a new S3/Cloudflare R2 storage pool (`admin:*`).
pub async fn create_backend(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<CreateBackendRequest>,
) -> Result<(StatusCode, Json<StorageBackendRow>), AppError> {
    principal.require_perm("admin:*")?;

    let name = req.name.trim().to_owned();
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::BadRequest(
            "Storage pool name must be 1–80 characters".into(),
        ));
    }
    if !req.kind.trim().eq_ignore_ascii_case("s3") {
        return Err(AppError::BadRequest(
            "Only 's3' (S3/R2 compatible) storage pools can be created".into(),
        ));
    }
    let endpoint_url = validate_s3_endpoint(&req.endpoint)?;
    let endpoint = endpoint_url.as_str().trim_end_matches('/').to_owned();
    let bucket = validate_bucket_name(&req.bucket)?;
    let region = validate_region(&req.region)?;
    let key_prefix = clean_key_prefix(&req.key_prefix)?;
    let delivery_mode = validate_delivery_mode(&req.delivery_mode)?.to_owned();
    let presign_ttl = req.presign_ttl_secs.clamp(30, 3600) as i64;
    let public_download_host = req.public_download_host.trim().to_owned();
    if !public_download_host.is_empty() {
        let check = if public_download_host.starts_with("http://")
            || public_download_host.starts_with("https://")
        {
            public_download_host.clone()
        } else {
            format!("https://{public_download_host}")
        };
        let _ = validate_s3_endpoint(&check)?;
    }

    let ak = req.access_key_id.trim();
    let sk = req.secret_access_key.trim();
    if ak.is_empty() || sk.is_empty() {
        return Err(AppError::BadRequest(
            "access_key_id and secret_access_key are required".into(),
        ));
    }
    let ak_enc = crypto::encrypt_secret(state.storage_registry.master_key(), ak)?;
    let sk_enc = crypto::encrypt_secret(state.storage_registry.master_key(), sk)?;
    let ak_hint = crypto::mask_access_key(ak);
    let id = generate_id("pool")?;
    let now = db::now_ms();

    let created = tokio::task::spawn_blocking(move || -> Result<StorageBackendRow, AppError> {
        state.db.write(|conn| {
            let tx = conn.transaction()?;
            if req.is_default {
                tx.execute("UPDATE storage_backends SET is_default = 0", [])?;
            }
            if req.is_backup_target {
                tx.execute("UPDATE storage_backends SET is_backup_target = 0", [])?;
            }
            tx.execute(
                "INSERT INTO storage_backends(
                    id, name, kind, endpoint, region, bucket, key_prefix, force_path_style,
                    delivery_mode, presign_ttl_secs, public_download_host,
                    access_key_id_enc, secret_access_key_enc, access_key_hint,
                    is_default, is_backup_target, enabled, created_at, updated_at
                 ) VALUES(?1, ?2, 's3', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 1, ?16, ?16)",
                params![
                    id,
                    name,
                    endpoint,
                    region,
                    bucket,
                    key_prefix,
                    if req.force_path_style { 1i64 } else { 0i64 },
                    delivery_mode,
                    presign_ttl,
                    public_download_host,
                    ak_enc,
                    sk_enc,
                    ak_hint,
                    if req.is_default { 1i64 } else { 0i64 },
                    if req.is_backup_target { 1i64 } else { 0i64 },
                    now,
                ],
            )?;
            tx.commit()?;
            state.storage_registry.reload(conn)?;
            let all = query_storage_backends(conn)?;
            all.into_iter()
                .find(|b| b.id == id)
                .ok_or_else(|| AppError::Internal("Created storage backend missing".into()))
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok((StatusCode::CREATED, Json(created)))
}

#[derive(Deserialize)]
pub struct UpdateBackendRequest {
    pub name: Option<String>,
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub bucket: Option<String>,
    pub key_prefix: Option<String>,
    pub force_path_style: Option<bool>,
    pub delivery_mode: Option<String>,
    pub presign_ttl_secs: Option<u64>,
    pub public_download_host: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub is_default: Option<bool>,
    pub is_backup_target: Option<bool>,
    pub enabled: Option<bool>,
}

/// `PATCH /admin/api/storage/backends/:id` — update pool settings, rotate credentials, set default/backup target.
pub async fn update_backend(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(backend_id): Path<String>,
    Json(req): Json<UpdateBackendRequest>,
) -> Result<Json<StorageBackendRow>, AppError> {
    principal.require_perm("admin:*")?;

    let name = match req.name {
        Some(n) => {
            let t = n.trim().to_owned();
            if t.is_empty() || t.len() > 80 {
                return Err(AppError::BadRequest(
                    "Storage pool name must be 1–80 characters".into(),
                ));
            }
            Some(t)
        }
        None => None,
    };
    let endpoint = match req.endpoint {
        Some(ep) => Some(
            validate_s3_endpoint(&ep)?
                .as_str()
                .trim_end_matches('/')
                .to_owned(),
        ),
        None => None,
    };
    let bucket = match req.bucket {
        Some(b) => Some(validate_bucket_name(&b)?),
        None => None,
    };
    let region = match req.region {
        Some(r) => Some(validate_region(&r)?),
        None => None,
    };
    let key_prefix = match req.key_prefix {
        Some(p) => Some(clean_key_prefix(&p)?),
        None => None,
    };
    let delivery_mode = match req.delivery_mode {
        Some(m) => Some(validate_delivery_mode(&m)?.to_owned()),
        None => None,
    };
    let presign_ttl = req.presign_ttl_secs.map(|s| s.clamp(30, 3600) as i64);
    let public_download_host = match req.public_download_host {
        Some(h) => {
            let trimmed = h.trim().to_owned();
            if !trimmed.is_empty() {
                let check = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                    trimmed.clone()
                } else {
                    format!("https://{trimmed}")
                };
                let _ = validate_s3_endpoint(&check)?;
            }
            Some(trimmed)
        }
        None => None,
    };

    let (ak_enc, ak_hint) = match req
        .access_key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ak) => (
            Some(crypto::encrypt_secret(
                state.storage_registry.master_key(),
                ak,
            )?),
            Some(crypto::mask_access_key(ak)),
        ),
        None => (None, None),
    };
    let sk_enc = match req
        .secret_access_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sk) => Some(crypto::encrypt_secret(
            state.storage_registry.master_key(),
            sk,
        )?),
        None => None,
    };
    let now = db::now_ms();

    let updated = tokio::task::spawn_blocking(move || -> Result<StorageBackendRow, AppError> {
        state.db.write(|conn| {
            let existing: Option<(String, bool, bool)> = conn
                .query_row(
                    "SELECT kind, is_default, enabled FROM storage_backends WHERE id = ?1",
                    [&backend_id],
                    |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? != 0)),
                )
                .optional()?;
            let Some((kind, was_default, was_enabled)) = existing else {
                return Err(AppError::NotFound("Storage backend not found".into()));
            };

            let next_default = req.is_default.unwrap_or(was_default);
            let next_enabled = req.enabled.unwrap_or(was_enabled);

            if kind == "local" && req.enabled == Some(false) {
                return Err(AppError::BadRequest(
                    "Built-in local storage backend cannot be disabled".into(),
                ));
            }
            if kind == "local" && req.is_backup_target == Some(true) {
                return Err(AppError::BadRequest(
                    "Remote backup target must be an S3/R2 storage pool".into(),
                ));
            }
            if next_default && !next_enabled {
                return Err(AppError::BadRequest(
                    "Default storage pool cannot be disabled; set another default pool first"
                        .into(),
                ));
            }

            let tx = conn.transaction()?;
            if req.is_default == Some(true) {
                tx.execute("UPDATE storage_backends SET is_default = 0", [])?;
            }
            if req.is_backup_target == Some(true) {
                tx.execute("UPDATE storage_backends SET is_backup_target = 0", [])?;
            }
            tx.execute(
                "UPDATE storage_backends
                 SET name = COALESCE(?1, name),
                     endpoint = CASE WHEN kind = 's3' THEN COALESCE(?2, endpoint) ELSE endpoint END,
                     region = CASE WHEN kind = 's3' THEN COALESCE(?3, region) ELSE region END,
                     bucket = CASE WHEN kind = 's3' THEN COALESCE(?4, bucket) ELSE bucket END,
                     key_prefix = CASE WHEN kind = 's3' THEN COALESCE(?5, key_prefix) ELSE key_prefix END,
                     force_path_style = CASE WHEN kind = 's3' THEN COALESCE(?6, force_path_style) ELSE force_path_style END,
                     delivery_mode = CASE WHEN kind = 's3' THEN COALESCE(?7, delivery_mode) ELSE delivery_mode END,
                     presign_ttl_secs = CASE WHEN kind = 's3' THEN COALESCE(?8, presign_ttl_secs) ELSE presign_ttl_secs END,
                     public_download_host = CASE WHEN kind = 's3' THEN COALESCE(?9, public_download_host) ELSE public_download_host END,
                     access_key_id_enc = CASE WHEN kind = 's3' THEN COALESCE(?10, access_key_id_enc) ELSE access_key_id_enc END,
                     access_key_hint = CASE WHEN kind = 's3' THEN COALESCE(?11, access_key_hint) ELSE access_key_hint END,
                     secret_access_key_enc = CASE WHEN kind = 's3' THEN COALESCE(?12, secret_access_key_enc) ELSE secret_access_key_enc END,
                     is_default = COALESCE(?13, is_default),
                     is_backup_target = COALESCE(?14, is_backup_target),
                     enabled = COALESCE(?15, enabled),
                     updated_at = ?16
                 WHERE id = ?17",
                params![
                    name,
                    endpoint,
                    region,
                    bucket,
                    key_prefix,
                    req.force_path_style.map(|b| if b { 1i64 } else { 0i64 }),
                    delivery_mode,
                    presign_ttl,
                    public_download_host,
                    ak_enc,
                    ak_hint,
                    sk_enc,
                    req.is_default.map(|b| if b { 1i64 } else { 0i64 }),
                    req.is_backup_target.map(|b| if b { 1i64 } else { 0i64 }),
                    req.enabled.map(|b| if b { 1i64 } else { 0i64 }),
                    now,
                    backend_id,
                ],
            )?;
            // Guarantee exactly one enabled default pool always exists
            let has_default: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_backends WHERE is_default = 1 AND enabled = 1)",
                [],
                |r| r.get(0),
            )?;
            if !has_default {
                tx.execute("UPDATE storage_backends SET is_default = 0", [])?;
                tx.execute(
                    "UPDATE storage_backends SET is_default = 1 WHERE id = 'local'",
                    [],
                )?;
            }
            tx.commit()?;
            state.storage_registry.reload(conn)?;
            let all = query_storage_backends(conn)?;
            all.into_iter()
                .find(|b| b.id == backend_id)
                .ok_or_else(|| AppError::NotFound("Storage backend not found".into()))
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(updated))
}

/// `DELETE /admin/api/storage/backends/:id` — refuses deletion if `'local'` or still holds blobs.
pub async fn delete_backend(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(backend_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;
    if backend_id == LOCAL_BACKEND_ID {
        return Err(AppError::BadRequest(
            "Built-in local storage backend cannot be deleted".into(),
        ));
    }

    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        state.db.write(|conn| {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_backends WHERE id = ?1)",
                [&backend_id],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(AppError::NotFound("Storage backend not found".into()));
            }
            let blob_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM book_blobs WHERE storage_backend_id = ?1 OR cover_backend_id = ?1",
                [&backend_id],
                |r| r.get(0),
            )?;
            let cover_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM books WHERE custom_cover_backend_id = ?1 AND custom_cover_file <> ''",
                [&backend_id],
                |r| r.get(0),
            )?;
            if blob_count > 0 || cover_count > 0 {
                return Err(AppError::Conflict(format!(
                    "Cannot delete storage pool while {blob_count} blob(s) / {cover_count} custom cover(s) still live in it. Transfer them to another pool first."
                )));
            }
            let active_transfers: i64 = conn.query_row(
                "SELECT COUNT(*) FROM storage_transfer_jobs
                 WHERE status = 'running' AND (source_backend_id = ?1 OR target_backend_id = ?1)",
                [&backend_id],
                |r| r.get(0),
            )?;
            if active_transfers > 0 {
                return Err(AppError::Conflict(
                    "Cannot delete storage pool while a cross-storage transfer referencing it is running".into(),
                ));
            }
            let pending_deletes: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pending_blob_deletes WHERE backend_id = ?1",
                [&backend_id],
                |r| r.get(0),
            )?;
            if pending_deletes > 0 {
                return Err(AppError::Conflict(format!(
                    "Cannot delete storage pool while {pending_deletes} pending remote object deletion(s) remain queued"
                )));
            }

            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE libraries SET storage_backend_id = '' WHERE storage_backend_id = ?1",
                [&backend_id],
            )?;
            tx.execute("DELETE FROM storage_backends WHERE id = ?1", [&backend_id])?;
            let has_default: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_backends WHERE is_default = 1 AND enabled = 1)",
                [],
                |r| r.get(0),
            )?;
            if !has_default {
                tx.execute("UPDATE storage_backends SET is_default = 0", [])?;
                tx.execute(
                    "UPDATE storage_backends SET is_default = 1 WHERE id = 'local'",
                    [],
                )?;
            }
            tx.commit()?;
            state.storage_registry.reload(conn)?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "deleted": true })))
}

/// `POST /admin/api/storage/backends/:id/test` — live PUT/HEAD/DELETE connectivity probe.
pub async fn test_backend(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(backend_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;
    let backend = state.storage_registry.get(&backend_id)?;
    let res = state.storage_registry.test_connection(&backend).await?;
    Ok(Json(json!(res)))
}

// =============================================================================
// Cross-Storage Transfer / Migration Engine
// =============================================================================

fn query_transfer_jobs(
    conn: &rusqlite::Connection,
) -> Result<Vec<StorageTransferJobRow>, AppError> {
    let mut stmt = conn.prepare(
        "SELECT id, source_backend_id, target_backend_id, library_id, keep_source, status,
                total_blobs, completed_blobs, failed_blobs, transferred_bytes, total_bytes,
                last_error, created_by, created_at, updated_at, finished_at
         FROM storage_transfer_jobs
         ORDER BY created_at DESC
         LIMIT 50",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(StorageTransferJobRow {
                id: r.get(0)?,
                source_backend_id: r.get(1)?,
                target_backend_id: r.get(2)?,
                library_id: r.get(3)?,
                keep_source: r.get::<_, i64>(4)? != 0,
                status: r.get(5)?,
                total_blobs: r.get(6)?,
                completed_blobs: r.get(7)?,
                failed_blobs: r.get(8)?,
                transferred_bytes: r.get(9)?,
                total_bytes: r.get(10)?,
                last_error: r.get(11)?,
                created_by: r.get(12)?,
                created_at: r.get(13)?,
                updated_at: r.get(14)?,
                finished_at: r.get(15)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// `GET /admin/api/storage/transfers` — list recent cross-storage transfer jobs.
pub async fn list_transfers(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;
    let jobs =
        tokio::task::spawn_blocking(move || -> Result<Vec<StorageTransferJobRow>, AppError> {
            let conn = state.db.read()?;
            query_transfer_jobs(&conn)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(json!({ "jobs": jobs })))
}

#[derive(Deserialize)]
pub struct StartTransferRequest {
    pub source_backend_id: String,
    pub target_backend_id: String,
    #[serde(default)]
    pub library_id: Option<String>,
    #[serde(default)]
    pub keep_source: bool,
}

#[derive(Clone)]
struct TransferBlobItem {
    content_hash: String,
    format: String,
    blob_relpath: String,
    size: u64,
    source_remote_key: String,
    extracted_cover_file: String,
    extracted_cover_mime: String,
    cover_backend_id: String,
    cover_remote_key: String,
}

/// `POST /admin/api/storage/transfers` — launch background crash-safe transfer job between any two pools.
pub async fn start_transfer(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<StartTransferRequest>,
) -> Result<(StatusCode, Json<StorageTransferJobRow>), AppError> {
    principal.require_perm("admin:*")?;

    let src_id = req.source_backend_id.trim().to_owned();
    let dst_id = req.target_backend_id.trim().to_owned();
    if src_id.is_empty() || dst_id.is_empty() {
        return Err(AppError::BadRequest(
            "Both source_backend_id and target_backend_id are required".into(),
        ));
    }
    if src_id == dst_id {
        return Err(AppError::BadRequest(
            "Source and target storage pools must be different".into(),
        ));
    }
    let src_backend = state.storage_registry.get(&src_id)?;
    let dst_backend = state.storage_registry.get(&dst_id)?;
    if let ResolvedBackend::S3(ref c) = *dst_backend {
        if !c.enabled {
            return Err(AppError::BadRequest(
                "Target storage pool is disabled".into(),
            ));
        }
    }

    let lib_filter = req.library_id.unwrap_or_default().trim().to_owned();
    let keep_source = req.keep_source;
    let job_id = generate_id("xfer")?;
    let created_by = principal.user_id.clone();
    let now = db::now_ms();

    let st_init = state.clone();
    let src_id_c = src_id.clone();
    let dst_id_c = dst_id.clone();
    let lib_c = lib_filter.clone();
    let job_id_c = job_id.clone();

    let (job_row, items): (StorageTransferJobRow, Vec<TransferBlobItem>) =
        tokio::task::spawn_blocking(move || {
            st_init.db.write(|conn| {
                let active_count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM storage_transfer_jobs WHERE status = 'running'",
                    [],
                    |r| r.get(0),
                )?;
                if active_count > 0 {
                    return Err(AppError::Conflict(
                        "Another storage transfer job is currently running. Wait for it to finish or cancel it first."
                            .into(),
                    ));
                }

                let mut items = Vec::new();
                if lib_c.is_empty() {
                    let mut stmt = conn.prepare(
                        "SELECT content_hash, format, blob_relpath, size, remote_key,
                                extracted_cover_file, extracted_cover_mime, cover_backend_id, cover_remote_key
                         FROM book_blobs
                         WHERE storage_backend_id = ?1
                         ORDER BY created_at ASC",
                    )?;
                    let rows = stmt.query_map([&src_id_c], |r| {
                        Ok(TransferBlobItem {
                            content_hash: r.get(0)?,
                            format: r.get(1)?,
                            blob_relpath: r.get(2)?,
                            size: r.get::<_, i64>(3)?.max(0) as u64,
                            source_remote_key: r.get(4)?,
                            extracted_cover_file: r.get(5)?,
                            extracted_cover_mime: r.get(6)?,
                            cover_backend_id: r.get(7)?,
                            cover_remote_key: r.get(8)?,
                        })
                    })?;
                    for row in rows {
                        items.push(row?);
                    }
                } else {
                    let mut stmt = conn.prepare(
                        "SELECT DISTINCT bl.content_hash, bl.format, bl.blob_relpath, bl.size, bl.remote_key,
                                bl.extracted_cover_file, bl.extracted_cover_mime, bl.cover_backend_id, bl.cover_remote_key
                         FROM book_blobs bl
                         INNER JOIN books b ON b.content_hash = bl.content_hash
                         INNER JOIN library_books lb ON lb.book_id = b.id
                         WHERE bl.storage_backend_id = ?1 AND lb.library_id = ?2
                         ORDER BY bl.created_at ASC",
                    )?;
                    let rows = stmt.query_map(params![&src_id_c, &lib_c], |r| {
                        Ok(TransferBlobItem {
                            content_hash: r.get(0)?,
                            format: r.get(1)?,
                            blob_relpath: r.get(2)?,
                            size: r.get::<_, i64>(3)?.max(0) as u64,
                            source_remote_key: r.get(4)?,
                            extracted_cover_file: r.get(5)?,
                            extracted_cover_mime: r.get(6)?,
                            cover_backend_id: r.get(7)?,
                            cover_remote_key: r.get(8)?,
                        })
                    })?;
                    for row in rows {
                        items.push(row?);
                    }
                }

                let total_blobs = items.len() as i64;
                let total_bytes: i64 = items.iter().map(|i| i.size as i64).sum();
                let initial_status = if total_blobs == 0 {
                    "completed"
                } else {
                    "running"
                };
                let finished_at = if total_blobs == 0 { Some(now) } else { None };

                conn.execute(
                    "INSERT INTO storage_transfer_jobs(
                        id, source_backend_id, target_backend_id, library_id, keep_source,
                        status, total_blobs, completed_blobs, failed_blobs,
                        transferred_bytes, total_bytes, last_error, created_by,
                        created_at, updated_at, finished_at
                     ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, 0, ?8, '', ?9, ?10, ?10, ?11)",
                    params![
                        job_id_c,
                        src_id_c,
                        dst_id_c,
                        lib_c,
                        if keep_source { 1i64 } else { 0i64 },
                        initial_status,
                        total_blobs,
                        total_bytes,
                        created_by,
                        now,
                        finished_at,
                    ],
                )?;

                let row = StorageTransferJobRow {
                    id: job_id_c,
                    source_backend_id: src_id_c,
                    target_backend_id: dst_id_c,
                    library_id: lib_c,
                    keep_source,
                    status: initial_status.to_owned(),
                    total_blobs,
                    completed_blobs: 0,
                    failed_blobs: 0,
                    transferred_bytes: 0,
                    total_bytes,
                    last_error: String::new(),
                    created_by,
                    created_at: now,
                    updated_at: now,
                    finished_at,
                };
                Ok::<_, AppError>((row, items))
            })
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    if !items.is_empty() {
        let cancel_flag = state.transfer_controller.register(&job_id);
        let st_bg = state.clone();
        tokio::spawn(async move {
            execute_transfer_job(
                st_bg,
                job_id,
                src_backend,
                dst_backend,
                items,
                keep_source,
                cancel_flag,
            )
            .await;
        });
    }

    Ok((StatusCode::ACCEPTED, Json(job_row)))
}

/// `POST /admin/api/storage/transfers/:id/cancel` — request cancellation of a running job.
pub async fn cancel_transfer(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(job_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;
    let signaled = state.transfer_controller.cancel(&job_id);
    Ok(Json(json!({ "ok": true, "signaled": signaled })))
}

async fn execute_transfer_job(
    state: Arc<AppState>,
    job_id: String,
    src: Arc<ResolvedBackend>,
    dst: Arc<ResolvedBackend>,
    items: Vec<TransferBlobItem>,
    keep_source: bool,
    cancel_flag: Arc<AtomicBool>,
) {
    let mut completed: i64 = 0;
    let mut failed: i64 = 0;
    let mut transferred_bytes: i64 = 0;
    let mut last_error = String::new();
    let mut canceled = false;

    for item in items {
        if cancel_flag.load(Ordering::SeqCst) {
            canceled = true;
            break;
        }
        match transfer_single_blob(&state, &src, &dst, &item, keep_source).await {
            Ok(()) => {
                completed += 1;
                transferred_bytes += item.size as i64;
            }
            Err(err) => {
                failed += 1;
                last_error = format!(
                    "{}: {}",
                    &item.content_hash[..8.min(item.content_hash.len())],
                    err
                );
                tracing::warn!(
                    "Storage transfer {} failed on blob {}: {err}",
                    job_id,
                    item.content_hash
                );
            }
        }
        let now = db::now_ms();
        let _ = state.db.write(|conn| {
            conn.execute(
                "UPDATE storage_transfer_jobs
                 SET completed_blobs = ?1, failed_blobs = ?2, transferred_bytes = ?3,
                     last_error = ?4, updated_at = ?5
                 WHERE id = ?6",
                params![
                    completed,
                    failed,
                    transferred_bytes,
                    last_error,
                    now,
                    job_id
                ],
            )?;
            Ok(())
        });
    }

    let final_status = if canceled {
        "canceled"
    } else if failed == 0 {
        "completed"
    } else if completed > 0 {
        "completed_with_errors"
    } else {
        "failed"
    };
    let done_at = db::now_ms();
    let _ = state.db.write(|conn| {
        conn.execute(
            "UPDATE storage_transfer_jobs
             SET status = ?1, completed_blobs = ?2, failed_blobs = ?3, transferred_bytes = ?4,
                 last_error = ?5, updated_at = ?6, finished_at = ?6
             WHERE id = ?7",
            params![
                final_status,
                completed,
                failed,
                transferred_bytes,
                last_error,
                done_at,
                job_id
            ],
        )?;
        Ok(())
    });
    state.transfer_controller.finish(&job_id);
}

async fn transfer_single_blob(
    state: &AppState,
    src: &ResolvedBackend,
    dst: &ResolvedBackend,
    item: &TransferBlobItem,
    keep_source: bool,
) -> Result<(), AppError> {
    let mime = match item.format.as_str() {
        "pdf" => "application/pdf",
        "epub" => "application/epub+zip",
        _ => "application/octet-stream",
    };

    // Phase 1: Stage/read source bytes & verify SHA-256 integrity for BOTH local and S3 sources
    let mut temp_guard: Option<TempFileGuard> = None;
    let source_local_path: PathBuf = if src.is_local() {
        let p = file_ops::checked_path(&state.storage_dir, FsPath::new(&item.blob_relpath))?;
        let p_check = p.clone();
        let expected_hash = item.content_hash.clone();
        let expected_size = item.size;
        tokio::task::spawn_blocking(move || -> Result<(), AppError> {
            if !p_check.is_file() {
                return Err(AppError::NotFound(format!(
                    "Local source blob '{}' is missing",
                    p_check.display()
                )));
            }
            let mut f = std::fs::File::open(&p_check)?;
            let mut hasher = Sha256::new();
            let mut total: u64 = 0;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            let digest = format!("{:x}", hasher.finalize());
            if digest != expected_hash || total != expected_size {
                return Err(AppError::Conflict(format!(
                    "Local source integrity check failed for {} (size {}/{}, hash mismatch)",
                    expected_hash, total, expected_size
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        p
    } else {
        let streamed = state
            .storage_registry
            .get_stream(src, &item.source_remote_key, None)
            .await?
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "Remote source object '{}' is missing",
                    item.source_remote_key
                ))
            })?;
        let seq = TRANSFER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = state.storage_dir.join(format!(
            ".transfer-{}-{}-{}-{}",
            std::process::id(),
            db::now_ms(),
            seq,
            &item.content_hash[..8.min(item.content_hash.len())]
        ));
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await?;
        let guard = TempFileGuard::new(tmp.clone());
        let mut hasher = Sha256::new();
        let mut body = streamed.stream;
        while let Some(chunk) = body.next().await {
            let bytes = chunk?;
            hasher.update(&bytes);
            out.write_all(&bytes).await?;
        }
        out.flush().await?;
        drop(out);
        let digest = format!("{:x}", hasher.finalize());
        if digest != item.content_hash {
            return Err(AppError::Conflict(format!(
                "SHA-256 mismatch while reading source blob {}",
                item.content_hash
            )));
        }
        temp_guard = Some(guard);
        tmp
    };

    // Phase 2: Write blob (+ extracted cover) to destination pool & verify destination size
    let (new_relpath, new_remote_key, new_cover_backend, new_cover_rkey) = {
        let (new_relpath, new_remote_key) = if dst.is_local() {
            let rel = storage::blob_relpath_for(&item.content_hash, &item.format);
            let sdir = state.storage_dir.clone();
            let hash = item.content_hash.clone();
            let rel_c = rel.clone();
            let src_p = source_local_path.clone();
            let moved_temp = tokio::task::spawn_blocking(move || -> Result<bool, AppError> {
                storage::ensure_blob_parent(&sdir, &hash)?;
                let target = file_ops::checked_path(&sdir, FsPath::new(&rel_c))?;
                if target.exists() {
                    return Ok(false);
                }
                if std::fs::rename(&src_p, &target).is_ok() {
                    return Ok(true);
                }
                // Cross-filesystem fallback: atomic copy via sibling temp + sync + rename
                let seq = TRANSFER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let sibling = target.with_extension(format!("tmp-{}-{}", std::process::id(), seq));
                let mut sibling_guard = TempFileGuard::new(sibling.clone());
                {
                    let mut in_f = std::fs::File::open(&src_p)?;
                    let mut out_f = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&sibling)?;
                    std::io::copy(&mut in_f, &mut out_f)?;
                    out_f.sync_all()?;
                }
                std::fs::rename(&sibling, &target)?;
                sibling_guard.disarm();
                Ok(false)
            })
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??;
            if moved_temp {
                if let Some(ref mut guard) = temp_guard {
                    guard.disarm();
                }
            }
            (rel, String::new())
        } else {
            let rkey = dst.remote_key_for_blob(&item.content_hash, &item.format);
            state
                .storage_registry
                .put_file(
                    dst,
                    &rkey,
                    &source_local_path,
                    mime,
                    item.size,
                    Some(&item.content_hash),
                )
                .await?;
            let verified_len = state.storage_registry.head(dst, &rkey).await?;
            if verified_len != Some(item.size) {
                return Err(AppError::Conflict(format!(
                    "Destination size verification failed (expected {}, got {:?})",
                    item.size, verified_len
                )));
            }
            (item.blob_relpath.clone(), rkey)
        };

        // Transfer extracted cover alongside the blob (best effort if cover exists)
        let mut new_cover_backend = item.cover_backend_id.clone();
        let mut new_cover_rkey = item.cover_remote_key.clone();
        if !item.extracted_cover_file.is_empty() && item.cover_backend_id == src.id() {
            let cover_bytes = if src.is_local() {
                let p = file_ops::checked_path(
                    &state.storage_dir,
                    &FsPath::new(".covers").join(&item.extracted_cover_file),
                )?;
                tokio::fs::read(&p).await.ok()
            } else if !item.cover_remote_key.is_empty() {
                state
                    .storage_registry
                    .get_bytes(src, &item.cover_remote_key)
                    .await?
                    .map(|(b, _)| b)
            } else {
                None
            };

            if let Some(bytes) = cover_bytes {
                if dst.is_local() {
                    let sdir = state.storage_dir.clone();
                    let cname = item.extracted_cover_file.clone();
                    tokio::task::spawn_blocking(move || {
                        storage::write_cover_file(&sdir, &cname, &bytes)
                    })
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))??;
                    new_cover_backend = LOCAL_BACKEND_ID.to_owned();
                    new_cover_rkey = String::new();
                } else {
                    let rkey = dst.remote_key_for_cover(&item.extracted_cover_file);
                    let cmime = if item.extracted_cover_mime.is_empty() {
                        "image/jpeg"
                    } else {
                        item.extracted_cover_mime.as_str()
                    };
                    state
                        .storage_registry
                        .put_bytes(dst, &rkey, bytes, cmime)
                        .await?;
                    new_cover_backend = dst.id().to_owned();
                    new_cover_rkey = rkey;
                }
            }
        }

        (
            new_relpath,
            new_remote_key,
            new_cover_backend,
            new_cover_rkey,
        )
    };
    drop(temp_guard);

    // Transfer any custom covers on books referencing this blob that live in `src`
    let custom_covers: Vec<(i64, String, String, String)> = state.db.read().and_then(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, custom_cover_file, custom_cover_mime, custom_cover_remote_key
             FROM books
             WHERE content_hash = ?1 AND custom_cover_file <> '' AND custom_cover_backend_id = ?2",
        )?;
        let rows = stmt
            .query_map(params![&item.content_hash, src.id()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })?;

    // (book_row_id, fname, new_backend_id, new_rkey, old_rkey)
    let mut migrated_custom_covers: Vec<(i64, String, String, String, String)> = Vec::new();
    for (book_row_id, fname, cmime, old_rkey) in &custom_covers {
        let bytes = if src.is_local() {
            let p =
                file_ops::checked_path(&state.storage_dir, &FsPath::new(".covers").join(fname))?;
            tokio::fs::read(&p).await.ok()
        } else if !old_rkey.is_empty() {
            state
                .storage_registry
                .get_bytes(src, old_rkey)
                .await?
                .map(|(b, _)| b)
        } else {
            None
        };
        if let Some(b) = bytes {
            if dst.is_local() {
                let sdir = state.storage_dir.clone();
                let fn_c = fname.clone();
                tokio::task::spawn_blocking(move || storage::write_cover_file(&sdir, &fn_c, &b))
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))??;
                migrated_custom_covers.push((
                    *book_row_id,
                    fname.clone(),
                    LOCAL_BACKEND_ID.to_owned(),
                    String::new(),
                    old_rkey.clone(),
                ));
            } else {
                let new_rkey = dst.remote_key_for_cover(fname);
                let ct = if cmime.is_empty() {
                    "image/jpeg"
                } else {
                    cmime.as_str()
                };
                state
                    .storage_registry
                    .put_bytes(dst, &new_rkey, b, ct)
                    .await?;
                migrated_custom_covers.push((
                    *book_row_id,
                    fname.clone(),
                    dst.id().to_owned(),
                    new_rkey,
                    old_rkey.clone(),
                ));
            }
        }
    }

    // Phase 3: Atomic SQLite switch (re-verifies dst exists & enabled, and guards src match)
    let dst_id = dst.id().to_owned();
    let src_id = src.id().to_owned();
    let hash_c = item.content_hash.clone();
    let migrated_for_tx = migrated_custom_covers.clone();
    let switch_outcome = state.db.write(|conn| {
        let tx = conn.transaction()?;
        let dst_active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM storage_backends WHERE id = ?1 AND enabled = 1)",
            [&dst_id],
            |r| r.get(0),
        )?;
        if !dst_active {
            return Err(AppError::Conflict(format!(
                "Target storage pool '{}' was deleted or disabled during transfer",
                dst_id
            )));
        }
        let updated_blobs = tx.execute(
            "UPDATE book_blobs
             SET storage_backend_id = ?1, blob_relpath = ?2, remote_key = ?3,
                 cover_backend_id = ?4, cover_remote_key = ?5
             WHERE content_hash = ?6 AND (storage_backend_id = ?7 OR (?7 = 'local' AND storage_backend_id = ''))",
            params![
                dst_id,
                new_relpath,
                new_remote_key,
                new_cover_backend,
                new_cover_rkey,
                hash_c,
                src_id,
            ],
        )?;
        if updated_blobs == 0 {
            tx.commit()?;
            return Ok(None);
        }
        let mut confirmed_covers: Vec<(String, String)> = Vec::new();
        for (book_row_id, fname, c_bid, c_rkey, old_rkey) in &migrated_for_tx {
            let n = tx.execute(
                "UPDATE books
                 SET custom_cover_backend_id = ?1, custom_cover_remote_key = ?2
                 WHERE id = ?3 AND custom_cover_file = ?4
                   AND (custom_cover_backend_id = ?5 OR (?5 = 'local' AND custom_cover_backend_id = ''))",
                params![c_bid, c_rkey, book_row_id, fname, src_id],
            )?;
            if n > 0 {
                confirmed_covers.push((fname.clone(), old_rkey.clone()));
            }
        }
        tx.commit()?;
        Ok(Some(confirmed_covers))
    });

    let confirmed_custom_covers = match switch_outcome {
        Ok(Some(covers)) => covers,
        Ok(None) => {
            // Blob was concurrently purged or already moved — clean up newly written destination objects
            if !dst.is_local() {
                if !new_remote_key.is_empty() {
                    let _ = state.storage_registry.delete(dst, &new_remote_key).await;
                }
                if !new_cover_rkey.is_empty() && new_cover_backend == dst.id() {
                    let _ = state.storage_registry.delete(dst, &new_cover_rkey).await;
                }
                for (_, _, c_bid, c_rkey, _) in &migrated_custom_covers {
                    if c_bid == dst.id() && !c_rkey.is_empty() {
                        let _ = state.storage_registry.delete(dst, c_rkey).await;
                    }
                }
            }
            return Ok(());
        }
        Err(err) => {
            if !dst.is_local() {
                if !new_remote_key.is_empty() {
                    let _ = state.storage_registry.delete(dst, &new_remote_key).await;
                }
                if !new_cover_rkey.is_empty() && new_cover_backend == dst.id() {
                    let _ = state.storage_registry.delete(dst, &new_cover_rkey).await;
                }
            }
            return Err(err);
        }
    };

    // Phase 4: Optional source cleanup (only deletes managed `.blobs/` files and confirmed migrated covers)
    if !keep_source {
        if src.is_local() {
            if item.blob_relpath.starts_with(".blobs/") {
                if let Ok(p) =
                    file_ops::checked_path(&state.storage_dir, FsPath::new(&item.blob_relpath))
                {
                    let _ = tokio::fs::remove_file(p).await;
                }
            }
            if !item.extracted_cover_file.is_empty() && new_cover_backend != LOCAL_BACKEND_ID {
                storage::remove_cover_file_if_exists(
                    &state.storage_dir,
                    &item.extracted_cover_file,
                );
            }
            for (fname, _) in &confirmed_custom_covers {
                if !dst.is_local() {
                    storage::remove_cover_file_if_exists(&state.storage_dir, fname);
                }
            }
        } else {
            if !item.source_remote_key.is_empty() {
                if let Err(err) = state
                    .storage_registry
                    .delete(src, &item.source_remote_key)
                    .await
                {
                    let msg = err.to_string();
                    let _ = state.db.write(|conn| {
                        enqueue_pending_delete(conn, src.id(), &item.source_remote_key, &msg);
                        Ok(())
                    });
                }
            }
            if !item.cover_remote_key.is_empty() && item.cover_backend_id == src.id() {
                if let Err(err) = state
                    .storage_registry
                    .delete(src, &item.cover_remote_key)
                    .await
                {
                    let msg = err.to_string();
                    let _ = state.db.write(|conn| {
                        enqueue_pending_delete(conn, src.id(), &item.cover_remote_key, &msg);
                        Ok(())
                    });
                }
            }
            for (_, old_rkey) in &confirmed_custom_covers {
                if !old_rkey.is_empty() {
                    if let Err(err) = state.storage_registry.delete(src, old_rkey).await {
                        let msg = err.to_string();
                        let _ = state.db.write(|conn| {
                            enqueue_pending_delete(conn, src.id(), old_rkey, &msg);
                            Ok(())
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

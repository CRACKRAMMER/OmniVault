use crate::{
    auth::Principal,
    blob_store::{ResolvedBackend, StorageRegistry, LOCAL_BACKEND_ID},
    db,
    error::AppError,
    file_ops, metadata, AppState,
};
use axum::{
    body::Body,
    extract::{Path as AxumPath, State},
    http::{header, HeaderName, Response, StatusCode},
    Extension, Json,
};
use flate2::{write::GzEncoder, Compression};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::UNIX_EPOCH,
};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

const HEADER_X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");

static BACKUP_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize)]
pub struct BackupEntry {
    pub name: String,
    pub created_at: i64,
    pub size_bytes: u64,
    pub book_count: usize,
    pub manifest_version: i64,
    pub local_blob_count: usize,
    pub remote_blob_count: usize,
    pub synced_backend_id: Option<String>,
    pub synced_at: Option<i64>,
}

struct StagedBlob {
    relative: PathBuf,
    size: i64,
    expected_hash: String,
}

struct RemoteBlobRef {
    backend_id: String,
    remote_key: String,
    content_hash: String,
    size: i64,
    format: String,
    blob_relpath: String,
}

#[derive(Serialize)]
struct RemoteSyncMeta {
    backend_id: String,
    synced_at: i64,
    db_key: String,
    manifest_key: String,
}

fn is_safe_backup_name(name: &str) -> bool {
    name.starts_with("backup-")
        && name.len() <= 80
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn link_or_copy(src: &Path, dst: &Path) -> Result<(), AppError> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if std::fs::hard_link(src, dst).is_err() {
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

fn directory_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if let Ok(ft) = entry.file_type() {
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    total = total.saturating_add(directory_size(&entry.path()));
                } else if ft.is_file() {
                    total = total.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
                }
            }
        }
    }
    total
}

fn read_backup_entry(dir: &Path, name: String) -> Option<BackupEntry> {
    let manifest_path = dir.join("manifest.json");
    let raw = std::fs::read_to_string(&manifest_path).ok()?;
    let manifest: Value = serde_json::from_str(&raw).ok()?;
    let manifest_version = manifest.get("version").and_then(Value::as_i64)?;
    if !matches!(manifest_version, 2..=4) {
        return None;
    }
    let created_at = manifest
        .get("created_at")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let book_count = manifest
        .get("book_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(0);
    let local_blob_count = manifest
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|item| {
                    item.get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| p != db::DB_FILENAME && !p.starts_with(".covers/"))
                })
                .count()
        })
        .unwrap_or(0);
    let remote_blob_count = manifest
        .get("remote_blobs")
        .and_then(Value::as_array)
        .map(|arr| arr.len())
        .unwrap_or(0);
    let synced_backend_id = manifest
        .get("remote_sync")
        .and_then(|s| s.get("backend_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let synced_at = manifest
        .get("remote_sync")
        .and_then(|s| s.get("synced_at"))
        .and_then(Value::as_i64);

    Some(BackupEntry {
        name,
        created_at,
        size_bytes: directory_size(dir),
        book_count,
        manifest_version,
        local_blob_count,
        remote_blob_count,
        synced_backend_id,
        synced_at,
    })
}

fn list_backups_sync(storage_dir: &Path) -> Result<Vec<BackupEntry>, AppError> {
    let parent = storage_dir.join(".backups");
    if !parent.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(&parent)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_safe_backup_name(&name) {
            continue;
        }
        if let Some(info) = read_backup_entry(&entry.path(), name) {
            entries.push(info);
        }
    }
    entries.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.name.cmp(&a.name))
    });
    Ok(entries)
}

fn prune_old_backups(storage_dir: &Path, keep: usize) {
    if keep == 0 {
        return;
    }
    if let Ok(entries) = list_backups_sync(storage_dir) {
        for old in entries.into_iter().skip(keep) {
            let target = storage_dir.join(".backups").join(&old.name);
            if let Err(err) = std::fs::remove_dir_all(&target) {
                tracing::warn!("Failed to prune old backup {}: {err}", old.name);
            }
        }
    }
}

async fn upload_backup_to_target(
    registry: &StorageRegistry,
    backup_dir: &Path,
    name: &str,
    target: &ResolvedBackend,
) -> Result<RemoteSyncMeta, AppError> {
    if target.is_local() {
        return Err(AppError::BadRequest(
            "Remote backup target must be an S3/R2 storage pool".into(),
        ));
    }
    let db_path = backup_dir.join(db::DB_FILENAME);
    let manifest_path = backup_dir.join("manifest.json");
    let db_path_clone = db_path.clone();

    let gz_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
        let mut src = std::fs::File::open(&db_path_clone)?;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        std::io::copy(&mut src, &mut gz)?;
        Ok(gz.finish()?)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let db_key = target.remote_key_for_backup(&format!("{name}.sqlite.gz"));
    let manifest_key = target.remote_key_for_backup(&format!("{name}.manifest.json"));

    registry
        .put_bytes(target, &db_key, gz_bytes, "application/gzip")
        .await?;

    let synced_at = db::now_ms();
    let sync_meta = RemoteSyncMeta {
        backend_id: target.id().to_owned(),
        synced_at,
        db_key: db_key.clone(),
        manifest_key: manifest_key.clone(),
    };

    let manifest_path_read = manifest_path.clone();
    let sync_val = serde_json::to_value(&sync_meta)
        .map_err(|e| AppError::Internal(format!("Serialize remote_sync failed: {e}")))?;

    let updated_manifest_bytes =
        tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
            let raw = std::fs::read_to_string(&manifest_path_read)?;
            let mut manifest: Value = serde_json::from_str(&raw)
                .map_err(|e| AppError::Internal(format!("Invalid manifest.json: {e}")))?;
            if let Some(obj) = manifest.as_object_mut() {
                obj.insert("remote_sync".to_owned(), sync_val);
            }
            serde_json::to_vec_pretty(&manifest)
                .map_err(|e| AppError::Internal(format!("Serialize manifest failed: {e}")))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    // Upload remote manifest BEFORE persisting `remote_sync` locally so failures never leave stale state.
    registry
        .put_bytes(
            target,
            &manifest_key,
            updated_manifest_bytes.clone(),
            "application/json",
        )
        .await?;

    let manifest_path_write = manifest_path.clone();
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        let tmp = manifest_path_write.with_extension(format!(
            "json.{}.{}.tmp",
            std::process::id(),
            db::now_ms()
        ));
        std::fs::write(&tmp, &updated_manifest_bytes)?;
        if let Err(err) = std::fs::rename(&tmp, &manifest_path_write) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(sync_meta)
}

struct CreatedSnapshotMeta {
    name: String,
    destination: PathBuf,
    created_at: i64,
    book_count: usize,
    local_blob_count: usize,
    remote_blob_count: usize,
    backup_target: Option<Arc<ResolvedBackend>>,
}

/// `POST /admin/api/backups` — requires `vault:backup`.
/// Two-phase low-lock Manifest v4 snapshot:
/// - Always snapshots SQLite via `VACUUM INTO`
/// - Hard-links & verifies local blobs/covers on disk
/// - Records remote S3/R2 blobs/covers as lightweight manifest references (zero VM egress)
/// - Automatically pushes compressed SQLite + manifest to configured remote backup pool if set
pub async fn create(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("vault:backup")?;

    let state_blocking = state.clone();
    let CreatedSnapshotMeta {
        name,
        destination,
        created_at,
        book_count,
        local_blob_count,
        remote_blob_count,
        backup_target,
    } = tokio::task::spawn_blocking(move || -> Result<CreatedSnapshotMeta, AppError> {
                let name = format!(
                    "backup-{}-{}",
                    db::now_ms(),
                    BACKUP_ID.fetch_add(1, Ordering::Relaxed)
                );
                let parent = file_ops::managed_directory(&state_blocking.storage_dir, ".backups")?;
                let staging = parent.join(format!(".{name}.staging"));
                let temporary = parent.join(format!(".{name}.partial"));
                let destination = parent.join(&name);

                std::fs::create_dir(&staging)?;
                std::fs::create_dir(&temporary)?;

                let run = (|| -> Result<CreatedSnapshotMeta, AppError> {
                    let db_copy = temporary.join(db::DB_FILENAME);

                    // Phase 1: short SQLite write lock to snapshot DB & hard-link local files into staging
                    let (staged_blobs, remote_blobs, staged_covers, remote_covers, book_count, backup_target) =
                        state_blocking.db.write(|conn| {
                            file_ops::recover(conn, &state_blocking.storage_dir)?;
                            conn.execute(
                                "VACUUM INTO ?1",
                                [db_copy.to_string_lossy().as_ref()],
                            )?;

                            let book_count: i64 = conn.query_row(
                                "SELECT COUNT(*) FROM books WHERE deleted_at IS NULL",
                                [],
                                |r| r.get(0),
                            )?;

                            let mut local_blobs = Vec::new();
                            let mut remote_blobs = Vec::new();
                            let mut local_cover_files = BTreeSet::new();
                            let mut remote_covers: BTreeSet<(String, String, String)> = BTreeSet::new();

                            {
                                let mut stmt = conn.prepare(
                                    "SELECT blob_relpath, size, content_hash, extracted_cover_file,
                                            storage_backend_id, remote_key, cover_backend_id, cover_remote_key, format
                                     FROM book_blobs",
                                )?;
                                let rows = stmt.query_map([], |r| {
                                    Ok((
                                        r.get::<_, String>(0)?,
                                        r.get::<_, i64>(1)?,
                                        r.get::<_, String>(2)?,
                                        r.get::<_, String>(3)?,
                                        r.get::<_, String>(4)?,
                                        r.get::<_, String>(5)?,
                                        r.get::<_, String>(6)?,
                                        r.get::<_, String>(7)?,
                                        r.get::<_, String>(8)?,
                                    ))
                                })?;
                                for row in rows {
                                    let (
                                        rel,
                                        size,
                                        hash,
                                        ext_cover,
                                        storage_bid,
                                        remote_key,
                                        cover_bid,
                                        cover_rkey,
                                        format,
                                    ) = row?;

                                    if storage_bid.is_empty() || storage_bid == LOCAL_BACKEND_ID {
                                        let rel_path = PathBuf::from(&rel);
                                        let source =
                                            file_ops::checked_path(&state_blocking.storage_dir, &rel_path)?;
                                        link_or_copy(&source, &staging.join(&rel_path))?;
                                        local_blobs.push(StagedBlob {
                                            relative: rel_path,
                                            size,
                                            expected_hash: hash,
                                        });
                                    } else {
                                        remote_blobs.push(RemoteBlobRef {
                                            backend_id: storage_bid,
                                            remote_key,
                                            content_hash: hash,
                                            size,
                                            format,
                                            blob_relpath: rel,
                                        });
                                    }

                                    if !ext_cover.is_empty() {
                                        if cover_bid.is_empty() || cover_bid == LOCAL_BACKEND_ID {
                                            local_cover_files.insert(ext_cover);
                                        } else if !cover_rkey.is_empty() {
                                            remote_covers.insert((cover_bid, cover_rkey, ext_cover));
                                        }
                                    }
                                }
                            }
                            {
                                let mut cstmt = conn.prepare(
                                    "SELECT custom_cover_file, custom_cover_backend_id, custom_cover_remote_key
                                     FROM books WHERE custom_cover_file <> ''",
                                )?;
                                let crows = cstmt.query_map([], |r| {
                                    Ok((
                                        r.get::<_, String>(0)?,
                                        r.get::<_, String>(1)?,
                                        r.get::<_, String>(2)?,
                                    ))
                                })?;
                                for row in crows {
                                    let (cf, c_bid, c_rkey) = row?;
                                    if !cf.is_empty() {
                                        if c_bid.is_empty() || c_bid == LOCAL_BACKEND_ID {
                                            local_cover_files.insert(cf);
                                        } else if !c_rkey.is_empty() {
                                            remote_covers.insert((c_bid, c_rkey, cf));
                                        }
                                    }
                                }
                            }

                            let mut staged_covers = Vec::new();
                            for cover_file in local_cover_files {
                                let rel = Path::new(".covers").join(&cover_file);
                                if let Ok(source) =
                                    file_ops::checked_path(&state_blocking.storage_dir, &rel)
                                {
                                    if source.is_file() {
                                        link_or_copy(&source, &staging.join(&rel))?;
                                        staged_covers.push(rel);
                                    }
                                }
                            }

                            let backup_target = state_blocking.storage_registry.resolve_backup_target(conn)?;

                            Ok((
                                local_blobs,
                                remote_blobs,
                                staged_covers,
                                remote_covers,
                                book_count.max(0) as usize,
                                backup_target,
                            ))
                        })?;

                    // Phase 2: lock released — copy isolated local files into backup dir & verify SHA-256
                    let mut entries = Vec::new();
                    for item in &staged_blobs {
                        let target = temporary.join(&item.relative);
                        if let Some(p) = target.parent() {
                            std::fs::create_dir_all(p)?;
                        }
                        std::fs::copy(staging.join(&item.relative), &target)?;
                        let (actual_hash, actual_size) = metadata::hash_file(&target)?;
                        if actual_hash != item.expected_hash || actual_size as i64 != item.size {
                            return Err(AppError::Conflict(
                                "Backup verification detected a mismatched blob hash".into(),
                            ));
                        }
                        entries.push(json!({
                            "path": item.relative.to_string_lossy(),
                            "sha256": actual_hash,
                            "size": actual_size,
                        }));
                    }

                    for rel in &staged_covers {
                        let target = temporary.join(rel);
                        if let Some(p) = target.parent() {
                            std::fs::create_dir_all(p)?;
                        }
                        std::fs::copy(staging.join(rel), &target)?;
                        let (actual_hash, actual_size) = metadata::hash_file(&target)?;
                        entries.push(json!({
                            "path": rel.to_string_lossy(),
                            "sha256": actual_hash,
                            "size": actual_size,
                        }));
                    }

                    let (db_hash, db_size) = metadata::hash_file(&db_copy)?;
                    entries.push(json!({
                        "path": db::DB_FILENAME,
                        "sha256": db_hash,
                        "size": db_size,
                    }));

                    let remote_blobs_json: Vec<Value> = remote_blobs
                        .iter()
                        .map(|rb| {
                            json!({
                                "backend_id": rb.backend_id,
                                "remote_key": rb.remote_key,
                                "sha256": rb.content_hash,
                                "size": rb.size,
                                "format": rb.format,
                                "blob_relpath": rb.blob_relpath,
                            })
                        })
                        .collect();

                    let remote_covers_json: Vec<Value> = remote_covers
                        .iter()
                        .map(|(bid, rkey, file)| {
                            json!({
                                "backend_id": bid,
                                "remote_key": rkey,
                                "file": file,
                            })
                        })
                        .collect();

                    let created_at = db::now_ms();
                    let manifest = json!({
                        "version": 4,
                        "created_at": created_at,
                        "book_count": book_count,
                        "files": entries,
                        "remote_blobs": remote_blobs_json,
                        "remote_covers": remote_covers_json,
                    });
                    std::fs::write(
                        temporary.join("manifest.json"),
                        serde_json::to_vec_pretty(&manifest).unwrap(),
                    )?;
                    std::fs::rename(&temporary, &destination)?;

                    let _ = std::fs::remove_dir_all(&staging);
                    prune_old_backups(
                        &state_blocking.storage_dir,
                        state_blocking.runtime_settings.backup_retention(),
                    );

                    Ok(CreatedSnapshotMeta {
                        name,
                        destination,
                        created_at,
                        book_count,
                        local_blob_count: staged_blobs.len(),
                        remote_blob_count: remote_blobs.len(),
                        backup_target,
                    })
                })();

                if run.is_err() {
                    let _ = std::fs::remove_dir_all(&staging);
                    let _ = std::fs::remove_dir_all(&temporary);
                }
                run
            },
        )
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    // Phase 3: best-effort automatic push of gzipped SQLite + manifest to designated remote backup pool
    let mut synced_backend_id: Option<String> = None;
    let mut synced_at: Option<i64> = None;
    let mut remote_sync_error: Option<String> = None;
    if let Some(target) = backup_target {
        match upload_backup_to_target(&state.storage_registry, &destination, &name, &target).await {
            Ok(meta) => {
                synced_backend_id = Some(meta.backend_id);
                synced_at = Some(meta.synced_at);
            }
            Err(err) => {
                tracing::warn!(
                    "Local backup {name} succeeded, but remote sync to '{}' failed: {err}",
                    target.id()
                );
                remote_sync_error = Some(err.to_string());
            }
        }
    }

    let dest_for_size = destination.clone();
    let size_bytes = tokio::task::spawn_blocking(move || directory_size(&dest_for_size))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!({
        "name": name,
        "created_at": created_at,
        "book_count": book_count,
        "size_bytes": size_bytes,
        "manifest_version": 4,
        "local_blob_count": local_blob_count,
        "remote_blob_count": remote_blob_count,
        "synced_backend_id": synced_backend_id,
        "synced_at": synced_at,
        "remote_sync_error": remote_sync_error,
    })))
}

/// `POST /admin/api/backups/:name/sync` — requires `vault:backup`.
/// Uploads compressed SQLite + Manifest v4 for an existing snapshot to the active remote backup pool.
pub async fn sync_remote(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("vault:backup")?;

    let backup_dir = {
        let storage_dir = state.storage_dir.clone();
        let name_copy = name.clone();
        tokio::task::spawn_blocking(move || resolve_backup_dir(&storage_dir, &name_copy))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??
    };

    let target = {
        let conn = state.db.read()?;
        state.storage_registry.resolve_backup_target(&conn)?
    }
    .ok_or_else(|| {
        AppError::BadRequest(
            "No remote backup target pool is configured. Mark an S3/R2 pool as Backup Target first."
                .into(),
        )
    })?;

    let meta =
        upload_backup_to_target(&state.storage_registry, &backup_dir, &name, &target).await?;
    Ok(Json(json!({
        "ok": true,
        "name": name,
        "backend_id": meta.backend_id,
        "synced_at": meta.synced_at,
        "db_key": meta.db_key,
        "manifest_key": meta.manifest_key,
    })))
}

/// `POST /admin/api/backups/:name/verify` — requires `vault:backup`.
/// Verifies remote blob/cover presence (via S3 HEAD) and optional synced DB snapshot integrity.
pub async fn verify_remote(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("vault:backup")?;

    let manifest: Value = {
        let storage_dir = state.storage_dir.clone();
        let name_copy = name.clone();
        tokio::task::spawn_blocking(move || -> Result<Value, AppError> {
            let dir = resolve_backup_dir(&storage_dir, &name_copy)?;
            let raw = std::fs::read_to_string(dir.join("manifest.json"))?;
            serde_json::from_str(&raw)
                .map_err(|e| AppError::Internal(format!("Invalid manifest.json: {e}")))
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??
    };

    let mut checked_blobs = 0usize;
    let mut checked_covers = 0usize;
    let mut missing = Vec::new();

    if let Some(remote_blobs) = manifest.get("remote_blobs").and_then(Value::as_array) {
        for item in remote_blobs {
            let bid = item.get("backend_id").and_then(Value::as_str).unwrap_or("");
            let key = item.get("remote_key").and_then(Value::as_str).unwrap_or("");
            let expected_size = item.get("size").and_then(Value::as_i64).unwrap_or(-1);
            checked_blobs += 1;
            match state.storage_registry.get(bid) {
                Ok(backend) => match state.storage_registry.head(&backend, key).await {
                    Ok(Some(actual_size))
                        if expected_size < 0 || actual_size as i64 == expected_size => {}
                    Ok(Some(actual_size)) => {
                        missing.push(json!({
                            "kind": "blob",
                            "backend_id": bid,
                            "remote_key": key,
                            "reason": format!("size mismatch (expected {expected_size}, got {actual_size})"),
                        }));
                    }
                    Ok(None) => {
                        missing.push(json!({
                            "kind": "blob",
                            "backend_id": bid,
                            "remote_key": key,
                            "reason": "missing",
                        }));
                    }
                    Err(err) => {
                        missing.push(json!({
                            "kind": "blob",
                            "backend_id": bid,
                            "remote_key": key,
                            "reason": err.to_string(),
                        }));
                    }
                },
                Err(err) => {
                    missing.push(json!({
                        "kind": "blob",
                        "backend_id": bid,
                        "remote_key": key,
                        "reason": err.to_string(),
                    }));
                }
            }
        }
    }

    if let Some(remote_covers) = manifest.get("remote_covers").and_then(Value::as_array) {
        for item in remote_covers {
            let bid = item.get("backend_id").and_then(Value::as_str).unwrap_or("");
            let key = item.get("remote_key").and_then(Value::as_str).unwrap_or("");
            checked_covers += 1;
            match state.storage_registry.get(bid) {
                Ok(backend) => match state.storage_registry.head(&backend, key).await {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        missing.push(json!({
                            "kind": "cover",
                            "backend_id": bid,
                            "remote_key": key,
                            "reason": "missing",
                        }));
                    }
                    Err(err) => {
                        missing.push(json!({
                            "kind": "cover",
                            "backend_id": bid,
                            "remote_key": key,
                            "reason": err.to_string(),
                        }));
                    }
                },
                Err(err) => {
                    missing.push(json!({
                        "kind": "cover",
                        "backend_id": bid,
                        "remote_key": key,
                        "reason": err.to_string(),
                    }));
                }
            }
        }
    }

    let mut db_backup_synced = false;
    let mut db_backup_present = false;
    if let Some(sync_obj) = manifest.get("remote_sync").and_then(Value::as_object) {
        db_backup_synced = true;
        let bid = sync_obj
            .get("backend_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let db_key = sync_obj.get("db_key").and_then(Value::as_str).unwrap_or("");
        let manifest_key = sync_obj
            .get("manifest_key")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Ok(backend) = state.storage_registry.get(bid) {
            let db_ok = matches!(
                state.storage_registry.head(&backend, db_key).await,
                Ok(Some(_))
            );
            let m_ok = matches!(
                state.storage_registry.head(&backend, manifest_key).await,
                Ok(Some(_))
            );
            db_backup_present = db_ok && m_ok;
            if !db_ok {
                missing.push(json!({
                    "kind": "db_snapshot",
                    "backend_id": bid,
                    "remote_key": db_key,
                    "reason": "missing",
                }));
            }
            if !m_ok {
                missing.push(json!({
                    "kind": "manifest",
                    "backend_id": bid,
                    "remote_key": manifest_key,
                    "reason": "missing",
                }));
            }
        } else {
            missing.push(json!({
                "kind": "db_snapshot",
                "backend_id": bid,
                "remote_key": db_key,
                "reason": "backup target backend no longer exists",
            }));
        }
    }

    let ok = missing.is_empty() && (!db_backup_synced || db_backup_present);
    Ok(Json(json!({
        "ok": ok,
        "name": name,
        "checked_blobs": checked_blobs,
        "checked_covers": checked_covers,
        "db_backup_synced": db_backup_synced,
        "db_backup_present": db_backup_present,
        "missing": missing,
    })))
}

/// `GET /admin/api/backups` — requires `vault:backup`.
pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("vault:backup")?;
    let backups = tokio::task::spawn_blocking(move || list_backups_sync(&state.storage_dir))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(json!({ "backups": backups })))
}

fn resolve_backup_dir(storage_dir: &Path, name: &str) -> Result<PathBuf, AppError> {
    if !is_safe_backup_name(name) {
        return Err(AppError::BadRequest("Invalid backup name".into()));
    }
    let parent = storage_dir.join(".backups");
    if !parent.is_dir() {
        return Err(AppError::NotFound("Backup not found".into()));
    }
    let target = parent.join(name);
    let meta = std::fs::symlink_metadata(&target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AppError::NotFound("Backup not found".into())
        } else {
            e.into()
        }
    })?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(AppError::NotFound("Backup not found".into()));
    }
    let canon_parent = parent.canonicalize()?;
    let canon_target = target.canonicalize()?;
    if !canon_target.starts_with(&canon_parent) || canon_target == canon_parent {
        return Err(AppError::BadRequest("Invalid backup path".into()));
    }
    Ok(canon_target)
}

fn collect_backup_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), AppError> {
    let mut entries: Vec<_> = std::fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_backup_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_str, path));
        }
    }
    Ok(())
}

fn split_ustar_path(path: &str) -> Result<(&str, &str), std::io::Error> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    if let Some(pos) = path.rfind('/') {
        let prefix = &path[..pos];
        let name = &path[pos + 1..];
        if !name.is_empty() && name.len() <= 100 && prefix.len() <= 155 {
            return Ok((prefix, name));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("Archive entry path exceeds POSIX ustar limits: {path}"),
    ))
}

fn write_ustar_file<W: Write>(
    writer: &mut W,
    archive_path: &str,
    disk_path: &Path,
) -> std::io::Result<()> {
    let mut file = std::fs::File::open(disk_path)?;
    let meta = file.metadata()?;
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (prefix, name) = split_ustar_path(archive_path)?;
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    if size > 0o77_777_777_777 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "File exceeds 8 GiB ustar archive entry limit",
        ));
    }
    let size_oct = format!("{size:011o}\0");
    header[124..136].copy_from_slice(size_oct.as_bytes());
    let mtime_clamped = mtime.min(0o77_777_777_777);
    let mtime_oct = format!("{mtime_clamped:011o}\0");
    header[136..148].copy_from_slice(mtime_oct.as_bytes());
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[329..337].copy_from_slice(b"0000000\0");
    header[337..345].copy_from_slice(b"0000000\0");
    header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chksum_str.as_bytes());

    writer.write_all(&header)?;

    let mut buf = [0u8; 32 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let to_read = (buf.len() as u64).min(remaining) as usize;
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Backup file shrank during archive streaming",
            ));
        }
        writer.write_all(&buf[..n])?;
        remaining -= n as u64;
    }

    let rem = (size % 512) as usize;
    if rem != 0 {
        let pad = [0u8; 512];
        writer.write_all(&pad[..512 - rem])?;
    }
    Ok(())
}

fn write_backup_tar_gz<W: Write>(
    writer: W,
    backup_name: &str,
    files: &[(String, PathBuf)],
) -> std::io::Result<W> {
    let mut gz = GzEncoder::new(writer, Compression::fast());
    for (rel, disk_path) in files {
        let entry_path = format!("{backup_name}/{rel}");
        write_ustar_file(&mut gz, &entry_path, disk_path)?;
    }
    gz.write_all(&[0u8; 1024])?;
    gz.finish()
}

struct AsyncDuplexWriter {
    handle: tokio::runtime::Handle,
    inner: tokio::io::DuplexStream,
}

impl Write for AsyncDuplexWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.handle.block_on(self.inner.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.handle.block_on(self.inner.flush())
    }
}

/// `GET /admin/api/backups/:name/download` — requires `vault:backup`.
/// Streams the snapshot directory as a standard POSIX ustar `.tar.gz` archive.
pub async fn download(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    AxumPath(name): AxumPath<String>,
) -> Result<Response<Body>, AppError> {
    principal.require_perm("vault:backup")?;

    let name_lookup = name.clone();
    let files = tokio::task::spawn_blocking(move || -> Result<Vec<(String, PathBuf)>, AppError> {
        let canon_target = resolve_backup_dir(&state.storage_dir, &name_lookup)?;
        let mut files = Vec::new();
        collect_backup_files(&canon_target, &canon_target, &mut files)?;
        Ok(files)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let (duplex_writer, duplex_reader) = tokio::io::duplex(64 * 1024);
    let handle = tokio::runtime::Handle::current();
    let archive_name = name.clone();
    tokio::task::spawn_blocking(move || {
        let writer = AsyncDuplexWriter {
            handle: handle.clone(),
            inner: duplex_writer,
        };
        match write_backup_tar_gz(writer, &archive_name, &files) {
            Ok(mut w) => {
                let _ = handle.block_on(w.inner.shutdown());
            }
            Err(err) => {
                tracing::warn!("Backup archive stream interrupted for {archive_name}: {err}");
            }
        }
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/gzip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}.tar.gz\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .header(HEADER_X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from_stream(ReaderStream::new(duplex_reader)))
        .unwrap())
}

/// `DELETE /admin/api/backups/:name` — requires `vault:backup`.
pub async fn delete(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    AxumPath(name): AxumPath<String>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    principal.require_perm("vault:backup")?;
    let name_copy = name.clone();
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        let canon_target = resolve_backup_dir(&state.storage_dir, &name_copy)?;
        std::fs::remove_dir_all(&canon_target)?;
        Ok(())
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok((
        StatusCode::OK,
        Json(json!({ "deleted": true, "name": name })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;

    #[test]
    fn tar_gz_archive_packs_backup_directory_valid_ustar() {
        let dir = std::env::temp_dir().join(format!("omnivault-tar-test-{}", db::now_ms()));
        let nested = dir.join(".blobs/ab");
        std::fs::create_dir_all(&nested).unwrap();
        let manifest_path = dir.join("manifest.json");
        let blob_path = nested.join("abcdef.txt");
        std::fs::write(&manifest_path, b"{\"version\":3}").unwrap();
        std::fs::write(&blob_path, b"hello vault archive").unwrap();

        let mut files = Vec::new();
        collect_backup_files(&dir, &dir, &mut files).unwrap();
        assert_eq!(files.len(), 2);

        let gz_bytes = write_backup_tar_gz(Vec::new(), "backup-123-0", &files).unwrap();
        let mut tar_bytes = Vec::new();
        GzDecoder::new(gz_bytes.as_slice())
            .read_to_end(&mut tar_bytes)
            .unwrap();

        assert_eq!(tar_bytes.len() % 512, 0);
        // First entry header
        assert_eq!(&tar_bytes[257..263], b"ustar\0");
        assert_eq!(&tar_bytes[263..265], b"00");
        let name_end = tar_bytes[..100].iter().position(|&b| b == 0).unwrap();
        let first_name = std::str::from_utf8(&tar_bytes[..name_end]).unwrap();
        assert_eq!(first_name, "backup-123-0/.blobs/ab/abcdef.txt");
        assert_eq!(&tar_bytes[512..512 + 19], b"hello vault archive");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

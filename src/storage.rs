use crate::{
    auth::Principal,
    db::{self, VaultDb, SYSTEM_PUBLIC_USER_ID},
    error::AppError,
    file_ops, metadata,
    models::{AdminBookRow, CatalogBook},
};
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

static COVER_TMP_ID: AtomicU64 = AtomicU64::new(0);

pub fn safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 240
        && !name.starts_with('.')
        && !name.contains(['/', '\\', '\0'])
        && !name.contains("..")
        && supported(name)
}

pub fn supported(name: &str) -> bool {
    matches!(
        name.rsplit('.')
            .next()
            .unwrap_or("")
            .to_lowercase()
            .as_str(),
        "txt" | "md" | "markdown" | "epub" | "pdf"
    )
}

pub fn file_mtime_ns(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Content-addressed immutable blob relative path: `.blobs/<h0..2>/<hash>.<ext>`
pub fn blob_relpath_for(hash: &str, format: &str) -> String {
    let prefix = &hash[..2.min(hash.len())];
    format!(".blobs/{prefix}/{hash}.{format}")
}

pub fn ensure_blob_parent(storage_dir: &Path, hash: &str) -> Result<PathBuf, AppError> {
    let blobs_root = file_ops::managed_directory(storage_dir, ".blobs")?;
    let prefix = &hash[..2.min(hash.len())];
    let shard = blobs_root.join(prefix);
    match std::fs::symlink_metadata(&shard) {
        Ok(info) if !info.is_dir() || info.file_type().is_symlink() => {
            return Err(AppError::BadRequest(
                "Blob shard directory must not be a symlink".into(),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(&shard)?,
        Err(e) => return Err(e.into()),
    }
    Ok(shard)
}

pub fn write_cover_file(
    storage_dir: &Path,
    cover_filename: &str,
    bytes: &[u8],
) -> Result<(), AppError> {
    let covers_dir = file_ops::managed_directory(storage_dir, ".covers")?;
    let target =
        file_ops::checked_path(storage_dir, &PathBuf::from(".covers").join(cover_filename))?;
    let tmp = covers_dir.join(format!(
        ".tmp-{}-{}-{}",
        std::process::id(),
        db::now_ms(),
        COVER_TMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

pub fn remove_cover_file_if_exists(storage_dir: &Path, cover_filename: &str) {
    if cover_filename.is_empty() {
        return;
    }
    if let Ok(path) =
        file_ops::checked_path(storage_dir, &PathBuf::from(".covers").join(cover_filename))
    {
        let _ = std::fs::remove_file(path);
    }
}

#[derive(Debug, Default)]
pub struct GcBlobOutcome {
    pub blob_deleted: bool,
    pub remote_deletes: Vec<(String, String)>,
}

/// Remove an unreferenced physical blob from `.blobs/` (or schedule remote S3/R2 deletion)
/// and its extracted cover ONLY after verifying zero references across ALL rows in `books`
/// (including soft-deleted/trashed rows).
pub fn gc_blob_if_unreferenced(
    conn: &Connection,
    storage_dir: &Path,
    content_hash: &str,
) -> Result<GcBlobOutcome, AppError> {
    let remaining: i64 = conn.query_row(
        "SELECT COUNT(*) FROM books WHERE content_hash = ?1",
        [content_hash],
        |r| r.get(0),
    )?;
    if remaining > 0 {
        return Ok(GcBlobOutcome::default());
    }

    let blob_info: Option<(String, String, String, String, String, String)> = conn
        .query_row(
            "SELECT blob_relpath, extracted_cover_file, storage_backend_id, remote_key, cover_backend_id, cover_remote_key
             FROM book_blobs WHERE content_hash = ?1",
            [content_hash],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;

    let Some((
        relpath,
        extracted_cover,
        backend_id,
        remote_key,
        cover_backend_id,
        cover_remote_key,
    )) = blob_info
    else {
        return Ok(GcBlobOutcome::default());
    };

    conn.execute(
        "DELETE FROM book_blobs WHERE content_hash = ?1",
        [content_hash],
    )?;

    let mut remote_deletes = Vec::new();
    if backend_id == "local" || backend_id.is_empty() {
        // Only auto-delete managed content-addressed `.blobs/` files (never delete user-placed top-level files).
        if relpath.starts_with(".blobs/") {
            if let Ok(full_path) = file_ops::checked_path(storage_dir, Path::new(&relpath)) {
                let _ = std::fs::remove_file(full_path);
            }
        }
    } else if !remote_key.is_empty() {
        remote_deletes.push((backend_id, remote_key));
    }

    if cover_backend_id == "local" || cover_backend_id.is_empty() {
        remove_cover_file_if_exists(storage_dir, &extracted_cover);
    } else if !cover_remote_key.is_empty() {
        remote_deletes.push((cover_backend_id, cover_remote_key));
    }

    Ok(GcBlobOutcome {
        blob_deleted: true,
        remote_deletes,
    })
}

pub fn initialize(storage_dir: &Path) -> Result<VaultDb, AppError> {
    let db = VaultDb::open(storage_dir)?;
    file_ops::managed_directory(storage_dir, ".blobs")?;
    file_ops::managed_directory(storage_dir, ".covers")?;
    file_ops::managed_directory(storage_dir, ".trash")?;
    db.write(|conn| file_ops::recover(conn, storage_dir))?;

    for entry in std::fs::read_dir(storage_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let name = entry.file_name();
            let lossy = name.to_string_lossy();
            if lossy.starts_with(".upload-")
                || lossy.starts_with(".reextract-")
                || lossy.starts_with(".transfer-")
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    scan(&db, storage_dir)?;
    Ok(db)
}

pub const CATALOG_SELECT_COLUMNS: &str = "
    b.public_id, b.book_key, b.content_hash, bl.format, b.filename, b.title, b.author,
    b.description, b.page_count, bl.size,
    CASE WHEN b.custom_cover_file <> '' THEN b.custom_cover_file ELSE bl.extracted_cover_file END,
    CASE WHEN b.custom_cover_file <> '' THEN b.custom_cover_mime ELSE bl.extracted_cover_mime END,
    b.tags_json, b.metadata_error, b.visibility, b.owner_id, b.uploaded_at, b.updated_at
";

pub const CATALOG_FROM_JOIN: &str = "
    FROM books b
    INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
";

pub fn can_edit_book(principal: &Principal, _owner_id: &str, _visibility: &str) -> bool {
    principal.has_perm("admin:*") || principal.has_perm("books:write_public")
}

pub fn catalog_book_row(
    row: &rusqlite::Row<'_>,
    principal: &Principal,
) -> rusqlite::Result<CatalogBook> {
    let cover_file: String = row.get(10)?;
    let visibility: String = row.get(14)?;
    let owner_id: String = row.get(15)?;
    let editable = can_edit_book(principal, &owner_id, &visibility);
    Ok(CatalogBook {
        id: row.get(0)?,
        book_key: row.get(1)?,
        content_hash: row.get(2)?,
        format: row.get(3)?,
        filename: row.get(4)?,
        title: row.get(5)?,
        author: row.get(6)?,
        description: row.get(7)?,
        page_count: row.get(8)?,
        size: row.get::<_, i64>(9)? as u64,
        has_cover: !cover_file.is_empty(),
        cover_mime: row.get(11)?,
        tags: serde_json::from_str(&row.get::<_, String>(12)?).unwrap_or_default(),
        metadata_error: row.get(13)?,
        visibility,
        owner_id,
        library_ids: Vec::new(),
        can_edit: editable,
        can_delete: editable,
        uploaded_at: row.get(16)?,
        updated_at: row.get(17)?,
    })
}

pub fn attach_library_ids_for_books(
    conn: &Connection,
    books: &mut [CatalogBook],
    visible_filter: Option<&std::collections::HashSet<String>>,
) -> Result<(), AppError> {
    if books.is_empty() {
        return Ok(());
    }
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT b.public_id, lb.library_id
         FROM books b
         INNER JOIN library_books lb ON lb.book_id = b.id
         INNER JOIN libraries l ON l.id = lb.library_id
         WHERE b.deleted_at IS NULL
         ORDER BY l.sort_order ASC, l.created_at ASC, l.id ASC",
    )?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (pub_id, lib_id) = row?;
        if visible_filter.is_none_or(|allowed| allowed.contains(&lib_id)) {
            map.entry(pub_id).or_default().push(lib_id);
        }
    }
    for book in books.iter_mut() {
        book.library_ids = map.remove(&book.id).unwrap_or_default();
    }
    Ok(())
}

pub fn admin_book_row(
    row: &rusqlite::Row<'_>,
    principal: &Principal,
) -> rusqlite::Result<AdminBookRow> {
    let book = catalog_book_row(row, principal)?;
    let owner_name: String = row.get(18)?;
    let blob_relpath: String = row.get(19)?;
    let custom_cover: String = row.get(20)?;
    let deleted_at: Option<i64> = row.get(21)?;
    let storage_backend_id: String = row.get(22).unwrap_or_else(|_| "local".to_owned());
    Ok(AdminBookRow {
        book,
        owner_name,
        blob_relpath,
        storage_backend_id,
        has_custom_cover: !custom_cover.is_empty(),
        deleted_at,
    })
}

#[cfg(test)]
pub fn list_state_for_tests(
    conn: &Connection,
    deleted: bool,
) -> Result<Vec<CatalogBook>, AppError> {
    let admin = Principal {
        user_id: db::LOCAL_OWNER_USER_ID.into(),
        email: String::new(),
        name: "Owner".into(),
        avatar_url: String::new(),
        role: "admin".into(),
        permissions: vec!["admin:*".into()],
        allow_admin: true,
        is_master: true,
        auth_mode: "admin_token".into(),
        auth_scope: "admin".into(),
        pairing_scope: None,
        session_id: None,
        token_library_ids: None,
        user_is_vault_admin: true,
    };
    let sql = format!(
        "SELECT {CATALOG_SELECT_COLUMNS} {CATALOG_FROM_JOIN} WHERE (b.deleted_at IS NOT NULL) = ?1 ORDER BY b.updated_at DESC, b.id DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let books = stmt
        .query_map([deleted], |r| catalog_book_row(r, &admin))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(books)
}

#[derive(serde::Serialize, Default)]
pub struct ScanReport {
    pub imported: usize,
    pub refreshed: usize,
    pub skipped: usize,
    pub duplicates: Vec<String>,
    pub errors: Vec<String>,
}

struct RegisteredScannedFile {
    book_id: i64,
    content_hash: String,
    metadata_error: String,
    deleted_at: Option<i64>,
    extracted_cover_file: String,
    size: i64,
    file_mtime: i64,
}

enum ScanOp {
    WarnMissing {
        book_id: i64,
        warning: String,
    },
    BackfillMtime {
        content_hash: String,
        mtime: i64,
    },
    Refresh {
        book_id: i64,
        old_hash: String,
        filename: String,
        meta: metadata::Metadata,
        cover_file: String,
        mtime: i64,
    },
    InsertPublic {
        filename: String,
        meta: metadata::Metadata,
        cover_file: String,
        mtime: i64,
    },
}

pub fn scan(db: &VaultDb, storage_dir: &Path) -> Result<ScanReport, AppError> {
    scan_with_mode(db, storage_dir, false)
}

/// Scan top-level files placed in `storage_dir` (isolated from `.blobs/`, `.covers/`, `.trash/`, `.backups/`).
/// Scanned books belong to `system_public` with `visibility = 'public'`.
/// When `deep == false`, unchanged files matching `(size, file_mtime)` skip SHA-256 hashing.
pub fn scan_with_mode(
    db: &VaultDb,
    storage_dir: &Path,
    deep: bool,
) -> Result<ScanReport, AppError> {
    let mut report = ScanReport::default();

    // Only track rows whose physical blob lives at top-level (NOT `.blobs/...`).
    let registered: HashMap<String, RegisteredScannedFile> = {
        let conn = db.read()?;
        let mut stmt = conn.prepare(
            "SELECT b.id, bl.blob_relpath, b.content_hash, b.metadata_error, b.deleted_at,
                    bl.extracted_cover_file, bl.size, bl.file_mtime
             FROM books b
             INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
             WHERE bl.blob_relpath NOT LIKE '.blobs/%'
               AND (bl.storage_backend_id = 'local' OR bl.storage_backend_id = '')
               AND b.owner_id = ?1",
        )?;
        let rows = stmt
            .query_map([SYSTEM_PUBLIC_USER_ID], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    RegisteredScannedFile {
                        book_id: row.get(0)?,
                        content_hash: row.get(2)?,
                        metadata_error: row.get(3)?,
                        deleted_at: row.get(4)?,
                        extracted_cover_file: row.get(5)?,
                        size: row.get(6)?,
                        file_mtime: row.get(7)?,
                    },
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().collect()
    };

    let mut ops: Vec<ScanOp> = Vec::new();

    for (relpath, rec) in &registered {
        if rec.deleted_at.is_some() {
            continue;
        }
        let available = file_ops::checked_path(storage_dir, Path::new(relpath)).and_then(|file| {
            if file.exists() {
                Ok(())
            } else {
                Err(AppError::NotFound("Book file is missing".into()))
            }
        });
        if let Err(error) = available {
            let warning = format!("File: {error}");
            report.errors.push(format!("{relpath}: {error}"));
            ops.push(ScanOp::WarnMissing {
                book_id: rec.book_id,
                warning,
            });
        }
    }

    for entry in std::fs::read_dir(storage_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !safe_filename(&name) {
            continue;
        }

        let existing = registered.get(&name);
        if existing.is_some_and(|b| b.deleted_at.is_some()) {
            continue;
        }

        let path = match file_ops::checked_path(storage_dir, Path::new(&name)) {
            Ok(p) => p,
            Err(error) => {
                report.errors.push(format!("{name}: {error}"));
                continue;
            }
        };

        let fs_meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(error) => {
                report.errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        let cur_size = fs_meta.len() as i64;
        let cur_mtime = file_mtime_ns(&fs_meta);

        if let Some(book) = existing {
            if !deep
                && book.file_mtime > 0
                && book.file_mtime == cur_mtime
                && book.size == cur_size
                && !book.metadata_error.starts_with("File:")
            {
                report.skipped += 1;
                continue;
            }
        }

        let (hash, size) = match metadata::hash_file(&path) {
            Ok(v) => v,
            Err(error) => {
                report.errors.push(format!("{name}: {error}"));
                continue;
            }
        };

        if let Some(book) = existing {
            if book.content_hash == hash && !book.metadata_error.starts_with("File:") {
                if book.file_mtime != cur_mtime {
                    ops.push(ScanOp::BackfillMtime {
                        content_hash: hash,
                        mtime: cur_mtime,
                    });
                }
                report.skipped += 1;
                continue;
            }
            let meta = match metadata::inspect_with_hash(&path, &name, hash, size) {
                Ok(m) => m,
                Err(error) => {
                    report.errors.push(format!("{name}: {error}"));
                    continue;
                }
            };
            let mut cover_file = book.extracted_cover_file.clone();
            if let Some(ref bytes) = meta.cover_bytes {
                let candidate = format!("{}.{}", meta.hash, metadata::cover_ext(&meta.cover_mime));
                if write_cover_file(storage_dir, &candidate, bytes).is_ok() {
                    cover_file = candidate;
                }
            }
            ops.push(ScanOp::Refresh {
                book_id: book.book_id,
                old_hash: book.content_hash.clone(),
                filename: name,
                meta,
                cover_file,
                mtime: cur_mtime,
            });
            continue;
        }

        let meta = match metadata::inspect_with_hash(&path, &name, hash, size) {
            Ok(m) => m,
            Err(error) => {
                report.errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        let mut cover_file = String::new();
        if let Some(ref bytes) = meta.cover_bytes {
            let candidate = format!("{}.{}", meta.hash, metadata::cover_ext(&meta.cover_mime));
            if write_cover_file(storage_dir, &candidate, bytes).is_ok() {
                cover_file = candidate;
            }
        }
        ops.push(ScanOp::InsertPublic {
            filename: name,
            meta,
            cover_file,
            mtime: cur_mtime,
        });
    }

    if ops.is_empty() {
        return Ok(report);
    }

    let now = db::now_ms();
    db.write(|conn| {
        let tx = conn.transaction()?;
        let mut catalog_changed = false;
        for op in ops {
            match op {
                ScanOp::WarnMissing { book_id, warning } => {
                    tx.execute(
                        "UPDATE books SET metadata_error = ?1, updated_at = ?2 WHERE id = ?3",
                        params![warning, now, book_id],
                    )?;
                }
                ScanOp::BackfillMtime {
                    content_hash,
                    mtime,
                } => {
                    tx.execute(
                        "UPDATE book_blobs SET file_mtime = ?1 WHERE content_hash = ?2",
                        params![mtime, content_hash],
                    )?;
                }
                ScanOp::Refresh {
                    book_id,
                    old_hash,
                    filename,
                    meta,
                    cover_file,
                    mtime,
                } => {
                    let book_key = format!("book:{}:{}", meta.format, meta.hash);
                    tx.execute(
                        "INSERT INTO book_blobs(content_hash, format, blob_relpath, size, extracted_cover_file, extracted_cover_mime, file_mtime, created_at)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                         ON CONFLICT(content_hash) DO UPDATE SET
                           file_mtime = excluded.file_mtime,
                           extracted_cover_file = CASE WHEN excluded.extracted_cover_file <> '' THEN excluded.extracted_cover_file ELSE book_blobs.extracted_cover_file END,
                           extracted_cover_mime = CASE WHEN excluded.extracted_cover_file <> '' THEN excluded.extracted_cover_mime ELSE book_blobs.extracted_cover_mime END",
                        params![
                            meta.hash,
                            meta.format,
                            filename,
                            meta.size as i64,
                            cover_file,
                            meta.cover_mime,
                            mtime,
                            now,
                        ],
                    )?;
                    let dup: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM books WHERE owner_id = ?1 AND content_hash = ?2 AND id <> ?3)",
                        params![SYSTEM_PUBLIC_USER_ID, meta.hash, book_id],
                        |r| r.get(0),
                    )?;
                    if dup {
                        report.duplicates.push(filename);
                        continue;
                    }
                    tx.execute(
                        "UPDATE books SET book_key=?1, content_hash=?2, title=?3, author=?4, description=?5, page_count=?6, metadata_error=?7, updated_at=?8 WHERE id=?9",
                        params![
                            book_key,
                            meta.hash,
                            meta.title,
                            meta.author,
                            meta.description,
                            meta.page_count,
                            meta.warning,
                            now,
                            book_id,
                        ],
                    )?;
                    if old_hash != meta.hash {
                        let _ = gc_blob_if_unreferenced(&tx, storage_dir, &old_hash);
                    }
                    report.refreshed += 1;
                    catalog_changed = true;
                }
                ScanOp::InsertPublic {
                    filename,
                    meta,
                    cover_file,
                    mtime,
                } => {
                    let dup: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM books WHERE owner_id = ?1 AND content_hash = ?2)",
                        params![SYSTEM_PUBLIC_USER_ID, meta.hash],
                        |r| r.get(0),
                    )?;
                    if dup {
                        report.duplicates.push(filename);
                        continue;
                    }
                    tx.execute(
                        "INSERT OR IGNORE INTO book_blobs(content_hash, format, blob_relpath, size, extracted_cover_file, extracted_cover_mime, file_mtime, created_at)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            meta.hash,
                            meta.format,
                            filename,
                            meta.size as i64,
                            cover_file,
                            meta.cover_mime,
                            mtime,
                            now,
                        ],
                    )?;
                    let public_id = db::generate_public_book_id()?;
                    let book_key = format!("book:{}:{}", meta.format, meta.hash);
                    tx.execute(
                        "INSERT INTO books(public_id, book_key, content_hash, owner_id, visibility, filename, title, author, description, page_count, metadata_error, uploaded_at, updated_at)
                         VALUES(?1, ?2, ?3, ?4, 'public', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                        params![
                            public_id,
                            book_key,
                            meta.hash,
                            SYSTEM_PUBLIC_USER_ID,
                            filename,
                            meta.title,
                            meta.author,
                            meta.description,
                            meta.page_count,
                            meta.warning,
                            now,
                            now,
                        ],
                    )?;
                    let row_id = tx.last_insert_rowid();
                    let default_pub = db::default_public_library_id(&tx)?;
                    tx.execute(
                        "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at) VALUES(?1, ?2, ?3)",
                        params![default_pub, row_id, now],
                    )?;
                    report.imported += 1;
                    catalog_changed = true;
                }
            }
        }
        if catalog_changed {
            db::bump_public_catalog_seq(&tx)?;
        }
        tx.commit()?;
        Ok(())
    })?;

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filenames_reject_paths_and_accept_formats() {
        for name in ["book.txt", "note.MD", "story.markdown", "a.epub", "b.pdf"] {
            assert!(safe_filename(name), "{name} should be allowed");
        }
        for name in [
            "",
            ".hidden.txt",
            "../a.txt",
            "dir/a.txt",
            "a.exe",
            "a\\b.txt",
        ] {
            assert!(!safe_filename(name), "{name} should be rejected");
        }
    }

    #[test]
    fn scanned_books_are_system_public_and_fast_scan_skips_unchanged() {
        let dir = std::env::temp_dir().join(format!(
            "omnivault-oblp-scan-{}-{}",
            std::process::id(),
            db::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notes.md"), b"# Title\nbody").unwrap();

        let vdb = initialize(&dir).unwrap();
        {
            let conn = vdb.read().unwrap();
            let books = list_state_for_tests(&conn, false).unwrap();
            assert_eq!(books.len(), 1);
            assert_eq!(books[0].owner_id, SYSTEM_PUBLIC_USER_ID);
            assert_eq!(books[0].visibility, "public");
            assert!(books[0].id.starts_with("bk_"));
        }

        let fast = scan_with_mode(&vdb, &dir, false).unwrap();
        assert_eq!(fast.imported, 0);
        assert_eq!(fast.skipped, 1);

        let deep = scan_with_mode(&vdb, &dir, true).unwrap();
        assert_eq!(deep.imported, 0);
        assert_eq!(deep.skipped, 1);

        drop(vdb);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

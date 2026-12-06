use crate::{auth::Principal, error::AppError, file_ops};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};
use std::{
    collections::{BTreeSet, HashSet},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub const DB_FILENAME: &str = ".vault-v2.sqlite";
pub const LOCK_FILENAME: &str = ".vault-v2.lock";
pub const PRE_MIGRATION_BACKUP_FILENAME: &str = ".vault-v2.sqlite.pre-oblp.bak";

pub const SYSTEM_PUBLIC_USER_ID: &str = "system_public";
pub const LOCAL_OWNER_USER_ID: &str = "local_owner";
pub const PUBLIC_GUEST_USER_ID: &str = "public_guest";

pub const DEFAULT_PUBLIC_LIBRARY_ID: &str = "lib_public";
pub const DEFAULT_PRIVATE_LIBRARY_ID: &str = "lib_private";
pub const DEFAULT_LIBRARY_MAX_BOOKS: i64 = 100;
pub const DEFAULT_LIBRARY_MAX_BYTES: i64 = 200 * 1024 * 1024; // 200 MiB

/// SQLite WAL database wrapper separating short serialized writes from concurrent read connections.
#[derive(Debug)]
pub struct VaultDb {
    db_path: PathBuf,
    writer: Mutex<Connection>,
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, AppError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |r| r.get(0),
    )?;
    Ok(exists)
}

pub fn generate_public_book_id() -> Result<String, AppError> {
    let mut raw = [0u8; 12];
    getrandom::fill(&mut raw).map_err(|e| AppError::Internal(format!("OS CSPRNG failed: {e}")))?;
    let mut out = String::with_capacity(3 + 24);
    out.push_str("bk_");
    for b in raw {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

pub fn generate_library_id() -> Result<String, AppError> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|e| AppError::Internal(format!("OS CSPRNG failed: {e}")))?;
    let mut out = String::with_capacity(4 + 16);
    out.push_str("lib_");
    for b in raw {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn create_oblp_schema(conn: &Connection) -> Result<(), AppError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL DEFAULT '',
            name TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'reader',
            last_seen_at INTEGER NOT NULL DEFAULT 0
        );

        INSERT OR IGNORE INTO users (id, email, name, role, last_seen_at)
        VALUES ('system_public', '', 'Public Library', 'admin', 0);
        INSERT OR IGNORE INTO users (id, email, name, role, last_seen_at)
        VALUES ('local_owner', '', 'Library Owner', 'admin', 0);
        INSERT OR IGNORE INTO users (id, email, name, role, last_seen_at)
        VALUES ('public_guest', '', 'Public Guest', 'guest', 0);

        CREATE TABLE IF NOT EXISTS device_sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL DEFAULT 'local_owner',
            device_name TEXT NOT NULL,
            platform TEXT NOT NULL,
            scope TEXT NOT NULL DEFAULT 'legacy',
            library_ids_json TEXT NOT NULL DEFAULT '[]',
            token_hash TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            revoked_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS libraries (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
            sort_order INTEGER NOT NULL DEFAULT 0,
            allow_client_upload INTEGER NOT NULL DEFAULT 0,
            max_books INTEGER NOT NULL DEFAULT 100,
            max_bytes INTEGER NOT NULL DEFAULT 209715200,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS library_books (
            library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
            book_id INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
            added_at INTEGER NOT NULL,
            added_by TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (library_id, book_id)
        );

        CREATE TABLE IF NOT EXISTS library_grants (
            library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('reader', 'contributor', 'manager')),
            granted_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            PRIMARY KEY (library_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS library_email_grants (
            library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
            email_lower TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('reader', 'contributor', 'manager')),
            granted_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            PRIMARY KEY (library_id, email_lower)
        );

        CREATE TABLE IF NOT EXISTS book_blobs (
            content_hash TEXT PRIMARY KEY,
            format TEXT NOT NULL,
            blob_relpath TEXT NOT NULL,
            size INTEGER NOT NULL,
            extracted_cover_file TEXT NOT NULL DEFAULT '',
            extracted_cover_mime TEXT NOT NULL DEFAULT '',
            file_mtime INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS books (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            public_id TEXT NOT NULL UNIQUE,
            book_key TEXT NOT NULL,
            content_hash TEXT NOT NULL REFERENCES book_blobs(content_hash),
            owner_id TEXT NOT NULL,
            visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
            filename TEXT NOT NULL,
            title TEXT NOT NULL,
            author TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            page_count INTEGER,
            tags_json TEXT NOT NULL DEFAULT '[]',
            metadata_error TEXT NOT NULL DEFAULT '',
            custom_cover_file TEXT NOT NULL DEFAULT '',
            custom_cover_mime TEXT NOT NULL DEFAULT '',
            uploaded_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            deleted_at INTEGER,
            UNIQUE(owner_id, content_hash)
        );

        CREATE TABLE IF NOT EXISTS catalog_clock (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            public_catalog_seq INTEGER NOT NULL DEFAULT 0
        );
        INSERT OR IGNORE INTO catalog_clock (id, public_catalog_seq) VALUES (1, 0);

        CREATE TABLE IF NOT EXISTS sync_clock (
            user_id TEXT PRIMARY KEY,
            current_seq INTEGER NOT NULL DEFAULT 0,
            user_catalog_seq INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS sync_collections (
            user_id TEXT NOT NULL,
            id TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            sort_order INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL,
            deleted_at INTEGER,
            seq INTEGER NOT NULL,
            PRIMARY KEY (user_id, id)
        );

        CREATE TABLE IF NOT EXISTS sync_book_states (
            user_id TEXT NOT NULL,
            book_key TEXT NOT NULL,
            reading_status TEXT NOT NULL DEFAULT 'unread',
            collection_ids_json TEXT NOT NULL DEFAULT '[]',
            updated_at INTEGER NOT NULL,
            seq INTEGER NOT NULL,
            PRIMARY KEY (user_id, book_key)
        );

        CREATE TABLE IF NOT EXISTS sync_progress (
            user_id TEXT NOT NULL,
            book_key TEXT NOT NULL,
            locator_json TEXT NOT NULL,
            percentage REAL NOT NULL,
            device_id TEXT NOT NULL,
            device_name TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            seq INTEGER NOT NULL,
            PRIMARY KEY (user_id, book_key)
        );

        CREATE TABLE IF NOT EXISTS sync_annotations (
            user_id TEXT NOT NULL,
            id TEXT NOT NULL,
            book_key TEXT NOT NULL,
            kind TEXT NOT NULL,
            color TEXT,
            quote TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            locator_json TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            deleted_at INTEGER,
            seq INTEGER NOT NULL,
            PRIMARY KEY (user_id, id)
        );

        CREATE TABLE IF NOT EXISTS sync_reading_sessions (
            user_id TEXT NOT NULL,
            id TEXT NOT NULL,
            book_key TEXT NOT NULL,
            date_key TEXT NOT NULL,
            duration_sec INTEGER NOT NULL,
            started_at INTEGER NOT NULL,
            ended_at INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            PRIMARY KEY (user_id, id)
        );

        CREATE TABLE IF NOT EXISTS sync_preferences (
            user_id TEXT PRIMARY KEY,
            preferences_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            seq INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS file_operations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            destination TEXT NOT NULL,
            kind TEXT NOT NULL,
            content_hash TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_books_vis_owner ON books (deleted_at, visibility, owner_id, updated_at DESC, id DESC);
        CREATE INDEX IF NOT EXISTS idx_books_key ON books (book_key);
        CREATE INDEX IF NOT EXISTS idx_books_hash ON books (content_hash);
        CREATE INDEX IF NOT EXISTS idx_books_public_id ON books (public_id);
        CREATE INDEX IF NOT EXISTS idx_library_books_book ON library_books (book_id, library_id);
        CREATE INDEX IF NOT EXISTS idx_library_grants_user ON library_grants (user_id, library_id);
        CREATE INDEX IF NOT EXISTS idx_library_email_grants_email ON library_email_grants (email_lower, library_id);
        CREATE INDEX IF NOT EXISTS idx_sync_collections_user_seq ON sync_collections (user_id, seq);
        CREATE INDEX IF NOT EXISTS idx_sync_book_states_user_seq ON sync_book_states (user_id, seq);
        CREATE INDEX IF NOT EXISTS idx_sync_progress_user_seq ON sync_progress (user_id, seq);
        CREATE INDEX IF NOT EXISTS idx_sync_annotations_user_seq ON sync_annotations (user_id, seq);
        CREATE INDEX IF NOT EXISTS idx_sync_annotations_user_book ON sync_annotations (user_id, book_key);
        CREATE INDEX IF NOT EXISTS idx_sync_sessions_user_seq ON sync_reading_sessions (user_id, seq);
        ",
    )?;
    Ok(())
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, AppError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|c| c == column))
}

/// Migrate a legacy single-user `.vault-v2.sqlite` database into the hybrid multi-user OBLP v1 schema.
/// Always creates a cold backup `.vault-v2.sqlite.pre-oblp.bak` before touching any table.
fn migrate_legacy_v2_to_oblp(
    conn: &mut Connection,
    storage_dir: &Path,
    db_path: &Path,
) -> Result<(), AppError> {
    // Checkpoint WAL so the main SQLite file is completely self-contained before cold copy.
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;

    let backup_path =
        file_ops::checked_path(storage_dir, Path::new(PRE_MIGRATION_BACKUP_FILENAME))?;
    if !backup_path.exists() {
        std::fs::copy(db_path, &backup_path)?;
        let f = std::fs::File::open(&backup_path)?;
        let _ = f.sync_all();
        tracing::info!(
            "Created pre-migration cold backup: {}",
            backup_path.display()
        );
    }

    let legacy_has_file_mtime = has_column(conn, "books", "file_mtime")?;
    let legacy_has_catalog_seq =
        table_exists(conn, "sync_clock")? && has_column(conn, "sync_clock", "catalog_seq")?;

    let tx = conn.transaction()?;

    // Rename legacy tables to temporary migration names.
    for tbl in [
        "device_sessions",
        "books",
        "sync_clock",
        "sync_collections",
        "sync_book_states",
        "sync_progress",
        "sync_annotations",
        "sync_reading_sessions",
        "sync_preferences",
    ] {
        if table_exists(&tx, tbl)? {
            tx.execute_batch(&format!("ALTER TABLE {tbl} RENAME TO _legacy_{tbl};"))?;
        }
    }

    create_oblp_schema(&tx)?;

    if table_exists(&tx, "_legacy_device_sessions")? {
        tx.execute(
            "INSERT INTO device_sessions(id, user_id, device_name, platform, token_hash, created_at, last_seen_at, revoked_at)
             SELECT id, ?1, device_name, platform, token_hash, created_at, last_seen_at, revoked_at
             FROM _legacy_device_sessions",
            [LOCAL_OWNER_USER_ID],
        )?;
    }

    if table_exists(&tx, "_legacy_books")? {
        let mtime_expr = if legacy_has_file_mtime {
            "COALESCE(file_mtime, 0)"
        } else {
            "0"
        };
        tx.execute(
            &format!(
                "INSERT OR IGNORE INTO book_blobs(content_hash, format, blob_relpath, size, extracted_cover_file, extracted_cover_mime, file_mtime, created_at)
                 SELECT content_hash, format,
                        CASE WHEN deleted_at IS NOT NULL AND trash_path IS NOT NULL AND trash_path <> '' THEN trash_path ELSE filename END,
                        size, COALESCE(cover_file, ''), COALESCE(cover_mime, ''), {mtime_expr}, uploaded_at
                 FROM _legacy_books"
            ),
            [],
        )?;

        tx.execute(
            "INSERT INTO books(id, public_id, book_key, content_hash, owner_id, visibility, filename, title, author, description, page_count, tags_json, metadata_error, custom_cover_file, custom_cover_mime, uploaded_at, updated_at, deleted_at)
             SELECT id, 'bk_leg_' || id, book_key, content_hash, ?1, 'private', filename, title, author, description, page_count, tags_json, metadata_error, '', '', uploaded_at, updated_at, deleted_at
             FROM _legacy_books",
            [LOCAL_OWNER_USER_ID],
        )?;
    }

    if table_exists(&tx, "_legacy_sync_clock")? {
        let cat_expr = if legacy_has_catalog_seq {
            "COALESCE(catalog_seq, 0)"
        } else {
            "0"
        };
        tx.execute(
            &format!(
                "INSERT OR REPLACE INTO sync_clock(user_id, current_seq, user_catalog_seq)
                 SELECT ?1, COALESCE(current_seq, 0), {cat_expr} FROM _legacy_sync_clock WHERE id = 1"
            ),
            [LOCAL_OWNER_USER_ID],
        )?;
    }

    if table_exists(&tx, "_legacy_sync_collections")? {
        tx.execute(
            "INSERT INTO sync_collections(user_id, id, name, description, sort_order, updated_at, deleted_at, seq)
             SELECT ?1, id, name, description, sort_order, updated_at, deleted_at, seq FROM _legacy_sync_collections",
            [LOCAL_OWNER_USER_ID],
        )?;
    }
    if table_exists(&tx, "_legacy_sync_book_states")? {
        tx.execute(
            "INSERT INTO sync_book_states(user_id, book_key, reading_status, collection_ids_json, updated_at, seq)
             SELECT ?1, book_key, reading_status, collection_ids_json, updated_at, seq FROM _legacy_sync_book_states",
            [LOCAL_OWNER_USER_ID],
        )?;
    }
    if table_exists(&tx, "_legacy_sync_progress")? {
        tx.execute(
            "INSERT INTO sync_progress(user_id, book_key, locator_json, percentage, device_id, device_name, updated_at, seq)
             SELECT ?1, book_key, locator_json, percentage, device_id, device_name, updated_at, seq FROM _legacy_sync_progress",
            [LOCAL_OWNER_USER_ID],
        )?;
    }
    if table_exists(&tx, "_legacy_sync_annotations")? {
        tx.execute(
            "INSERT INTO sync_annotations(user_id, id, book_key, kind, color, quote, note, locator_json, created_at, updated_at, deleted_at, seq)
             SELECT ?1, id, book_key, kind, color, quote, note, locator_json, created_at, updated_at, deleted_at, seq FROM _legacy_sync_annotations",
            [LOCAL_OWNER_USER_ID],
        )?;
    }
    if table_exists(&tx, "_legacy_sync_reading_sessions")? {
        tx.execute(
            "INSERT INTO sync_reading_sessions(user_id, id, book_key, date_key, duration_sec, started_at, ended_at, device_id, seq)
             SELECT ?1, id, book_key, date_key, duration_sec, started_at, ended_at, device_id, seq FROM _legacy_sync_reading_sessions",
            [LOCAL_OWNER_USER_ID],
        )?;
    }
    if table_exists(&tx, "_legacy_sync_preferences")? {
        tx.execute(
            "INSERT INTO sync_preferences(user_id, preferences_json, updated_at, seq)
             SELECT ?1, preferences_json, updated_at, seq FROM _legacy_sync_preferences WHERE id = 1",
            [LOCAL_OWNER_USER_ID],
        )?;
    }

    for tbl in [
        "_legacy_device_sessions",
        "_legacy_books",
        "_legacy_sync_clock",
        "_legacy_sync_collections",
        "_legacy_sync_book_states",
        "_legacy_sync_progress",
        "_legacy_sync_annotations",
        "_legacy_sync_reading_sessions",
        "_legacy_sync_preferences",
    ] {
        tx.execute_batch(&format!("DROP TABLE IF EXISTS {tbl};"))?;
    }

    tx.commit()?;
    tracing::info!(
        "Successfully migrated legacy single-user database to OBLP v1 multi-user schema"
    );
    Ok(())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, AppError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|c| c == column))
}

fn ensure_v13_incremental_migrations(conn: &Connection) -> Result<(), AppError> {
    if table_exists(conn, "device_sessions")?
        && !table_has_column(conn, "device_sessions", "scope")?
    {
        conn.execute(
            "ALTER TABLE device_sessions ADD COLUMN scope TEXT NOT NULL DEFAULT 'legacy'",
            [],
        )?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO users (id, email, name, role, last_seen_at)
         VALUES ('public_guest', '', 'Public Guest', 'guest', 0)",
        [],
    )?;
    Ok(())
}

fn ensure_v14_incremental_migrations(conn: &mut Connection) -> Result<(), AppError> {
    if table_exists(conn, "device_sessions")?
        && !table_has_column(conn, "device_sessions", "library_ids_json")?
    {
        conn.execute(
            "ALTER TABLE device_sessions ADD COLUMN library_ids_json TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }

    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS libraries (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')),
            sort_order INTEGER NOT NULL DEFAULT 0,
            allow_client_upload INTEGER NOT NULL DEFAULT 0,
            max_books INTEGER NOT NULL DEFAULT 100,
            max_bytes INTEGER NOT NULL DEFAULT 209715200,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS library_books (
            library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
            book_id INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
            added_at INTEGER NOT NULL,
            added_by TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (library_id, book_id)
        );

        CREATE TABLE IF NOT EXISTS library_grants (
            library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('reader', 'contributor', 'manager')),
            granted_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            PRIMARY KEY (library_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS library_email_grants (
            library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
            email_lower TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('reader', 'contributor', 'manager')),
            granted_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            PRIMARY KEY (library_id, email_lower)
        );

        CREATE INDEX IF NOT EXISTS idx_library_books_book ON library_books (book_id, library_id);
        CREATE INDEX IF NOT EXISTS idx_library_grants_user ON library_grants (user_id, library_id);
        CREATE INDEX IF NOT EXISTS idx_library_email_grants_email ON library_email_grants (email_lower, library_id);
        ",
    )?;

    if !table_has_column(conn, "libraries", "allow_client_upload")? {
        conn.execute(
            "ALTER TABLE libraries ADD COLUMN allow_client_upload INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !table_has_column(conn, "libraries", "max_books")? {
        conn.execute(
            "ALTER TABLE libraries ADD COLUMN max_books INTEGER NOT NULL DEFAULT 100",
            [],
        )?;
    }
    if !table_has_column(conn, "libraries", "max_bytes")? {
        conn.execute(
            "ALTER TABLE libraries ADD COLUMN max_bytes INTEGER NOT NULL DEFAULT 209715200",
            [],
        )?;
    }
    if !table_has_column(conn, "library_books", "added_by")? {
        conn.execute(
            "ALTER TABLE library_books ADD COLUMN added_by TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }

    let grants_ddl: String = conn
        .query_row(
            "SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'library_grants'",
            [],
            |r| r.get(0),
        )
        .unwrap_or_default();
    if !grants_ddl.is_empty() && !grants_ddl.contains("'contributor'") {
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        let rebuild = (|| -> Result<(), AppError> {
            let rtx = conn.transaction()?;
            rtx.execute_batch(
                "
                CREATE TABLE library_grants_new (
                    library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('reader', 'contributor', 'manager')),
                    granted_by TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (library_id, user_id)
                );
                INSERT INTO library_grants_new(library_id, user_id, role, granted_by, created_at)
                SELECT library_id, user_id, role, granted_by, created_at FROM library_grants;
                DROP TABLE library_grants;
                ALTER TABLE library_grants_new RENAME TO library_grants;
                CREATE INDEX IF NOT EXISTS idx_library_grants_user ON library_grants (user_id, library_id);

                CREATE TABLE library_email_grants_new (
                    library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
                    email_lower TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('reader', 'contributor', 'manager')),
                    granted_by TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (library_id, email_lower)
                );
                INSERT INTO library_email_grants_new(library_id, email_lower, role, granted_by, created_at)
                SELECT library_id, email_lower, role, granted_by, created_at FROM library_email_grants;
                DROP TABLE library_email_grants;
                ALTER TABLE library_email_grants_new RENAME TO library_email_grants;
                CREATE INDEX IF NOT EXISTS idx_library_email_grants_email ON library_email_grants (email_lower, library_id);
                ",
            )?;
            rtx.commit()?;
            Ok(())
        })();
        let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
        rebuild?;
    }

    let now = now_ms();
    let tx = conn.transaction()?;

    let lib_count: i64 = tx.query_row("SELECT COUNT(*) FROM libraries", [], |r| r.get(0))?;
    if lib_count == 0 {
        tx.execute(
            "INSERT INTO libraries(id, slug, name, description, visibility, sort_order, created_at, updated_at)
             VALUES(?1, 'public', '公开书库', '默认公开书库，所有读者与访客均可浏览', 'public', 0, ?2, ?2)",
            params![DEFAULT_PUBLIC_LIBRARY_ID, now],
        )?;
    }

    // Link orphan public books into the first public library (creating default if needed).
    let orphan_public: i64 = tx.query_row(
        "SELECT COUNT(*) FROM books b
         WHERE b.deleted_at IS NULL AND b.visibility = 'public'
           AND NOT EXISTS (SELECT 1 FROM library_books lb WHERE lb.book_id = b.id)",
        [],
        |r| r.get(0),
    )?;
    if orphan_public > 0 {
        let target_pub: String = match tx
            .query_row(
                "SELECT id FROM libraries WHERE visibility = 'public' ORDER BY sort_order ASC, created_at ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
        {
            Some(id) => id,
            None => {
                tx.execute(
                    "INSERT OR IGNORE INTO libraries(id, slug, name, description, visibility, sort_order, created_at, updated_at)
                     VALUES(?1, 'public', '公开书库', '默认公开书库', 'public', 0, ?2, ?2)",
                    params![DEFAULT_PUBLIC_LIBRARY_ID, now],
                )?;
                DEFAULT_PUBLIC_LIBRARY_ID.to_owned()
            }
        };
        tx.execute(
            "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at)
             SELECT ?1, b.id, ?2 FROM books b
             WHERE b.deleted_at IS NULL AND b.visibility = 'public'
               AND NOT EXISTS (SELECT 1 FROM library_books lb WHERE lb.book_id = b.id)",
            params![target_pub, now],
        )?;
    }

    // Link orphan private books into a default private library so nothing is lost on upgrade.
    let orphan_private: i64 = tx.query_row(
        "SELECT COUNT(*) FROM books b
         WHERE b.deleted_at IS NULL AND b.visibility = 'private'
           AND NOT EXISTS (SELECT 1 FROM library_books lb WHERE lb.book_id = b.id)",
        [],
        |r| r.get(0),
    )?;
    if orphan_private > 0 {
        let target_priv: String = match tx
            .query_row(
                "SELECT id FROM libraries WHERE visibility = 'private' ORDER BY sort_order ASC, created_at ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
        {
            Some(id) => id,
            None => {
                tx.execute(
                    "INSERT OR IGNORE INTO libraries(id, slug, name, description, visibility, sort_order, created_at, updated_at)
                     VALUES(?1, 'private', '私有书库', '需要管理员授权后方可访问的私有书库', 'private', 10, ?2, ?2)",
                    params![DEFAULT_PRIVATE_LIBRARY_ID, now],
                )?;
                DEFAULT_PRIVATE_LIBRARY_ID.to_owned()
            }
        };
        tx.execute(
            "INSERT OR IGNORE INTO library_books(library_id, book_id, added_at)
             SELECT ?1, b.id, ?2 FROM books b
             WHERE b.deleted_at IS NULL AND b.visibility = 'private'
               AND NOT EXISTS (SELECT 1 FROM library_books lb WHERE lb.book_id = b.id)",
            params![target_priv, now],
        )?;
    }

    tx.commit()?;
    Ok(())
}

/// Incremental v1.5 migrations: multi-storage backend registry, per-blob/cover location columns,
/// per-library optional storage binding, cross-storage transfer jobs, and pending S3 delete queue.
fn ensure_v15_incremental_migrations(conn: &mut Connection) -> Result<(), AppError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS storage_backends (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('local', 's3')),
            endpoint TEXT NOT NULL DEFAULT '',
            region TEXT NOT NULL DEFAULT 'auto',
            bucket TEXT NOT NULL DEFAULT '',
            key_prefix TEXT NOT NULL DEFAULT '',
            force_path_style INTEGER NOT NULL DEFAULT 1,
            delivery_mode TEXT NOT NULL DEFAULT 'presign_redirect' CHECK(delivery_mode IN ('presign_redirect', 'proxy_stream')),
            presign_ttl_secs INTEGER NOT NULL DEFAULT 120,
            public_download_host TEXT NOT NULL DEFAULT '',
            access_key_id_enc TEXT NOT NULL DEFAULT '',
            secret_access_key_enc TEXT NOT NULL DEFAULT '',
            access_key_hint TEXT NOT NULL DEFAULT '',
            is_default INTEGER NOT NULL DEFAULT 0,
            is_backup_target INTEGER NOT NULL DEFAULT 0,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_blob_deletes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            backend_id TEXT NOT NULL,
            remote_key TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS storage_transfer_jobs (
            id TEXT PRIMARY KEY,
            source_backend_id TEXT NOT NULL,
            target_backend_id TEXT NOT NULL,
            library_id TEXT NOT NULL DEFAULT '',
            keep_source INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'running',
            total_blobs INTEGER NOT NULL DEFAULT 0,
            completed_blobs INTEGER NOT NULL DEFAULT 0,
            failed_blobs INTEGER NOT NULL DEFAULT 0,
            transferred_bytes INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            finished_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS server_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            updated_by TEXT NOT NULL DEFAULT ''
        );
        ",
    )?;

    if !has_column(conn, "book_blobs", "storage_backend_id")? {
        conn.execute_batch(
            "ALTER TABLE book_blobs ADD COLUMN storage_backend_id TEXT NOT NULL DEFAULT 'local';",
        )?;
    }
    if !has_column(conn, "book_blobs", "remote_key")? {
        conn.execute_batch(
            "ALTER TABLE book_blobs ADD COLUMN remote_key TEXT NOT NULL DEFAULT '';",
        )?;
    }
    if !has_column(conn, "book_blobs", "cover_backend_id")? {
        conn.execute_batch(
            "ALTER TABLE book_blobs ADD COLUMN cover_backend_id TEXT NOT NULL DEFAULT 'local';",
        )?;
    }
    if !has_column(conn, "book_blobs", "cover_remote_key")? {
        conn.execute_batch(
            "ALTER TABLE book_blobs ADD COLUMN cover_remote_key TEXT NOT NULL DEFAULT '';",
        )?;
    }
    if !has_column(conn, "books", "custom_cover_backend_id")? {
        conn.execute_batch(
            "ALTER TABLE books ADD COLUMN custom_cover_backend_id TEXT NOT NULL DEFAULT 'local';",
        )?;
    }
    if !has_column(conn, "books", "custom_cover_remote_key")? {
        conn.execute_batch(
            "ALTER TABLE books ADD COLUMN custom_cover_remote_key TEXT NOT NULL DEFAULT '';",
        )?;
    }
    if !has_column(conn, "libraries", "storage_backend_id")? {
        conn.execute_batch(
            "ALTER TABLE libraries ADD COLUMN storage_backend_id TEXT NOT NULL DEFAULT '';",
        )?;
    }

    conn.execute_batch(
        "
        CREATE INDEX IF NOT EXISTS idx_book_blobs_backend ON book_blobs (storage_backend_id);
        CREATE INDEX IF NOT EXISTS idx_transfer_jobs_created ON storage_transfer_jobs (created_at DESC);
        ",
    )?;

    let now = now_ms();
    let has_any_default: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM storage_backends WHERE is_default = 1)",
        [],
        |r| r.get(0),
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO storage_backends(
            id, name, kind, delivery_mode, is_default, is_backup_target, enabled, created_at, updated_at
         ) VALUES('local', 'Local Disk', 'local', 'proxy_stream', ?1, 0, 1, ?2, ?2)",
        params![if has_any_default { 0 } else { 1 }, now],
    )?;

    // Mark any transfer jobs left 'running' from an abrupt crash/restart as failed so admins can re-run cleanly.
    conn.execute(
        "UPDATE storage_transfer_jobs
         SET status = 'failed',
             last_error = CASE WHEN last_error = '' THEN 'Interrupted by server restart; start a new transfer to resume remaining blobs' ELSE last_error END,
             updated_at = ?1,
             finished_at = COALESCE(finished_at, ?1)
         WHERE status = 'running'",
        [now],
    )?;

    Ok(())
}

impl VaultDb {
    pub fn open(storage_dir: &Path) -> Result<Self, AppError> {
        let db_path = file_ops::checked_path(storage_dir, Path::new(DB_FILENAME))?;
        let mut conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;

        let has_books = table_exists(&conn, "books")?;
        let has_blobs = table_exists(&conn, "book_blobs")?;
        if has_books && !has_blobs {
            migrate_legacy_v2_to_oblp(&mut conn, storage_dir, &db_path)?;
        } else {
            create_oblp_schema(&conn)?;
        }
        ensure_v13_incremental_migrations(&conn)?;
        ensure_v14_incremental_migrations(&mut conn)?;
        ensure_v15_incremental_migrations(&mut conn)?;

        Ok(Self {
            db_path,
            writer: Mutex::new(conn),
        })
    }

    pub fn path(&self) -> &Path {
        &self.db_path
    }

    pub fn read(&self) -> Result<Connection, AppError> {
        let conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(conn)
    }

    pub fn write<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| AppError::Internal("Database writer mutex poisoned".into()))?;
        f(&mut guard)
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn ensure_user_clock(tx: &Transaction<'_>, user_id: &str) -> Result<(), AppError> {
    tx.execute(
        "INSERT OR IGNORE INTO sync_clock (user_id, current_seq, user_catalog_seq) VALUES (?1, 0, 0)",
        [user_id],
    )?;
    Ok(())
}

pub fn next_user_seq(tx: &Transaction<'_>, user_id: &str) -> Result<i64, AppError> {
    ensure_user_clock(tx, user_id)?;
    tx.execute(
        "UPDATE sync_clock SET current_seq = current_seq + 1 WHERE user_id = ?1",
        [user_id],
    )?;
    let seq: i64 = tx.query_row(
        "SELECT current_seq FROM sync_clock WHERE user_id = ?1",
        [user_id],
        |r| r.get(0),
    )?;
    Ok(seq)
}

pub fn current_user_seq(tx: &Transaction<'_>, user_id: &str) -> Result<i64, AppError> {
    let seq: i64 = tx
        .query_row(
            "SELECT current_seq FROM sync_clock WHERE user_id = ?1",
            [user_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    Ok(seq)
}

pub fn bump_public_catalog_seq(tx: &Transaction<'_>) -> Result<i64, AppError> {
    tx.execute(
        "UPDATE catalog_clock SET public_catalog_seq = public_catalog_seq + 1 WHERE id = 1",
        [],
    )?;
    let seq: i64 = tx.query_row(
        "SELECT public_catalog_seq FROM catalog_clock WHERE id = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(seq)
}

pub fn bump_user_catalog_seq(tx: &Transaction<'_>, user_id: &str) -> Result<i64, AppError> {
    ensure_user_clock(tx, user_id)?;
    tx.execute(
        "UPDATE sync_clock SET user_catalog_seq = user_catalog_seq + 1 WHERE user_id = ?1",
        [user_id],
    )?;
    let seq: i64 = tx.query_row(
        "SELECT user_catalog_seq FROM sync_clock WHERE user_id = ?1",
        [user_id],
        |r| r.get(0),
    )?;
    Ok(seq)
}

pub fn get_catalog_seqs(conn: &Connection, user_id: &str) -> Result<(i64, i64), AppError> {
    let public_seq: i64 = conn
        .query_row(
            "SELECT public_catalog_seq FROM catalog_clock WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let user_seq: i64 = conn
        .query_row(
            "SELECT user_catalog_seq FROM sync_clock WHERE user_id = ?1",
            [user_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    Ok((public_seq, user_seq))
}

pub fn format_catalog_version(public_seq: i64, user_seq: i64) -> String {
    format!("{public_seq}:{user_seq}")
}

pub fn upsert_user(
    conn: &Connection,
    id: &str,
    email: &str,
    name: &str,
    role: &str,
) -> Result<(), AppError> {
    upsert_user_with_verification(conn, id, email, name, role, true)
}

pub fn upsert_user_with_verification(
    conn: &Connection,
    id: &str,
    email: &str,
    name: &str,
    role: &str,
    email_verified: bool,
) -> Result<(), AppError> {
    let now = now_ms();
    let normalized_email = email.trim().to_ascii_lowercase();
    conn.execute(
        "INSERT INTO users(id, email, name, role, last_seen_at) VALUES(?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET email = excluded.email, name = excluded.name, role = excluded.role, last_seen_at = excluded.last_seen_at",
        params![id, normalized_email, name, role, now],
    )?;
    if email_verified {
        promote_email_grants_for_user(conn, id, &normalized_email)?;
    }
    Ok(())
}

/// Promotes any pending `library_email_grants` matching `email` into `library_grants` for `user_id`.
pub fn promote_email_grants_for_user(
    conn: &Connection,
    user_id: &str,
    email: &str,
) -> Result<(), AppError> {
    let email_lower = email.trim().to_ascii_lowercase();
    if email_lower.is_empty()
        || user_id.is_empty()
        || matches!(
            user_id,
            SYSTEM_PUBLIC_USER_ID | LOCAL_OWNER_USER_ID | PUBLIC_GUEST_USER_ID
        )
    {
        return Ok(());
    }
    let mut stmt = conn.prepare(
        "SELECT library_id, role, granted_by, created_at
         FROM library_email_grants
         WHERE email_lower = ?1",
    )?;
    let pending = stmt
        .query_map([&email_lower], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    for (library_id, role, granted_by, created_at) in pending {
        conn.execute(
            "INSERT INTO library_grants(library_id, user_id, role, granted_by, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(library_id, user_id) DO UPDATE SET
               role = CASE
                 WHEN library_grants.role = 'manager' OR excluded.role = 'manager' THEN 'manager'
                 WHEN library_grants.role = 'contributor' OR excluded.role = 'contributor' THEN 'contributor'
                 ELSE 'reader'
               END",
            params![library_id, user_id, role, granted_by, created_at],
        )?;
        conn.execute(
            "DELETE FROM library_email_grants WHERE library_id = ?1 AND email_lower = ?2",
            params![library_id, email_lower],
        )?;
    }
    Ok(())
}

/// Keeps `books.visibility` aligned with its many-to-many library memberships:
/// `'public'` if linked to at least one public library, otherwise `'private'`.
pub fn sync_book_visibility_from_libraries(
    tx: &Transaction<'_>,
    book_row_id: i64,
) -> Result<String, AppError> {
    let in_public: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM library_books lb
            INNER JOIN libraries l ON l.id = lb.library_id
            WHERE lb.book_id = ?1 AND l.visibility = 'public'
        )",
        [book_row_id],
        |r| r.get(0),
    )?;
    let vis = if in_public { "public" } else { "private" };
    tx.execute(
        "UPDATE books SET visibility = ?1 WHERE id = ?2",
        params![vis, book_row_id],
    )?;
    Ok(vis.to_owned())
}

pub fn recompute_all_visibilities_for_library(
    tx: &Transaction<'_>,
    library_id: &str,
) -> Result<(), AppError> {
    let book_ids: Vec<i64> = {
        let mut stmt = tx.prepare("SELECT book_id FROM library_books WHERE library_id = ?1")?;
        let rows = stmt
            .query_map([library_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    for bid in book_ids {
        let _ = sync_book_visibility_from_libraries(tx, bid)?;
    }
    bump_public_catalog_seq(tx)?;
    Ok(())
}

/// Computes the exact ordered list of library IDs `principal` is allowed to READ.
/// Enforces:
/// 1. `public_guest` sees strictly `visibility = 'public'` libraries.
/// 2. Vault admins (`admin:*`, `is_master`, `user_is_vault_admin`) and Solo `local_owner`
///    pairing sessions have base access to all libraries.
/// 3. Standard users see all `visibility = 'public'` libraries PLUS `visibility = 'private'`
///    libraries explicitly granted to their `user_id` (or matching `email`).
/// 4. If `principal.token_library_ids` is non-empty, intersects strictly with those IDs so
///    revoking a user's library grant immediately blocks previously minted scoped tokens.
pub fn accessible_library_ids(
    conn: &Connection,
    principal: &Principal,
) -> Result<Vec<String>, AppError> {
    let all_ordered: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT id, visibility FROM libraries ORDER BY sort_order ASC, created_at ASC, id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let mut allowed: HashSet<String> = HashSet::new();
    let is_guest = principal.user_id == PUBLIC_GUEST_USER_ID;
    let has_all_base = !is_guest
        && (principal.has_perm("admin:*")
            || principal.user_is_vault_admin
            || (principal.user_id == LOCAL_OWNER_USER_ID
                && principal.auth_mode == "pairing_token"));

    if has_all_base {
        for (id, _) in &all_ordered {
            allowed.insert(id.clone());
        }
    } else {
        for (id, vis) in &all_ordered {
            if vis == "public" {
                allowed.insert(id.clone());
            }
        }
        if !is_guest {
            let mut stmt =
                conn.prepare("SELECT library_id FROM library_grants WHERE user_id = ?1")?;
            for row in stmt.query_map([&principal.user_id], |r| r.get::<_, String>(0))? {
                allowed.insert(row?);
            }
            let email_lower = principal.email.trim().to_ascii_lowercase();
            if !email_lower.is_empty() {
                let mut estmt = conn.prepare(
                    "SELECT library_id FROM library_email_grants WHERE email_lower = ?1",
                )?;
                for row in estmt.query_map([&email_lower], |r| r.get::<_, String>(0))? {
                    allowed.insert(row?);
                }
            }
        }
    }

    if let Some(ref scoped) = principal.token_library_ids {
        if !scoped.is_empty() {
            let scoped_set: HashSet<&str> = scoped.iter().map(String::as_str).collect();
            allowed.retain(|id| scoped_set.contains(id.as_str()));
        }
    }

    Ok(all_ordered
        .into_iter()
        .filter_map(|(id, _)| allowed.contains(&id).then_some(id))
        .collect())
}

/// Computes library IDs `principal` is allowed to MANAGE (upload/assign/edit/remove books).
/// - Super Admins (`admin:*` or `is_master`) manage all libraries.
/// - Authorized Library Managers (`books:write_public`, e.g. Citadel `librarian`) manage ONLY
///   libraries where they hold a `manager` grant.
/// - Normal users / readers manage NO libraries.
pub fn manageable_library_ids(
    conn: &Connection,
    principal: &Principal,
) -> Result<Vec<String>, AppError> {
    if principal.has_perm("admin:*") {
        let mut stmt = conn
            .prepare("SELECT id FROM libraries ORDER BY sort_order ASC, created_at ASC, id ASC")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(rows);
    }
    if !principal.has_perm("books:write_public") {
        return Ok(Vec::new());
    }

    let mut allowed: BTreeSet<String> = BTreeSet::new();
    let mut stmt = conn
        .prepare("SELECT library_id FROM library_grants WHERE user_id = ?1 AND role = 'manager'")?;
    for row in stmt.query_map([&principal.user_id], |r| r.get::<_, String>(0))? {
        allowed.insert(row?);
    }
    let email_lower = principal.email.trim().to_ascii_lowercase();
    if !email_lower.is_empty() {
        let mut estmt = conn.prepare(
            "SELECT library_id FROM library_email_grants WHERE email_lower = ?1 AND role = 'manager'",
        )?;
        for row in estmt.query_map([&email_lower], |r| r.get::<_, String>(0))? {
            allowed.insert(row?);
        }
    }

    let mut ordered_stmt =
        conn.prepare("SELECT id FROM libraries ORDER BY sort_order ASC, created_at ASC, id ASC")?;
    let ordered = ordered_stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ordered
        .into_iter()
        .filter(|id| allowed.contains(id))
        .collect())
}

pub fn book_library_ids(conn: &Connection, book_row_id: i64) -> Result<Vec<String>, AppError> {
    let mut stmt = conn.prepare(
        "SELECT lb.library_id
         FROM library_books lb
         INNER JOIN libraries l ON l.id = lb.library_id
         WHERE lb.book_id = ?1
         ORDER BY l.sort_order ASC, l.created_at ASC, l.id ASC",
    )?;
    let rows = stmt
        .query_map([book_row_id], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Returns true when the caller's auth method is strictly forbidden from client-side book uploads
/// or edits (anonymous `public_guest`, read-only pairing secrets like `OMNI_CATALOG_TOKEN` /
/// legacy `OMNI_TOKEN`, or scoped `ov2_*` / `ov1_*` device tokens).
pub fn is_client_upload_token_blocked(principal: &Principal) -> bool {
    principal.user_id == PUBLIC_GUEST_USER_ID
        || principal.session_id.is_some()
        || principal.pairing_scope.is_some()
        || matches!(
            principal.auth_mode.as_str(),
            "pairing_token" | "public_catalog" | "none"
        )
}

/// Computes the exact ordered list of library IDs `principal` is allowed to UPLOAD books into from
/// the OmniReader client protocol (`/protocol/v1/books/upload`).
/// Enforces:
/// 1. Target library MUST have `allow_client_upload = 1`.
/// 2. Anonymous guests, pairing secrets, and scoped `ov2_*` / `ov1_*` tokens can NEVER upload.
/// 3. Caller MUST hold `admin:*` OR a `'manager'` or `'contributor'` grant on that library.
pub fn uploadable_library_ids(
    conn: &Connection,
    principal: &Principal,
) -> Result<Vec<String>, AppError> {
    if is_client_upload_token_blocked(principal) || !principal.has_perm("books:read") {
        return Ok(Vec::new());
    }

    let mut all_stmt = conn.prepare(
        "SELECT id FROM libraries WHERE allow_client_upload = 1 ORDER BY sort_order ASC, created_at ASC, id ASC",
    )?;
    let enabled_libs: Vec<String> = all_stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if enabled_libs.is_empty() {
        return Ok(Vec::new());
    }

    if principal.has_perm("admin:*") {
        return Ok(enabled_libs);
    }

    let mut granted: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT library_id FROM library_grants WHERE user_id = ?1 AND role IN ('manager', 'contributor')",
        )?;
        for row in stmt.query_map([&principal.user_id], |r| r.get::<_, String>(0))? {
            granted.insert(row?);
        }
    }
    let email_lower = principal.email.trim().to_ascii_lowercase();
    if !email_lower.is_empty() {
        let mut estmt = conn.prepare(
            "SELECT library_id FROM library_email_grants WHERE email_lower = ?1 AND role IN ('manager', 'contributor')",
        )?;
        for row in estmt.query_map([&email_lower], |r| r.get::<_, String>(0))? {
            granted.insert(row?);
        }
    }

    Ok(enabled_libs
        .into_iter()
        .filter(|id| granted.contains(id))
        .collect())
}

/// Returns `(book_count, used_bytes, max_books, max_bytes)` for a library.
pub fn library_quota_usage(
    conn: &Connection,
    library_id: &str,
) -> Result<Option<(i64, i64, i64, i64)>, AppError> {
    conn.query_row(
        "SELECT
            (SELECT COUNT(*) FROM library_books lb
             INNER JOIN books b ON b.id = lb.book_id
             WHERE lb.library_id = l.id AND b.deleted_at IS NULL) AS book_count,
            (SELECT COALESCE(SUM(bl.size), 0) FROM library_books lb
             INNER JOIN books b ON b.id = lb.book_id
             INNER JOIN book_blobs bl ON bl.content_hash = b.content_hash
             WHERE lb.library_id = l.id AND b.deleted_at IS NULL) AS used_bytes,
            l.max_books,
            l.max_bytes
         FROM libraries l
         WHERE l.id = ?1",
        [library_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .optional()
    .map_err(AppError::from)
}

#[derive(Debug, Clone)]
pub struct ClientBookWriteAccess {
    pub can_edit: bool,
    pub can_delete: bool,
    pub removable_library_ids: Vec<String>,
    pub all_library_ids: Vec<String>,
}

/// Resolves exact client-protocol edit/delete permissions for a book:
/// - Anonymous guests and scoped `ov2_*` / `ov1_*` tokens: never writable.
/// - Super Admins (`admin:*` / `user_is_vault_admin`): full edit & delete.
/// - Library `manager`: can edit/unlink books in their managed libraries (edit metadata only if all
///   linked libraries are managed or caller is owner, so unmanaged libraries aren't defaced).
/// - Library `contributor` (where `allow_client_upload = 1`): can remove ONLY books they uploaded
///   (`books.owner_id == user_id` or `library_books.added_by == user_id`) from that library, and edit
///   metadata ONLY when the book is not shared into libraries outside their writable scope.
pub fn resolve_client_book_write_access(
    conn: &Connection,
    principal: &Principal,
    book_row_id: i64,
    book_owner_id: &str,
) -> Result<ClientBookWriteAccess, AppError> {
    let mut rows_stmt = conn.prepare(
        "SELECT lb.library_id, l.allow_client_upload, lb.added_by
         FROM library_books lb
         INNER JOIN libraries l ON l.id = lb.library_id
         WHERE lb.book_id = ?1
         ORDER BY l.sort_order ASC, l.created_at ASC, l.id ASC",
    )?;
    let memberships: Vec<(String, i64, String)> = rows_stmt
        .query_map([book_row_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    let all_library_ids: Vec<String> = memberships.iter().map(|(id, _, _)| id.clone()).collect();

    if is_client_upload_token_blocked(principal) || !principal.has_perm("books:read") {
        return Ok(ClientBookWriteAccess {
            can_edit: false,
            can_delete: false,
            removable_library_ids: Vec::new(),
            all_library_ids,
        });
    }

    if principal.has_perm("admin:*") {
        return Ok(ClientBookWriteAccess {
            can_edit: true,
            can_delete: true,
            removable_library_ids: all_library_ids.clone(),
            all_library_ids,
        });
    }

    let mut role_by_lib = std::collections::HashMap::<String, String>::new();
    {
        let mut gstmt = conn.prepare(
            "SELECT library_id, role FROM library_grants WHERE user_id = ?1 AND role IN ('manager', 'contributor')",
        )?;
        for row in gstmt.query_map([&principal.user_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (lid, role) = row?;
            role_by_lib.insert(lid, role);
        }
    }
    let email_lower = principal.email.trim().to_ascii_lowercase();
    if !email_lower.is_empty() {
        let mut estmt = conn.prepare(
            "SELECT library_id, role FROM library_email_grants WHERE email_lower = ?1 AND role IN ('manager', 'contributor')",
        )?;
        for row in estmt.query_map([&email_lower], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (lid, role) = row?;
            role_by_lib
                .entry(lid)
                .and_modify(|cur| {
                    if role == "manager" {
                        *cur = "manager".to_owned();
                    }
                })
                .or_insert(role);
        }
    }

    let mut removable = Vec::new();
    for (lid, allow_upload, added_by) in &memberships {
        match role_by_lib.get(lid).map(String::as_str) {
            Some("manager") => {
                removable.push(lid.clone());
            }
            Some("contributor") => {
                if *allow_upload != 0
                    && (book_owner_id == principal.user_id || added_by == &principal.user_id)
                {
                    removable.push(lid.clone());
                }
            }
            _ => {}
        }
    }

    let can_delete = !removable.is_empty();
    let can_edit =
        can_delete && !all_library_ids.is_empty() && removable.len() == all_library_ids.len();

    Ok(ClientBookWriteAccess {
        can_edit,
        can_delete,
        removable_library_ids: removable,
        all_library_ids,
    })
}

pub fn default_public_library_id(conn: &Connection) -> Result<String, AppError> {
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM libraries WHERE visibility = 'public' ORDER BY sort_order ASC, created_at ASC LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM libraries ORDER BY sort_order ASC, created_at ASC LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    let now = now_ms();
    conn.execute(
        "INSERT OR IGNORE INTO libraries(id, slug, name, description, visibility, sort_order, created_at, updated_at)
         VALUES(?1, 'public', '公开书库', '默认公开书库', 'public', 0, ?2, ?2)",
        params![DEFAULT_PUBLIC_LIBRARY_ID, now],
    )?;
    Ok(DEFAULT_PUBLIC_LIBRARY_ID.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_legacy_v2_schema_with_cold_backup_and_preserves_data() {
        let dir = std::env::temp_dir().join(format!(
            "omnivault-oblp-mig-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join(DB_FILENAME);

        // Create a legacy single-user .vault-v2.sqlite database
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                PRAGMA journal_mode = WAL;
                CREATE TABLE device_sessions (
                    id TEXT PRIMARY KEY,
                    device_name TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at INTEGER NOT NULL,
                    last_seen_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE TABLE books (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    book_key TEXT NOT NULL,
                    content_hash TEXT NOT NULL UNIQUE,
                    format TEXT NOT NULL,
                    filename TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    author TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    page_count INTEGER,
                    size INTEGER NOT NULL,
                    cover_file TEXT NOT NULL DEFAULT '',
                    cover_mime TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    metadata_error TEXT NOT NULL DEFAULT '',
                    uploaded_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    deleted_at INTEGER,
                    trash_path TEXT
                );
                CREATE TABLE sync_clock (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    current_seq INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO sync_clock (id, current_seq) VALUES (1, 12);
                CREATE TABLE sync_collections (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
                    sort_order INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
                    deleted_at INTEGER, seq INTEGER NOT NULL
                );
                CREATE TABLE sync_book_states (
                    book_key TEXT PRIMARY KEY, reading_status TEXT NOT NULL DEFAULT 'unread',
                    collection_ids_json TEXT NOT NULL DEFAULT '[]', updated_at INTEGER NOT NULL, seq INTEGER NOT NULL
                );
                CREATE TABLE sync_progress (
                    book_key TEXT PRIMARY KEY, locator_json TEXT NOT NULL, percentage REAL NOT NULL,
                    device_id TEXT NOT NULL, device_name TEXT NOT NULL, updated_at INTEGER NOT NULL, seq INTEGER NOT NULL
                );
                CREATE TABLE sync_annotations (
                    id TEXT PRIMARY KEY, book_key TEXT NOT NULL, kind TEXT NOT NULL, color TEXT,
                    quote TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', locator_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER, seq INTEGER NOT NULL
                );
                CREATE TABLE sync_reading_sessions (
                    id TEXT PRIMARY KEY, book_key TEXT NOT NULL, date_key TEXT NOT NULL, duration_sec INTEGER NOT NULL,
                    started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL, device_id TEXT NOT NULL, seq INTEGER NOT NULL
                );
                CREATE TABLE sync_preferences (
                    id INTEGER PRIMARY KEY CHECK (id = 1), preferences_json TEXT NOT NULL,
                    updated_at INTEGER NOT NULL, seq INTEGER NOT NULL
                );
                CREATE TABLE file_operations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, destination TEXT NOT NULL,
                    kind TEXT NOT NULL, content_hash TEXT NOT NULL
                );

                INSERT INTO books(book_key, content_hash, format, filename, title, size, cover_file, cover_mime, uploaded_at, updated_at)
                VALUES ('book:txt:abc', 'abc', 'txt', 'legacy.txt', 'Legacy Book', 123, 'abc.jpg', 'image/jpeg', 1000, 1000);
                INSERT INTO sync_progress(book_key, locator_json, percentage, device_id, device_name, updated_at, seq)
                VALUES ('book:txt:abc', '{\"percentage\":0.5}', 0.5, 'd1', 'OldPC', 2000, 12);
                INSERT INTO device_sessions(id, device_name, platform, token_hash, created_at, last_seen_at)
                VALUES ('sess_legacy', 'OldPC', 'web', 'deadbeef', 1000, 2000);
                ",
            )
            .unwrap();
        }

        // Open with new VaultDb -> triggers cold backup + migration
        let vdb = VaultDb::open(&dir).unwrap();
        assert!(dir.join(PRE_MIGRATION_BACKUP_FILENAME).is_file());

        let conn = vdb.read().unwrap();
        let (pub_id, owner, vis, title): (String, String, String, String) = conn
            .query_row(
                "SELECT public_id, owner_id, visibility, title FROM books WHERE content_hash = 'abc'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(pub_id, "bk_leg_1");
        assert_eq!(owner, LOCAL_OWNER_USER_ID);
        assert_eq!(vis, "private");
        assert_eq!(title, "Legacy Book");

        let (blob_path, ext_cover): (String, String) = conn
            .query_row(
                "SELECT blob_relpath, extracted_cover_file FROM book_blobs WHERE content_hash = 'abc'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(blob_path, "legacy.txt");
        assert_eq!(ext_cover, "abc.jpg");

        let pct: f64 = conn
            .query_row(
                "SELECT percentage FROM sync_progress WHERE user_id = ?1 AND book_key = 'book:txt:abc'",
                [LOCAL_OWNER_USER_ID],
                |r| r.get(0),
            )
            .unwrap();
        assert!((pct - 0.5).abs() < 1e-9);

        let cur_seq: i64 = conn
            .query_row(
                "SELECT current_seq FROM sync_clock WHERE user_id = ?1",
                [LOCAL_OWNER_USER_ID],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cur_seq, 12);

        drop(conn);
        drop(vdb);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn adds_scope_column_to_existing_v12_device_sessions_table() {
        let dir = std::env::temp_dir().join(format!(
            "omnivault-v13-scope-mig-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join(DB_FILENAME);
        {
            let conn = Connection::open(&db_path).unwrap();
            create_oblp_schema(&conn).unwrap();
            // Recreate device_sessions without the new v1.3 `scope` column to simulate v1.2 DB
            conn.execute_batch(
                "
                DROP TABLE device_sessions;
                CREATE TABLE device_sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL DEFAULT 'local_owner',
                    device_name TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at INTEGER NOT NULL,
                    last_seen_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                INSERT INTO device_sessions(id, user_id, device_name, platform, token_hash, created_at, last_seen_at)
                VALUES ('sess_v12', 'local_owner', 'Phone', 'tauri-android', 'abc123', 1000, 1000);
                ",
            )
            .unwrap();
        }

        let vdb = VaultDb::open(&dir).unwrap();
        let conn = vdb.read().unwrap();
        let scope: String = conn
            .query_row(
                "SELECT scope FROM device_sessions WHERE id = 'sess_v12'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(scope, "legacy");
        let lib_json: String = conn
            .query_row(
                "SELECT library_ids_json FROM device_sessions WHERE id = 'sess_v12'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(lib_json, "[]");
        drop(conn);
        drop(vdb);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enforces_per_library_grants_email_promotion_and_token_intersection() {
        let dir = std::env::temp_dir().join(format!(
            "omnivault-v14-grants-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vdb = VaultDb::open(&dir).unwrap();

        let now = now_ms();
        vdb.write(|conn| {
            conn.execute(
                "INSERT INTO libraries(id, slug, name, description, visibility, sort_order, created_at, updated_at)
                 VALUES('lib_priv_a', 'priv-a', 'Private A', '', 'private', 10, ?1, ?1)",
                [now],
            )?;
            conn.execute(
                "INSERT INTO libraries(id, slug, name, description, visibility, sort_order, created_at, updated_at)
                 VALUES('lib_priv_b', 'priv-b', 'Private B', '', 'private', 20, ?1, ?1)",
                [now],
            )?;
            // Pre-authorize Alice by email BEFORE she has ever logged in
            conn.execute(
                "INSERT INTO library_email_grants(library_id, email_lower, role, granted_by, created_at)
                 VALUES('lib_priv_a', 'alice@example.com', 'reader', 'admin_1', ?1)",
                [now],
            )?;
            Ok(())
        })
        .unwrap();

        let make_user = |uid: &str, email: &str, token_libs: Option<Vec<String>>| Principal {
            user_id: uid.to_owned(),
            email: email.to_owned(),
            name: uid.to_owned(),
            avatar_url: String::new(),
            role: "viewer".to_owned(),
            permissions: vec!["books:read".into(), "sync:rw".into()],
            allow_admin: false,
            is_master: false,
            auth_mode: "oauth2_pkce".to_owned(),
            auth_scope: "citadel".to_owned(),
            pairing_scope: None,
            session_id: None,
            token_library_ids: token_libs,
            user_is_vault_admin: false,
        };

        // Unauthorized Bob sees ONLY public library
        let bob = make_user("usr_bob", "bob@example.com", None);
        {
            let conn = vdb.read().unwrap();
            assert_eq!(
                accessible_library_ids(&conn, &bob).unwrap(),
                vec![DEFAULT_PUBLIC_LIBRARY_ID.to_owned()]
            );
        }

        // Alice logs in -> email grant auto-promoted to library_grants
        vdb.write(|conn| upsert_user(conn, "usr_alice", "Alice@Example.com", "Alice", "viewer"))
            .unwrap();
        let alice = make_user("usr_alice", "alice@example.com", None);
        {
            let conn = vdb.read().unwrap();
            assert_eq!(
                accessible_library_ids(&conn, &alice).unwrap(),
                vec![
                    DEFAULT_PUBLIC_LIBRARY_ID.to_owned(),
                    "lib_priv_a".to_owned()
                ]
            );
            // Scoped token pinned to lib_priv_a + lib_priv_b intersects strictly to lib_priv_a
            let alice_scoped = make_user(
                "usr_alice",
                "alice@example.com",
                Some(vec!["lib_priv_a".into(), "lib_priv_b".into()]),
            );
            assert_eq!(
                accessible_library_ids(&conn, &alice_scoped).unwrap(),
                vec!["lib_priv_a".to_owned()]
            );
        }

        // Admin revokes Alice's grant -> even previously minted scoped token immediately loses access
        vdb.write(|conn| {
            conn.execute(
                "DELETE FROM library_grants WHERE library_id = 'lib_priv_a' AND user_id = 'usr_alice'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        {
            let conn = vdb.read().unwrap();
            let alice_scoped = make_user(
                "usr_alice",
                "alice@example.com",
                Some(vec!["lib_priv_a".into()]),
            );
            assert!(accessible_library_ids(&conn, &alice_scoped)
                .unwrap()
                .is_empty());
        }

        drop(vdb);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migrates_v140_grants_check_and_enforces_uploadable_library_boundaries() {
        let dir = std::env::temp_dir().join(format!(
            "omnivault-v14b-mig-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join(DB_FILENAME);

        // Simulate a v1.4.0 DB whose library_grants CHECK only permitted ('reader', 'manager')
        {
            let conn = Connection::open(&db_path).unwrap();
            create_oblp_schema(&conn).unwrap();
            conn.execute_batch(
                "
                PRAGMA foreign_keys = OFF;
                DROP TABLE library_grants;
                DROP TABLE library_email_grants;
                CREATE TABLE library_grants (
                    library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('reader', 'manager')),
                    granted_by TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (library_id, user_id)
                );
                CREATE TABLE library_email_grants (
                    library_id TEXT NOT NULL REFERENCES libraries(id) ON DELETE CASCADE,
                    email_lower TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('reader', 'manager')),
                    granted_by TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (library_id, email_lower)
                );
                INSERT INTO libraries(id, slug, name, description, visibility, sort_order, allow_client_upload, max_books, max_bytes, created_at, updated_at)
                VALUES('lib_rw', 'rw', 'Contrib Lib', '', 'private', 1, 1, 100, 209715200, 1, 1);
                INSERT INTO library_grants(library_id, user_id, role, granted_by, created_at)
                VALUES('lib_rw', 'usr_reader', 'reader', 'admin', 1);
                PRAGMA foreign_keys = ON;
                ",
            )
            .unwrap();
        }

        let vdb = VaultDb::open(&dir).unwrap();
        // Existing reader grant preserved AND new contributor grant succeeds!
        vdb.write(|conn| {
            conn.execute(
                "INSERT INTO library_grants(library_id, user_id, role, granted_by, created_at)
                 VALUES('lib_rw', 'usr_contrib', 'contributor', 'admin', 2)",
                [],
            )?;
            Ok(())
        })
        .unwrap();

        let mk = |uid: &str, session_id: Option<&str>| Principal {
            user_id: uid.to_owned(),
            email: String::new(),
            name: uid.to_owned(),
            avatar_url: String::new(),
            role: "viewer".to_owned(),
            permissions: vec!["books:read".into(), "sync:rw".into()],
            allow_admin: false,
            is_master: false,
            auth_mode: "oauth2_pkce".to_owned(),
            auth_scope: "citadel".to_owned(),
            pairing_scope: None,
            session_id: session_id.map(str::to_owned),
            token_library_ids: None,
            user_is_vault_admin: false,
        };

        let conn = vdb.read().unwrap();
        // Reader cannot upload
        assert!(uploadable_library_ids(&conn, &mk("usr_reader", None))
            .unwrap()
            .is_empty());
        // Contributor with primary OAuth login CAN upload to lib_rw
        assert_eq!(
            uploadable_library_ids(&conn, &mk("usr_contrib", None)).unwrap(),
            vec!["lib_rw".to_owned()]
        );
        // Same contributor using a scoped ov2_* session token CANNOT upload!
        assert!(
            uploadable_library_ids(&conn, &mk("usr_contrib", Some("ses_123")))
                .unwrap()
                .is_empty()
        );
        drop(conn);
        drop(vdb);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

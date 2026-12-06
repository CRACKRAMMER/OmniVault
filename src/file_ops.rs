//! A committed intent precedes each file move/link. Clearing it is atomic with
//! the book transaction; after a process interruption startup rolls it back.
use crate::{error::AppError, metadata};
use rusqlite::{params, Connection, Transaction};
use std::path::{Component, Path, PathBuf};

pub fn managed_directory(root: &Path, name: &str) -> Result<PathBuf, AppError> {
    let path = root.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(info) if !info.is_dir() || info.file_type().is_symlink() => {
            return Err(AppError::BadRequest(
                "Managed directory must not be a symbolic link".into(),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(&path)?,
        Err(error) => return Err(error.into()),
    }
    Ok(path)
}

pub fn checked_path(root: &Path, relative: &Path) -> Result<PathBuf, AppError> {
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(AppError::BadRequest("Invalid storage path".into()));
    }
    let path = root.join(relative);
    let parent = path.parent().unwrap().canonicalize()?;
    if !parent.starts_with(root) {
        return Err(AppError::BadRequest("File outside storage".into()));
    }
    match std::fs::symlink_metadata(&path) {
        Ok(info) if !info.is_file() || info.file_type().is_symlink() => {
            return Err(AppError::BadRequest("Book must be a regular file".into()));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(path)
}

fn undo(
    root: &Path,
    source: &Path,
    destination: &Path,
    kind: &str,
    hash: &str,
) -> Result<(), AppError> {
    let source = checked_path(root, source)?;
    let destination = checked_path(root, destination)?;
    if destination.exists() {
        if metadata::hash_file(&destination)?.0 != hash {
            return Err(AppError::Conflict(
                "Interrupted operation destination changed; recovery refused to overwrite data"
                    .into(),
            ));
        }
        if source.exists() {
            if !same_file::is_same_file(&source, &destination)? {
                return Err(AppError::Conflict(
                    "Interrupted operation source and destination differ; recovery refused to remove data".into(),
                ));
            }
        } else if kind == "move" {
            std::fs::hard_link(&destination, &source)?;
        } else {
            return Err(AppError::Internal(
                "Interrupted link source is missing".into(),
            ));
        }
        std::fs::remove_file(destination)?;
    } else if !source.exists() {
        return Err(AppError::Internal(
            "Both files of an interrupted operation are missing".into(),
        ));
    }
    Ok(())
}

pub fn recover(db: &Connection, root: &Path) -> Result<(), AppError> {
    let rows = db
        .prepare("SELECT id,source,destination,kind,content_hash FROM file_operations ORDER BY id")?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, source, destination, kind, hash) in rows {
        if !matches!(kind.as_str(), "move" | "link") {
            return Err(AppError::Internal("Invalid interrupted operation".into()));
        }
        undo(
            root,
            Path::new(&source),
            Path::new(&destination),
            &kind,
            &hash,
        )?;
        db.execute("DELETE FROM file_operations WHERE id=?1", [id])?;
    }
    Ok(())
}

pub fn change_with_hash<T>(
    db: &mut Connection,
    root: &Path,
    source: &Path,
    destination: &Path,
    kind: &str,
    known_hash: Option<&str>,
    update: impl FnOnce(&Transaction<'_>) -> Result<T, AppError>,
) -> Result<T, AppError> {
    recover(db, root)?;
    let source_file = checked_path(root, source)?;
    let destination_file = checked_path(root, destination)?;
    if destination_file.exists() {
        return Err(AppError::Conflict("Filename already exists".into()));
    }
    let hash = match known_hash {
        Some(h) if !h.is_empty() => {
            if !source_file.exists() {
                return Err(AppError::NotFound("Book file is missing".into()));
            }
            h.to_owned()
        }
        _ => {
            metadata::hash_file(&source_file)
                .map_err(|error| match error {
                    AppError::Io(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        AppError::NotFound("Book file is missing".into())
                    }
                    other => other,
                })?
                .0
        }
    };
    db.execute(
        "INSERT INTO file_operations(source,destination,kind,content_hash) VALUES(?1,?2,?3,?4)",
        params![
            source.to_string_lossy(),
            destination.to_string_lossy(),
            kind,
            hash
        ],
    )?;
    let operation_id = db.last_insert_rowid();
    if let Err(error) = std::fs::hard_link(&source_file, &destination_file) {
        db.execute("DELETE FROM file_operations WHERE id=?1", [operation_id])?;
        return Err(if error.kind() == std::io::ErrorKind::AlreadyExists {
            AppError::Conflict("Filename already exists".into())
        } else {
            error.into()
        });
    }
    let result = (|| {
        if kind == "move" {
            std::fs::remove_file(&source_file)?;
        }
        let tx = db.transaction()?;
        let value = update(&tx)?;
        tx.execute("DELETE FROM file_operations WHERE id=?1", [operation_id])?;
        tx.commit()?;
        Ok(value)
    })();
    if result.is_err() {
        recover(db, root)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_recovers_every_file_move_interruption_point() {
        for removed_source in [false, true] {
            let directory = std::env::temp_dir().join(format!(
                "vault-recovery-v2-{}-{}-{removed_source}",
                std::process::id(),
                crate::db::now_ms()
            ));
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("book.txt"), b"original").unwrap();
            let db = crate::storage::initialize(&directory).unwrap();
            let hash = metadata::hash_file(&directory.join("book.txt")).unwrap().0;
            db.write(|conn| {
                conn.execute(
                    "INSERT INTO file_operations(source,destination,kind,content_hash) VALUES('book.txt','renamed.txt','move',?1)",
                    [&hash],
                )?;
                Ok(())
            })
            .unwrap();
            std::fs::hard_link(directory.join("book.txt"), directory.join("renamed.txt")).unwrap();
            if removed_source {
                std::fs::remove_file(directory.join("book.txt")).unwrap();
            }
            drop(db);
            let db = crate::storage::initialize(&directory).unwrap();
            let conn = db.read().unwrap();
            assert_eq!(
                crate::storage::list_state_for_tests(&conn, false)
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                std::fs::read(directory.join("book.txt")).unwrap(),
                b"original"
            );
            assert!(!directory.join("renamed.txt").exists());
            drop(conn);
            drop(db);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }
}

"""Restore an OmniVault directory snapshot (v2 legacy, v3 OBLP, or v4 multi-storage) into a NEW storage directory.
Usage: python tools/restore.py /path/to/backup /path/to/new-storage
The destination must not exist; existing libraries are never overwritten.
"""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3


def fingerprint(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as file:
        for chunk in iter(lambda: file.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def safe_relpath(raw: str) -> Path:
    if not raw or '\\' in raw or '\x00' in raw:
        raise ValueError(f'Invalid backup relative path: {raw!r}')
    p = Path(raw)
    if p.is_absolute() or any(part in ('', '.', '..') for part in p.parts):
        raise ValueError(f'Invalid backup relative path: {raw!r}')
    return p


def _table_columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f'PRAGMA table_info({table})')}


def _is_local_backend(backend_id: str | None) -> bool:
    return not backend_id or backend_id == 'local'


def restore(source: Path, destination: Path) -> Path:
    source = source.resolve(strict=True)
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError('Destination already exists; choose a new storage directory')

    manifest_path = source / 'manifest.json'
    if (
        manifest_path.is_symlink()
        or not manifest_path.resolve().is_relative_to(source)
        or not manifest_path.is_file()
    ):
        raise ValueError('Backup manifest missing or symbolic link')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    version = manifest.get('version')
    if version not in (2, 3, 4):
        raise ValueError(f'Unsupported backup manifest version: {version}')

    remote_blob_index = {
        (entry.get('backend_id', ''), entry.get('remote_key', ''))
        for entry in manifest.get('remote_blobs', [])
        if isinstance(entry, dict)
    }
    remote_cover_index = {
        (entry.get('backend_id', ''), entry.get('remote_key', ''))
        for entry in manifest.get('remote_covers', [])
        if isinstance(entry, dict)
    }

    database = source / '.vault-v2.sqlite'
    if database.is_symlink() or not database.is_file():
        raise ValueError('Backup database missing or symbolic link')

    remote_blob_count = 0
    has_remote_pools = False

    with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise ValueError('Backup database failed integrity check')
        has_journal = db.execute(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='file_operations')"
        ).fetchone()[0]
        if has_journal and db.execute('SELECT count(*) FROM file_operations').fetchone()[0]:
            raise ValueError('Backup contains interrupted file operations')

        has_backends_table = db.execute(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='storage_backends')"
        ).fetchone()[0]
        if has_backends_table:
            has_remote_pools = (
                db.execute("SELECT COUNT(*) FROM storage_backends WHERE kind = 's3'").fetchone()[0] > 0
            )

        files = []
        covers = set()
        has_blobs = db.execute(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='book_blobs')"
        ).fetchone()[0]

        if has_blobs:
            blob_cols = _table_columns(db, 'book_blobs')
            book_cols = _table_columns(db, 'books')
            has_v15_blob_cols = {'storage_backend_id', 'remote_key', 'cover_backend_id', 'cover_remote_key'} <= blob_cols
            has_v15_book_cols = {'custom_cover_backend_id', 'custom_cover_remote_key'} <= book_cols

            if has_v15_blob_cols:
                blob_rows = db.execute(
                    'SELECT blob_relpath, size, content_hash, extracted_cover_file, '
                    'storage_backend_id, remote_key, cover_backend_id, cover_remote_key '
                    'FROM book_blobs'
                )
            else:
                blob_rows = (
                    (rel, sz, ch, ec, 'local', '', 'local', '')
                    for rel, sz, ch, ec in db.execute(
                        'SELECT blob_relpath, size, content_hash, extracted_cover_file FROM book_blobs'
                    )
                )

            for rel_str, size, content_hash, ext_cover, backend_id, remote_key, cover_backend_id, cover_remote_key in blob_rows:
                if _is_local_backend(backend_id):
                    relative = safe_relpath(rel_str)
                    file = source / relative
                    if (
                        file.is_symlink()
                        or not file.resolve().is_relative_to(source)
                        or not file.is_file()
                        or file.stat().st_size != size
                    ):
                        raise ValueError(f'Missing or invalid backup blob: {relative}')
                    if content_hash and fingerprint(file) != content_hash:
                        raise ValueError(f'Backup content hash mismatch: {relative}')
                    files.append((relative, size, content_hash))
                else:
                    remote_blob_count += 1
                    if version == 4 and remote_key and (backend_id, remote_key) not in remote_blob_index:
                        raise ValueError(
                            f'Remote blob ({backend_id}:{remote_key}) is missing from v4 backup manifest'
                        )

                if ext_cover:
                    if _is_local_backend(cover_backend_id):
                        cover_rel = Path('.covers') / safe_relpath(ext_cover)
                        cover_path = source / cover_rel
                        if cover_path.exists():
                            if cover_path.is_symlink() or not cover_path.resolve().is_relative_to(source):
                                raise ValueError(f'Invalid backup cover file: {cover_rel}')
                            covers.add((cover_rel, fingerprint(cover_path)))
                    elif version == 4 and cover_remote_key and (cover_backend_id, cover_remote_key) not in remote_cover_index:
                        raise ValueError(
                            f'Remote cover ({cover_backend_id}:{cover_remote_key}) is missing from v4 backup manifest'
                        )

            if has_v15_book_cols:
                custom_rows = db.execute(
                    "SELECT custom_cover_file, custom_cover_backend_id, custom_cover_remote_key "
                    "FROM books WHERE custom_cover_file <> ''"
                )
            else:
                custom_rows = (
                    (cf, 'local', '')
                    for (cf,) in db.execute(
                        "SELECT custom_cover_file FROM books WHERE custom_cover_file <> ''"
                    )
                )

            for custom_cover, c_backend_id, c_remote_key in custom_rows:
                if _is_local_backend(c_backend_id):
                    cover_rel = Path('.covers') / safe_relpath(custom_cover)
                    cover_path = source / cover_rel
                    if cover_path.exists():
                        if cover_path.is_symlink() or not cover_path.resolve().is_relative_to(source):
                            raise ValueError(f'Invalid backup cover file: {cover_rel}')
                        covers.add((cover_rel, fingerprint(cover_path)))
                elif version == 4 and c_remote_key and (c_backend_id, c_remote_key) not in remote_cover_index:
                    raise ValueError(
                        f'Remote custom cover ({c_backend_id}:{c_remote_key}) is missing from v4 backup manifest'
                    )
        else:
            for filename, trash_path, deleted_at, size, content_hash, cover_file in db.execute(
                'SELECT filename, trash_path, deleted_at, size, content_hash, cover_file FROM books'
            ):
                name = trash_path if deleted_at is not None else filename
                relative = Path('.trash') / safe_relpath(name) if deleted_at is not None else safe_relpath(name)
                file = source / relative
                if (
                    file.is_symlink()
                    or not file.resolve().is_relative_to(source)
                    or not file.is_file()
                    or file.stat().st_size != size
                ):
                    raise ValueError(f'Missing or invalid backup file: {relative}')
                if content_hash and fingerprint(file) != content_hash:
                    raise ValueError(f'Backup content hash mismatch: {relative}')
                files.append((relative, size, content_hash))
                if cover_file:
                    cover_rel = Path('.covers') / safe_relpath(cover_file)
                    cover_path = source / cover_rel
                    if cover_path.exists():
                        if cover_path.is_symlink() or not cover_path.resolve().is_relative_to(source):
                            raise ValueError(f'Invalid backup cover file: {cover_rel}')
                        covers.add((cover_rel, fingerprint(cover_path)))

    database_hash = fingerprint(database)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.mkdir()
    try:
        shutil.copy2(database, destination / '.vault-v2.sqlite')
        if fingerprint(destination / '.vault-v2.sqlite') != database_hash:
            raise ValueError('Backup database changed while restoring')

        for relative, size, content_hash in files:
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / relative, target)
            if target.stat().st_size != size or (content_hash and fingerprint(target) != content_hash):
                raise ValueError(f'Backup file changed while restoring: {relative}')

        for cover_rel, cover_hash in covers:
            target = destination / cover_rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / cover_rel, target)
            if fingerprint(target) != cover_hash:
                raise ValueError(f'Backup cover changed while restoring: {cover_rel}')
    except BaseException:
        shutil.rmtree(destination)
        raise

    if has_remote_pools or remote_blob_count > 0:
        print(
            f'Note: Restored metadata references {remote_blob_count} remote S3/R2 blob(s). '
            'Ensure the original OMNI_STORAGE_MASTER_KEY (or .storage-master.key) is configured '
            'so encrypted storage pool credentials remain readable.'
        )
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backup', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    print(f'Restored to {restore(args.backup, args.destination)}')

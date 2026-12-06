"""End-to-end Solo OBLP v1 integration suite for OmniVault:
- Discovery `/.well-known/omnireader` + CORS baseline (including `Retry-After`)
- Pairing session mint (`POST /protocol/v1/auth/sessions`), `/protocol/v1/auth/me`, self-revoke
- Multi-format upload into `.blobs/`, idempotent duplicate upload, Range/ETag streaming, custom cover isolation
- Per-user paginated sync (`limit` + `has_more`), `reading_sessions` max-duration merge, LWW winner echo
- Admin API (`/admin/api/*`): scan, reextract, trash/restore/purge, 2-phase backup + restore.py + deletion
- `--admin-dir` & `--web-dir` static hosting with gzip + ETag 304
"""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ROOT.parent
BINARY = Path(os.environ.get('OMNI_VAULT_BINARY', ROOT / 'target/debug/omni-vault'))
MASTER_TOKEN = 'solo-oblp-integration-secret-99'

sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'tools'))
import restore as restore_tool  # noqa: E402
import vault_fixtures as fx  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_req(
    base: str,
    method: str,
    path: str,
    token: str | None = None,
    body: bytes | dict | None = None,
    headers: dict[str, str] | None = None,
    raw_bytes: bool = False,
):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = dict(headers or {})
    if token is not None:
        hdrs['Authorization'] = f'Bearer {token}'
    data = None
    if isinstance(body, dict):
        hdrs.setdefault('Content-Type', 'application/json')
        data = json.dumps(body).encode('utf-8')
    elif isinstance(body, bytes):
        data = body

    req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    try:
        res = opener.open(req, timeout=20)
    except urllib.error.HTTPError as err:
        res = err
    with res:
        raw = res.read()
        resp_headers = {k.lower(): v for k, v in res.headers.items()}
        if raw_bytes:
            return res.status, raw, resp_headers
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = raw.decode('utf-8', errors='replace')
        return res.status, parsed, resp_headers


def multipart_upload(
    base: str,
    token: str | None,
    filename: str,
    file_bytes: bytes,
    extra_fields: dict[str, str] | None = None,
    endpoint: str = '/admin/api/books/upload',
    headers: dict[str, str] | None = None,
):
    boundary = '----OmniVaultOblpBoundary7788'
    parts = []
    for k, v in (extra_fields or {}).items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
        )
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f'Content-Type: application/octet-stream\r\n\r\n'.encode()
        + file_bytes
        + b'\r\n'
    )
    parts.append(f'--{boundary}--\r\n'.encode())
    payload = b''.join(parts)
    req_headers = dict(headers or {})
    req_headers['Content-Type'] = f'multipart/form-data; boundary={boundary}'
    return http_req(
        base,
        'POST',
        endpoint,
        token=token,
        body=payload,
        headers=req_headers,
    )


def start_vault(storage: Path, port: int, extra_args: list[str] | None = None):
    env = {k: v for k, v in os.environ.items() if not k.startswith('OMNI_') and not k.startswith('CITADEL_')}
    args = [
        str(BINARY),
        '--host', '127.0.0.1',
        '--port', str(port),
        '--storage', str(storage),
        '--token', MASTER_TOKEN,
        '--allowed-origins', 'https://read.example.com',
        *(extra_args or []),
    ]
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    base = f'http://127.0.0.1:{port}'
    for _ in range(120):
        if proc.poll() is not None:
            out = proc.stdout.read().decode() + proc.stderr.read().decode()
            raise RuntimeError(f'OmniVault exited early:\n{out}')
        try:
            st, _, _ = http_req(base, 'GET', '/healthz')
            if st == 200:
                return proc, base
        except OSError:
            pass
        time.sleep(0.05)
    proc.terminate()
    raise RuntimeError('Timed out waiting for OmniVault /healthz')


def run():
    tmp = Path(tempfile.mkdtemp(prefix='omnivault-oblp-int-'))
    storage = tmp / 'books'
    web_dir = tmp / 'web'
    admin_dir = tmp / 'admin'
    storage.mkdir()
    web_dir.mkdir()
    admin_dir.mkdir()
    (web_dir / 'index.html').write_text('<!doctype html><html><body>' + 'WebReader ' * 80 + '</body></html>')
    (admin_dir / 'index.html').write_text('<!doctype html><html><body>AdminConsoleSPA</body></html>')

    # Drop a pre-existing scanned file in top-level storage (must become system_public + public)
    scanned_bytes = b'# Scanned Public Book\n\nContent from local disk.\n'
    (storage / 'scanned-public.md').write_bytes(scanned_bytes)

    port = free_port()
    proc, base = start_vault(
        storage,
        port,
        ['--web-dir', str(web_dir), '--admin-dir', str(admin_dir), '--backup-retention', '2'],
    )
    try:
        # 1. Discovery & CORS baseline (including Retry-After expose)
        st, disc, hdrs = http_req(
            base, 'GET', '/.well-known/omnireader', headers={'Origin': 'https://read.example.com'}
        )
        assert st == 200, (st, disc)
        assert disc['protocol'] == 'omnireader-library'
        assert disc['protocol_version'] == 1
        assert disc['api_base'] == '/protocol/v1'
        assert disc['server']['admin_console_url'] is None
        assert disc['auth'][0]['type'] == 'pairing_token'
        assert 'retry-after' in hdrs.get('access-control-expose-headers', '').lower()

        # Verify against golden protocol vector keys (standalone repo first, monorepo fallback)
        vectors_path = ROOT / 'protocol/fixtures/oblp_v1_vectors.json'
        if not vectors_path.exists():
            vectors_path = REPO_ROOT / 'protocol/fixtures/oblp_v1_vectors.json'
        vectors = json.loads(vectors_path.read_text())
        for key in vectors['discovery_solo']:
            assert key in disc, f'Missing discovery key: {key}'

        # 2. Unauthenticated request returns unified OBLP v1 error envelope
        st, err_body, _ = http_req(base, 'GET', '/protocol/v1/books')
        assert st == 401
        assert err_body['error']['code'] == 'unauthorized'

        # 3. Pair device session & verify /protocol/v1/auth/me
        st, sess, _ = http_req(
            base,
            'POST',
            '/protocol/v1/auth/sessions',
            token=MASTER_TOKEN,
            body={'device_name': 'Integration Laptop', 'platform': 'linux'},
        )
        assert st == 201, (st, sess)
        dev_token = sess['session_token']
        assert dev_token.startswith('ov2_')

        st, me, _ = http_req(base, 'GET', '/protocol/v1/auth/me', token=dev_token)
        assert st == 200, (st, me)
        assert me['user']['id'] == 'local_owner'
        assert 'catalog.read' in me['granted_capabilities']
        assert 'sync.state' in me['granted_capabilities']

        # 4. Health probe + Scanned top-level file is visible as system_public + public
        st, health, _ = http_req(base, 'GET', '/protocol/v1/health')
        assert st == 200 and health['ok'] is True, (st, health)
        assert health['software'] == 'omnivault'
        assert health['version'] == '1.5.0', health
        assert isinstance(health['server_time'], int) and health['server_time'] > 0
        assert 'catalog.dedup' in health['capabilities']

        st, listing, _ = http_req(base, 'GET', '/protocol/v1/books', token=dev_token)
        assert st == 200
        assert listing['total'] == 1
        assert listing['items'][0]['visibility'] == 'public'
        assert listing['items'][0]['owner_id'] == 'system_public'
        assert listing['format_counts']['md'] == 1
        assert listing['visibility_counts']['public'] == 1
        assert listing['visibility_counts']['private'] == 0

        # 5. Device pairing sessions cannot upload directly (Mode B opt-in boundary);
        #    Admin uploads PDF into a private library -> stored under `.blobs/`, idempotent on re-upload
        pdf_bytes = fx.pdf_bytes()
        st, _, _ = multipart_upload(
            base,
            dev_token,
            'blocked.pdf',
            pdf_bytes,
            {'visibility': 'private'},
            endpoint='/protocol/v1/books/upload',
        )
        assert st == 403, st

        st, priv_lib, _ = http_req(
            base,
            'POST',
            '/admin/api/libraries',
            token=MASTER_TOKEN,
            body={'name': 'Private Study', 'visibility': 'private'},
        )
        assert st == 201, (st, priv_lib)

        st, book1, _ = multipart_upload(
            base,
            MASTER_TOKEN,
            'sample.pdf',
            pdf_bytes,
            {'visibility': 'private', 'library_ids': priv_lib['id'], 'tags': 'classic,study'},
            endpoint='/admin/api/books/upload',
        )
        assert st == 201, (st, book1)
        assert book1['id'].startswith('bk_')
        assert book1['visibility'] == 'private'
        assert book1['tags'] == ['classic', 'study']
        assert (storage / '.blobs').is_dir()

        # 5b. Batch hash existence lookup (`POST /protocol/v1/books/exists`)
        st, exists_res, _ = http_req(
            base,
            'POST',
            '/protocol/v1/books/exists',
            token=dev_token,
            body={'hashes': [book1['content_hash'], '0' * 64]},
        )
        assert st == 200, (st, exists_res)
        assert book1['content_hash'] in exists_res['existing']
        assert exists_res['existing'][book1['content_hash']]['id'] == book1['id']
        assert exists_res['existing'][book1['content_hash']]['visibility'] == 'private'
        assert ('0' * 64) not in exists_res['existing']

        st, listing2, _ = http_req(base, 'GET', '/protocol/v1/books', token=dev_token)
        assert st == 200
        assert listing2['format_counts']['pdf'] == 1
        assert listing2['format_counts']['md'] == 1
        assert listing2['visibility_counts']['private'] == 1

        st, book1_dup, _ = multipart_upload(
            base,
            MASTER_TOKEN,
            'sample-copy.pdf',
            pdf_bytes,
            {'visibility': 'private', 'library_ids': priv_lib['id']},
            endpoint='/admin/api/books/upload',
        )
        assert st == 200, (st, book1_dup)
        assert book1_dup['id'] == book1['id']

        # 6. Range + ETag + nosniff content streaming
        st, part, c_hdrs = http_req(
            base,
            'GET',
            f"/protocol/v1/books/{book1['id']}/content",
            token=dev_token,
            headers={'Range': 'bytes=0-15'},
            raw_bytes=True,
        )
        assert st == 206
        assert part == pdf_bytes[:16]
        assert c_hdrs.get('x-content-type-options') == 'nosniff'
        assert c_hdrs.get('content-security-policy') == 'sandbox'
        assert 'attachment' in (c_hdrs.get('content-disposition') or '')
        etag = c_hdrs['etag']
        st, _, _ = http_req(
            base,
            'GET',
            f"/protocol/v1/books/{book1['id']}/content",
            token=dev_token,
            headers={'If-None-Match': etag},
            raw_bytes=True,
        )
        assert st == 304

        # 7. Device pairing tokens are read-only for catalog mutations (cover override & delete blocked)
        fake_png = b'\x89PNG\r\n\x1a\ncustom-cover-bytes'
        st, _, _ = http_req(
            base,
            'PUT',
            f"/protocol/v1/books/{book1['id']}/cover",
            token=dev_token,
            body=fake_png,
            headers={'Content-Type': 'image/png'},
        )
        assert st == 403, st
        st, _, _ = http_req(base, 'DELETE', f"/protocol/v1/books/{book1['id']}", token=dev_token)
        assert st == 403, st

        # 8. Paginated sync (`limit=2`, `has_more`) + `reading_sessions` max-duration merge
        now_ms = int(time.time() * 1000)
        batch_anns = [
            {
                'id': f'ann_{i}',
                'book_key': book1['book_key'],
                'kind': 'highlight',
                'color': 'amber',
                'quote': f'Quote {i}',
                'note': '',
                'locator': {'schema_version': 1, 'chapterIndex': 0, 'blockIndex': i, 'charOffset': 0, 'blockProgress': 0.0, 'percentage': 0.1},
                'created_at': now_ms,
                'updated_at': now_ms + i,
                'deleted_at': None,
            }
            for i in range(5)
        ]
        st, s1, _ = http_req(
            base,
            'POST',
            '/protocol/v1/sync',
            token=dev_token,
            body={
                'device_id': 'dev_a',
                'device_name': 'Laptop A',
                'since_seq': 0,
                'changes': {
                    'annotations': batch_anns,
                    'reading_sessions': [
                        {
                            'id': 'rs_1',
                            'book_key': book1['book_key'],
                            'date_key': '2026-11-22',
                            'duration_sec': 90,
                            'started_at': now_ms - 90_000,
                            'ended_at': now_ms,
                            'device_id': 'dev_a',
                        }
                    ],
                },
            },
        )
        assert st == 200, (st, s1)
        assert s1['has_more'] is False
        assert len(s1['deltas']['annotations']) == 0  # zero echo!

        # Update same reading_session with larger duration (max merge)
        st, s_merge, _ = http_req(
            base,
            'POST',
            '/protocol/v1/sync',
            token=dev_token,
            body={
                'device_id': 'dev_a',
                'device_name': 'Laptop A',
                'since_seq': s1['head_seq'],
                'changes': {
                    'reading_sessions': [
                        {
                            'id': 'rs_1',
                            'book_key': book1['book_key'],
                            'date_key': '2026-11-22',
                            'duration_sec': 180,
                            'started_at': now_ms - 90_000,
                            'ended_at': now_ms + 90_000,
                            'device_id': 'dev_a',
                        }
                    ]
                },
            },
        )
        assert st == 200

        # Peer pulls from since_seq=0 with limit=2 -> must paginate cleanly with zero skipped rows
        cursor = 0
        pulled_ann_ids = []
        pulled_sessions = {}
        pages = 0
        while True:
            st, page_res, _ = http_req(
                base,
                'POST',
                '/protocol/v1/sync',
                token=dev_token,
                body={
                    'device_id': 'dev_b',
                    'device_name': 'Tablet B',
                    'since_seq': cursor,
                    'limit': 2,
                    'changes': {},
                },
            )
            assert st == 200, (st, page_res)
            pages += 1
            for a in page_res['deltas']['annotations']:
                pulled_ann_ids.append(a['id'])
            for rs in page_res['deltas']['reading_sessions']:
                pulled_sessions[rs['id']] = rs
            cursor = page_res['head_seq']
            if not page_res['has_more']:
                break
            assert pages < 10
        assert pages >= 3, f'Expected >=3 paginated sync pulls, got {pages}'
        assert sorted(pulled_ann_ids) == [f'ann_{i}' for i in range(5)]
        assert pulled_sessions['rs_1']['duration_sec'] == 180

        # 9. Admin API: backup create/list/restore.py/delete + trash/restore/purge
        st, ov, _ = http_req(base, 'GET', '/admin/api/overview', token=MASTER_TOKEN)
        assert st == 200 and ov['stats']['public_books'] == 1 and ov['stats']['private_books'] == 1

        st, bkp, _ = http_req(base, 'POST', '/admin/api/backups', token=MASTER_TOKEN)
        assert st == 200, (st, bkp)
        assert 'path' not in bkp, bkp  # absolute host paths must never leak in API responses
        restored = restore_tool.restore(storage / '.backups' / bkp['name'], tmp / 'restored-copy')
        assert (restored / '.vault-v2.sqlite').is_file()
        assert (restored / '.blobs').is_dir()

        st, blist, _ = http_req(base, 'GET', '/admin/api/backups', token=MASTER_TOKEN)
        assert st == 200 and len(blist['backups']) == 1
        st, tar_gz_bytes, bkp_hdrs = http_req(
            base,
            'GET',
            f"/admin/api/backups/{bkp['name']}/download",
            token=MASTER_TOKEN,
            raw_bytes=True,
        )
        assert st == 200, st
        assert bkp_hdrs.get('content-type') == 'application/gzip'
        assert f"{bkp['name']}.tar.gz" in (bkp_hdrs.get('content-disposition') or '')
        with tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode='r:gz') as tf:
            names = tf.getnames()
            assert f"{bkp['name']}/manifest.json" in names, names
            assert f"{bkp['name']}/.vault-v2.sqlite" in names, names
        st, _, _ = http_req(base, 'DELETE', f"/admin/api/backups/{bkp['name']}", token=MASTER_TOKEN)
        assert st == 200

        # Soft-delete -> trash list -> restore -> soft-delete -> permanent purge (triggers blob GC!)
        st, _, _ = http_req(base, 'DELETE', f"/admin/api/books/{book1['id']}", token=MASTER_TOKEN)
        assert st == 200
        st, trash_res, _ = http_req(base, 'GET', '/admin/api/trash', token=MASTER_TOKEN)
        assert st == 200 and len(trash_res['items']) == 1
        st, _, _ = http_req(base, 'POST', f"/admin/api/trash/{book1['id']}/restore", token=MASTER_TOKEN)
        assert st == 200
        st, _, _ = http_req(base, 'DELETE', f"/admin/api/books/{book1['id']}", token=MASTER_TOKEN)
        assert st == 200
        st, purge_res, _ = http_req(base, 'DELETE', f"/admin/api/trash/{book1['id']}", token=MASTER_TOKEN)
        assert st == 200 and purge_res['purged'] is True and purge_res['blob_deleted'] is True

        # 10. Web UI gzip + ETag 304, security headers, brand icon & Admin SPA hosting
        st, gz_body, w_hdrs = http_req(
            base, 'GET', '/', headers={'Accept-Encoding': 'gzip'}, raw_bytes=True
        )
        assert st == 200 and w_hdrs.get('content-encoding') == 'gzip'
        assert w_hdrs.get('x-content-type-options') == 'nosniff'
        assert w_hdrs.get('x-frame-options') == 'DENY'
        assert w_hdrs.get('referrer-policy') == 'strict-origin-when-cross-origin'
        assert b'WebReader' in gzip.decompress(gz_body)

        st, adm_body, adm_hdrs = http_req(base, 'GET', '/admin/', raw_bytes=True)
        assert st == 200 and b'AdminConsoleSPA' in adm_body
        assert adm_hdrs.get('x-frame-options') == 'DENY'
        assert adm_hdrs.get('x-content-type-options') == 'nosniff'

        st, icon_body, icon_hdrs = http_req(base, 'GET', '/brand/icon.svg', raw_bytes=True)
        assert st == 200 and b'<svg' in icon_body
        assert 'image/svg+xml' in (icon_hdrs.get('content-type') or '')

        # 11. Self-revoke pairing session
        st, _, _ = http_req(base, 'DELETE', '/protocol/v1/auth/sessions/current', token=dev_token)
        assert st == 204
        st, _, _ = http_req(base, 'GET', '/protocol/v1/books', token=dev_token)
        assert st == 401

        print('PASS: OmniVault OBLP v1 Solo integration suite (discovery, CORS, pairing, .blobs/ dedup, paginated sync, session merge, admin backup/restore/GC, web+admin SPA)')
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def run_split_auth_test():
    """Verify v1.3.0 3-way split credentials: Public Bookstore, Private Bookstore, Reading Sync, and Web Admin HttpOnly Cookie."""
    tmp = Path(tempfile.mkdtemp(prefix='omnivault-split-auth-'))
    storage = tmp / 'books'
    admin_dir = tmp / 'admin'
    storage.mkdir()
    admin_dir.mkdir()
    (admin_dir / 'index.html').write_text('<!doctype html><html><body>AdminSPA</body></html>')
    (storage / 'open-public.md').write_bytes(b'# Public Classic\n\nVisible anonymously.\n')

    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith('OMNI_') and not k.startswith('CITADEL_')}
    cat_secret = 'cat-secret-111'
    sync_secret = 'sync-secret-222'
    admin_secret = 'admin-secret-333'
    args = [
        str(BINARY),
        '--host', '127.0.0.1',
        '--port', str(port),
        '--storage', str(storage),
        '--admin-dir', str(admin_dir),
        '--public-catalog',
        '--catalog-token', cat_secret,
        '--sync-token', sync_secret,
        '--admin-token', admin_secret,
    ]
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    base = f'http://127.0.0.1:{port}'
    try:
        for _ in range(120):
            if proc.poll() is not None:
                out = proc.stdout.read().decode() + proc.stderr.read().decode()
                raise RuntimeError(f'Split-auth OmniVault exited early:\n{out}')
            try:
                st, _, _ = http_req(base, 'GET', '/healthz')
                if st == 200:
                    break
            except OSError:
                pass
            time.sleep(0.05)

        # 1. Discovery advertises public_catalog, catalog, sync — never admin
        st, disc, _ = http_req(base, 'GET', '/.well-known/omnireader')
        assert st == 200, (st, disc)
        assert disc['server']['admin_console_url'] is None
        auth_scopes = [(a['type'], a.get('scope')) for a in disc['auth']]
        assert ('none', 'public_catalog') in auth_scopes, auth_scopes
        assert ('pairing_token', 'catalog') in auth_scopes, auth_scopes
        assert ('pairing_token', 'sync') in auth_scopes, auth_scopes
        assert all('admin' not in json.dumps(a).lower() for a in disc['auth'])

        # 2. Anonymous Public Bookstore: read-only public books; forbidden on upload/sync/admin
        st, anon_me, _ = http_req(base, 'GET', '/protocol/v1/auth/me')
        assert st == 200 and anon_me['auth_scope'] == 'public_catalog', (st, anon_me)
        assert set(anon_me['granted_capabilities']) == {'catalog.read', 'catalog.dedup'}, anon_me
        st, anon_books, _ = http_req(base, 'GET', '/protocol/v1/books')
        assert st == 200 and anon_books['total'] == 1, (st, anon_books)
        st, _, _ = http_req(base, 'POST', '/protocol/v1/sync', body={'device_id': 'x', 'device_name': 'Guest', 'since_seq': 0, 'changes': {}})
        assert st == 403, st
        st, _, _ = http_req(base, 'GET', '/admin/api/overview')
        assert st == 401, st

        # 3. Private Bookstore pairing: catalog read ONLY; rejected on upload, sync & admin
        st, cat_sess, _ = http_req(
            base, 'POST', '/protocol/v1/auth/sessions',
            token=cat_secret,
            body={'device_name': 'Bookstore Phone', 'platform': 'android'},
        )
        assert st == 201 and cat_sess['scope'] == 'catalog', (st, cat_sess)
        cat_tok = cat_sess['session_token']
        st, cat_me, _ = http_req(base, 'GET', '/protocol/v1/auth/me', token=cat_tok)
        assert st == 200 and cat_me['auth_scope'] == 'catalog', (st, cat_me)
        assert 'catalog.read' in cat_me['granted_capabilities']
        assert 'catalog.write.private' not in cat_me['granted_capabilities']
        assert 'sync.state' not in cat_me['granted_capabilities']

        st, _, _ = multipart_upload(
            base,
            cat_tok,
            'blocked-diary.txt',
            b'Blocked upload\n',
            {'visibility': 'private'},
            endpoint='/protocol/v1/books/upload',
        )
        assert st == 403, st

        # Admin uploads a private book into a private library
        st, priv_lib, _ = http_req(
            base,
            'POST',
            '/admin/api/libraries',
            token=admin_secret,
            body={'name': 'Private Vault', 'visibility': 'private'},
        )
        assert st == 201, (st, priv_lib)
        st, priv_book, _ = multipart_upload(
            base,
            admin_secret,
            'private-diary.txt',
            b'Private secret content\n',
            {'visibility': 'private', 'library_ids': priv_lib['id']},
            endpoint='/admin/api/books/upload',
        )
        assert st == 201 and priv_book['visibility'] == 'private', (st, priv_book)
        # Anonymous public bookstore MUST NOT see private book
        st, anon_books2, _ = http_req(base, 'GET', '/protocol/v1/books')
        assert st == 200 and anon_books2['total'] == 1, anon_books2
        st, _, _ = http_req(base, 'GET', f"/protocol/v1/books/{priv_book['id']}")
        assert st == 404, st
        # Private catalog session sees both public + private
        st, cat_books, _ = http_req(base, 'GET', '/protocol/v1/books', token=cat_tok)
        assert st == 200 and cat_books['total'] == 2, cat_books
        # Private catalog session MUST be forbidden on sync & admin
        st, _, _ = http_req(base, 'POST', '/protocol/v1/sync', token=cat_tok, body={'device_id': 'p1', 'device_name': 'Bookstore Phone', 'since_seq': 0, 'changes': {}})
        assert st == 403, st
        st, _, _ = http_req(base, 'GET', '/admin/api/overview', token=cat_tok)
        assert st in (401, 403), st
        st, _, _ = http_req(base, 'GET', '/admin/api/overview', token=cat_secret)
        assert st == 401, st

        # 4. Reading Sync pairing: sync ONLY; rejected on books & admin
        st, sync_sess, _ = http_req(
            base, 'POST', '/protocol/v1/auth/sessions',
            token=sync_secret,
            body={'device_name': 'Sync Phone', 'platform': 'android'},
        )
        assert st == 201 and sync_sess['scope'] == 'sync', (st, sync_sess)
        sync_tok = sync_sess['session_token']
        st, sync_me, _ = http_req(base, 'GET', '/protocol/v1/auth/me', token=sync_tok)
        assert st == 200 and sync_me['auth_scope'] == 'sync', (st, sync_me)
        assert sync_me['granted_capabilities'] == ['sync.state'], sync_me
        st, sync_res, _ = http_req(base, 'POST', '/protocol/v1/sync', token=sync_tok, body={'device_id': 'p1', 'device_name': 'Sync Phone', 'since_seq': 0, 'changes': {}})
        assert st == 200, (st, sync_res)
        st, _, _ = http_req(base, 'GET', '/protocol/v1/books', token=sync_tok)
        assert st == 403, st
        st, _, _ = http_req(base, 'GET', '/admin/api/overview', token=sync_tok)
        assert st in (401, 403), st
        st, _, _ = http_req(base, 'GET', '/admin/api/overview', token=sync_secret)
        assert st == 401, st

        # 5. Web Admin token: NEVER accepted on /protocol/v1/*; uses HttpOnly cookie on /admin/api/*
        st, _, _ = http_req(base, 'GET', '/protocol/v1/books', token=admin_secret)
        assert st == 401, st
        st, _, _ = http_req(
            base, 'POST', '/protocol/v1/auth/sessions',
            token=admin_secret,
            body={'device_name': 'Evil', 'platform': 'web'},
        )
        assert st == 401, st
        st, _, _ = http_req(base, 'POST', '/admin/api/login', body={'token': cat_secret})
        assert st == 401, st
        st, login_res, login_hdrs = http_req(base, 'POST', '/admin/api/login', body={'token': admin_secret})
        assert st == 200 and login_res['ok'] is True, (st, login_res)
        set_cookie = login_hdrs.get('set-cookie', '')
        assert 'omnivault_admin_session=' in set_cookie and 'httponly' in set_cookie.lower() and 'samesite=strict' in set_cookie.lower(), set_cookie
        cookie_pair = set_cookie.split(';', 1)[0]

        st, ov, _ = http_req(base, 'GET', '/admin/api/overview', headers={'Cookie': cookie_pair})
        assert st == 200, (st, ov)
        assert ov['config']['auth_modes'] == {
            'public_catalog': True,
            'private_catalog': True,
            'sync_enabled': True,
            'admin_isolated': True,
            'legacy_fallback': False,
        }, ov['config']['auth_modes']

        st, sess_list, _ = http_req(base, 'GET', '/admin/api/sessions', headers={'Cookie': cookie_pair})
        assert st == 200, (st, sess_list)
        scopes_found = {s['scope'] for s in sess_list['sessions']}
        assert scopes_found == {'catalog', 'sync'}, sess_list['sessions']

        # Mutating cookie request without Origin is rejected by CSRF protection;
        # matching Origin logout revokes cookie immediately
        st, _, _ = http_req(base, 'POST', '/admin/api/logout', headers={'Cookie': cookie_pair})
        assert st == 403, st
        st, _, _ = http_req(base, 'POST', '/admin/api/logout', headers={'Cookie': cookie_pair, 'Origin': base})
        assert st == 200, st
        st, _, _ = http_req(base, 'GET', '/admin/api/overview', headers={'Cookie': cookie_pair})
        assert st == 401, st

        print('PASS: OmniVault v1.3.0 3-way split auth & HttpOnly cookie admin suite')
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    run()
    run_split_auth_test()

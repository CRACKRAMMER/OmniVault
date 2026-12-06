"""Multi-user, Mock Citadel IdP, Fine-Grained ACL, and Security Regression Suite for OmniVault OBLP v1."""
import datetime
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get('OMNI_VAULT_BINARY', ROOT / 'target/debug/omni-vault'))

sys.path.insert(0, str(ROOT / 'tests'))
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
        res = opener.open(req, timeout=15)
    except urllib.error.HTTPError as err:
        res = err
    with res:
        raw = res.read()
        rh = {k.lower(): v for k, v in res.headers.items()}
        if raw_bytes:
            return res.status, raw, rh
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = raw.decode('utf-8', errors='replace')
        return res.status, parsed, rh


def upload_book(
    base: str,
    token: str,
    filename: str,
    content: bytes,
    visibility: str = 'private',
    library_id: str | None = None,
    endpoint: str = '/protocol/v1/books/upload',
):
    boundary = '----MockCitadelUploadBound'
    fields = f'--{boundary}\r\nContent-Disposition: form-data; name="visibility"\r\n\r\n{visibility}\r\n'
    if library_id:
        fields += f'--{boundary}\r\nContent-Disposition: form-data; name="library_id"\r\n\r\n{library_id}\r\n'
    payload = (
        fields
        + f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        + f'Content-Type: application/octet-stream\r\n\r\n'
    ).encode() + content + f'\r\n--{boundary}--\r\n'.encode()
    return http_req(
        base,
        'POST',
        endpoint,
        token=token,
        body=payload,
        headers={'Content-Type': f'multipart/form-data; boundary={boundary}'},
    )


class MockCitadelServer:
    """In-memory Mock Citadel server implementing `/internal/v1/apps/register` & `/internal/v1/auth/introspect`."""

    def __init__(self, internal_secret: str, hmac_secret: str):
        self.internal_secret = internal_secret
        self.hmac_secret = hmac_secret
        self.registered_apps: list[dict] = []
        self.tokens: dict[str, dict] = {}
        self.introspect_calls: list[str] = []
        self.port = free_port()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                auth = self.headers.get('Authorization', '')
                if auth != f'Bearer {parent.internal_secret}':
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get('Content-Length', '0'))
                payload = json.loads(self.rfile.read(length) or b'{}')

                if self.path == '/internal/v1/apps/register':
                    parent.registered_apps.append(payload)
                    body = json.dumps({
                        'app_id': payload['app_id'],
                        'oauth_client_id': f"cit_app_{payload['app_id']}",
                        'login_policy': 'open',
                    }).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == '/internal/v1/auth/introspect':
                    tok = payload.get('token', '')
                    parent.introspect_calls.append(tok)
                    info = parent.tokens.get(tok)
                    body = json.dumps(info if info else {'active': False}).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.end_headers()

        self._httpd = ThreadingHTTPServer(('127.0.0.1', self.port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    def sign_forward_auth(
        self,
        user_id: str,
        email: str,
        name: str,
        global_role: str,
        app_role: str,
        permissions: str,
        ts: int | None = None,
        app_id: str = 'omnivault',
        allow_admin: bool = True,
    ) -> dict[str, str]:
        now = int(time.time()) if ts is None else ts
        allow_str = 'true' if allow_admin else 'false'
        canonical = (
            f'v2\n{now}\n{app_id}\n{user_id}\n{email}\n{name}\n'
            f'{global_role}\n{app_role}\n{allow_str}\n{permissions}'
        )
        sig = 'v2=' + hmac.new(self.hmac_secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        return {
            'X-Citadel-User-ID': user_id,
            'X-Citadel-Email': email,
            'X-Citadel-Name': name,
            'X-Citadel-Global-Role': global_role,
            'X-Citadel-App-ID': app_id,
            'X-Citadel-App-Role': app_role,
            'X-Citadel-Allow-Admin': allow_str,
            'X-Citadel-Permissions': permissions,
            'X-Citadel-Timestamp': str(now),
            'X-Citadel-Signature': sig,
        }


class OmniVaultRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='omnivault-oblp-reg-'))
        self.storage = self.tmp / 'books'
        self.storage.mkdir()
        self.internal_secret = 'citadel-internal-test-secret'
        self.hmac_secret = 'citadel-hmac-test-secret'
        self.citadel = MockCitadelServer(self.internal_secret, self.hmac_secret).start()

        future_exp = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        ).strftime('%Y-%m-%dT%H:%M:%SZ')
        short_exp = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)
        ).strftime('%Y-%m-%dT%H:%M:%SZ')

        self.citadel.tokens = {
            'cit_at_alice': {
                'active': True,
                'token_kind': 'oauth',
                'user': {'id': 'user-alice', 'email': 'alice@example.com', 'name': 'Alice', 'global_role': 'user'},
                'app_id': 'omnivault',
                'allow_login': True,
                'allow_admin': False,
                'app_role': 'viewer',
                'scopes': ['books:read', 'books:upload_private', 'sync:rw'],
                'expires_at': future_exp,
            },
            'cit_at_bob': {
                'active': True,
                'token_kind': 'oauth',
                'user': {'id': 'user-bob', 'email': 'bob@example.com', 'name': 'Bob', 'global_role': 'user'},
                'app_id': 'omnivault',
                'allow_login': True,
                'allow_admin': False,
                'app_role': 'viewer',
                'scopes': ['books:read', 'books:upload_private', 'sync:rw'],
                'expires_at': future_exp,
            },
            'cit_at_librarian': {
                'active': True,
                'token_kind': 'oauth',
                'user': {'id': 'user-lib', 'email': 'lib@example.com', 'name': 'Librarian', 'global_role': 'user'},
                'app_id': 'omnivault',
                'allow_login': True,
                'allow_admin': True,
                'app_role': 'librarian',
                'scopes': ['books:read', 'books:write_public', 'sync:rw', 'vault:scan'],
                'expires_at': future_exp,
            },
            'cit_pat_admin': {
                'active': True,
                'token_kind': 'pat',
                'user': {'id': 'user-admin', 'email': 'admin@example.com', 'name': 'Admin', 'global_role': 'super_admin'},
                'app_id': 'omnivault',
                'allow_login': True,
                'allow_admin': True,
                'app_role': 'admin',
                'scopes': ['admin:*', 'books:read', 'books:upload_private', 'books:write_public', 'sync:rw', 'vault:scan', 'vault:backup', 'vault:trash'],
                'expires_at': future_exp,
            },
            'cit_at_short': {
                'active': True,
                'token_kind': 'oauth',
                'user': {'id': 'user-short', 'email': 's@example.com', 'name': 'Short', 'global_role': 'user'},
                'app_id': 'omnivault',
                'allow_login': True,
                'allow_admin': False,
                'app_role': 'viewer',
                'scopes': ['books:read'],
                'expires_at': short_exp,
            },
        }

        self.port = free_port()
        self.base = f'http://127.0.0.1:{self.port}'
        env = {k: v for k, v in os.environ.items() if not k.startswith('OMNI_') and not k.startswith('CITADEL_')}
        self.proc = subprocess.Popen(
            [
                str(BINARY),
                '--host', '127.0.0.1',
                '--port', str(self.port),
                '--storage', str(self.storage),
                '--enable-ftp',
                '--auth-max-failures', '5',
                '--citadel-internal-url', f'http://127.0.0.1:{self.citadel.port}',
                '--citadel-public-url', 'https://admin.example.com',
                '--citadel-internal-secret', self.internal_secret,
                '--citadel-header-hmac-secret', self.hmac_secret,
                '--citadel-brand-name', 'ExampleIDP',
                '--citadel-app-public-url', 'https://read.example.com',
                '--vault-public-url', 'https://library.example.com',
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(120):
            try:
                st, _, _ = http_req(self.base, 'GET', '/healthz')
                if st == 200:
                    break
            except OSError:
                pass
            time.sleep(0.05)

    def tearDown(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        self.citadel.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_citadel_self_registration_and_discovery(self):
        for _ in range(40):
            if self.citadel.registered_apps:
                break
            time.sleep(0.05)
        self.assertTrue(len(self.citadel.registered_apps) >= 1)
        reg = self.citadel.registered_apps[0]
        self.assertEqual(reg['app_id'], 'omnivault')
        self.assertEqual(reg['icon_url'], 'https://library.example.com/brand/icon.svg')
        self.assertEqual(reg['public_url'], 'https://read.example.com')
        self.assertEqual(reg['api_origin'], 'https://library.example.com')
        roles = {r['role']: r['permissions'] for r in reg['defined_roles']}
        self.assertEqual(roles['viewer'], ['books:read', 'sync:rw'])
        self.assertNotIn('books:upload_private', roles['viewer'])
        self.assertIn('vault:scan', roles['librarian'])
        self.assertIn('vault:backup', roles['admin'])

        st, disc, _ = http_req(self.base, 'GET', '/.well-known/omnireader')
        self.assertEqual(st, 200)
        self.assertIsNone(disc['server']['admin_console_url'])
        oauth = [a for a in disc['auth'] if a['type'] == 'oauth2_pkce'][0]
        self.assertEqual(oauth['label'], 'ExampleIDP 账号登录')
        self.assertEqual(oauth['revoke_url'], 'https://admin.example.com/oauth/revoke')
        self.assertEqual(
            oauth['scopes'],
            ['profile', 'email', 'books:read', 'sync:rw'],
        )
        self.assertFalse(oauth['supports_signup'])

    def _setup_mode_b_libraries(self):
        # Ensure users exist in local mirror and configure Mode B per-library grants
        for tok in ('cit_at_alice', 'cit_at_bob', 'cit_at_librarian'):
            st, _, _ = http_req(self.base, 'GET', '/protocol/v1/auth/me', token=tok)
            self.assertEqual(st, 200)

        st, _, _ = http_req(
            self.base,
            'POST',
            '/admin/api/libraries/lib_public/grants',
            token='cit_pat_admin',
            body={'user_id': 'user-lib', 'role': 'manager'},
        )
        self.assertEqual(st, 200)

        st, alice_lib, _ = http_req(
            self.base,
            'POST',
            '/admin/api/libraries',
            token='cit_pat_admin',
            body={'name': 'Alice Private Shelf', 'visibility': 'private', 'allow_client_upload': True},
        )
        self.assertEqual(st, 201)
        st, _, _ = http_req(
            self.base,
            'POST',
            f"/admin/api/libraries/{alice_lib['id']}/grants",
            token='cit_pat_admin',
            body={'user_id': 'user-alice', 'role': 'contributor'},
        )
        self.assertEqual(st, 200)
        return alice_lib['id']

    def test_02_multi_user_isolation_dedup_custom_cover_and_zero_ref_gc(self):
        alice_lib_id = self._setup_mode_b_libraries()

        # Reader cannot upload public books
        st, _, _ = upload_book(
            self.base, 'cit_at_alice', 'nope.txt', b'hello public', visibility='public', library_id='lib_public'
        )
        self.assertEqual(st, 403)

        # Alice uploads her own private copy into her contributor library first
        shared_bytes = b'Shared literary classic bytes for dedup test'
        st, alice_priv, _ = upload_book(
            self.base, 'cit_at_alice', 'my-copy.txt', shared_bytes, visibility='private', library_id=alice_lib_id
        )
        self.assertEqual(st, 201)
        self.assertEqual(alice_priv['visibility'], 'private')

        # Librarian uploads exact same bytes into lib_public -> distinct logical book (no cross-library leak),
        # while deduplicating the underlying physical blob!
        st, pub_book, _ = upload_book(
            self.base,
            'cit_at_librarian',
            'classic.txt',
            shared_bytes,
            visibility='public',
            library_id='lib_public',
            endpoint='/admin/api/books/upload',
        )
        self.assertEqual(st, 201)
        self.assertEqual(pub_book['visibility'], 'public')
        self.assertNotEqual(alice_priv['id'], pub_book['id'])

        # Verify physical_bytes == size of 1 copy while logical_bytes == 2 copies
        st, ov, _ = http_req(self.base, 'GET', '/admin/api/overview', token='cit_pat_admin')
        self.assertEqual(st, 200)
        self.assertEqual(ov['stats']['blob_count'], 1)
        self.assertEqual(ov['stats']['physical_bytes'], len(shared_bytes))
        self.assertEqual(ov['stats']['logical_bytes'], len(shared_bytes) * 2)

        # Alice uploads another private book -> Bob must get 404 on book/content/cover
        st, secret_book, _ = upload_book(
            self.base, 'cit_at_alice', 'diary.txt', b'Alice private diary', visibility='private', library_id=alice_lib_id
        )
        self.assertEqual(st, 201)
        st, _, _ = http_req(self.base, 'GET', f"/protocol/v1/books/{secret_book['id']}", token='cit_at_bob')
        self.assertEqual(st, 404)
        st, _, _ = http_req(self.base, 'GET', f"/protocol/v1/books/{secret_book['id']}/content", token='cit_at_bob', raw_bytes=True)
        self.assertEqual(st, 404)

        # Alice overrides cover on her private copy -> MUST NOT pollute public book's cover!
        st, _, _ = http_req(
            self.base,
            'PUT',
            f"/protocol/v1/books/{alice_priv['id']}/cover",
            token='cit_at_alice',
            body=b'\x89PNG\r\n\x1a\nalice-custom-cover',
            headers={'Content-Type': 'image/png'},
        )
        self.assertEqual(st, 200)
        st, _, _ = http_req(self.base, 'GET', f"/protocol/v1/books/{pub_book['id']}/cover", token='cit_at_bob', raw_bytes=True)
        self.assertEqual(st, 404)  # public copy still has no cover!

        # Soft-delete & purge Alice's private copy -> shared physical blob MUST survive because public book still references it!
        st, _, _ = http_req(self.base, 'DELETE', f"/protocol/v1/books/{alice_priv['id']}", token='cit_at_alice')
        self.assertEqual(st, 200)
        st, purge1, _ = http_req(self.base, 'DELETE', f"/admin/api/trash/{alice_priv['id']}", token='cit_pat_admin')
        self.assertEqual(st, 200)
        self.assertFalse(purge1['blob_deleted'])

        # Public copy content is still 100% readable by Bob!
        st, raw_pub, _ = http_req(self.base, 'GET', f"/protocol/v1/books/{pub_book['id']}/content", token='cit_at_bob', raw_bytes=True)
        self.assertEqual(st, 200)
        self.assertEqual(raw_pub, shared_bytes)

        # Now delete & purge public copy too -> zero references left -> physical blob deleted!
        st, _, _ = http_req(self.base, 'DELETE', f"/admin/api/books/{pub_book['id']}", token='cit_at_librarian')
        self.assertEqual(st, 200)
        st, purge2, _ = http_req(self.base, 'DELETE', f"/admin/api/trash/{pub_book['id']}", token='cit_pat_admin')
        self.assertEqual(st, 200)
        self.assertTrue(purge2['blob_deleted'])

    def test_03_per_user_sync_isolation_and_o1_catalog_version(self):
        alice_lib_id = self._setup_mode_b_libraries()
        st, pub_book, _ = upload_book(
            self.base,
            'cit_at_librarian',
            'common.txt',
            b'Common text',
            visibility='public',
            library_id='lib_public',
            endpoint='/admin/api/books/upload',
        )
        self.assertEqual(st, 201)
        now = int(time.time() * 1000)

        # Alice syncs progress 0.75 + highlight on the shared public book
        st, s_alice, _ = http_req(
            self.base,
            'POST',
            '/protocol/v1/sync',
            token='cit_at_alice',
            body={
                'device_id': 'alice-pc',
                'device_name': 'Alice PC',
                'since_seq': 0,
                'changes': {
                    'reading_progress': [{
                        'book_key': pub_book['book_key'],
                        'locator': {'schema_version': 1, 'chapterIndex': 0, 'blockIndex': 5, 'charOffset': 0, 'blockProgress': 0.75, 'percentage': 0.75},
                        'percentage': 0.75,
                        'device_id': 'alice-pc',
                        'device_name': 'Alice PC',
                        'updated_at': now,
                    }],
                },
            },
        )
        self.assertEqual(st, 200)

        # Bob syncs from 0 -> MUST NOT see Alice's progress, and sees the shared public_catalog_seq!
        st, s_bob, _ = http_req(
            self.base,
            'POST',
            '/protocol/v1/sync',
            token='cit_at_bob',
            body={'device_id': 'bob-pc', 'device_name': 'Bob PC', 'since_seq': 0, 'changes': {}},
        )
        self.assertEqual(st, 200)
        self.assertEqual(s_bob['deltas']['reading_progress'], [])
        pub_seq_before = s_bob['public_catalog_seq']
        bob_user_seq_before = s_bob['user_catalog_seq']

        # Alice uploads a private book -> Bob's user_catalog_seq is untouched and Bob cannot see the private book
        st, alice_only, _ = upload_book(
            self.base, 'cit_at_alice', 'alice-only.txt', b'Alice only', visibility='private', library_id=alice_lib_id
        )
        self.assertEqual(st, 201)
        st, s_bob2, _ = http_req(
            self.base,
            'POST',
            '/protocol/v1/sync',
            token='cit_at_bob',
            body={'device_id': 'bob-pc', 'device_name': 'Bob PC', 'since_seq': 0, 'changes': {}},
        )
        self.assertEqual(s_bob2['user_catalog_seq'], bob_user_seq_before)
        st, bob_books, _ = http_req(self.base, 'GET', '/protocol/v1/books', token='cit_at_bob')
        self.assertEqual(st, 200)
        self.assertNotIn(alice_only['id'], [b['id'] for b in bob_books['items']])
        pub_seq_before_edit = s_bob2['public_catalog_seq']

        # Librarian edits public book -> O(1) bumps public_catalog_seq seen immediately by Bob!
        st, _, _ = http_req(
            self.base,
            'PATCH',
            f"/admin/api/books/{pub_book['id']}",
            token='cit_at_librarian',
            body={'title': 'Updated Public Classic'},
        )
        self.assertEqual(st, 200)
        st, s_bob3, _ = http_req(
            self.base,
            'POST',
            '/protocol/v1/sync',
            token='cit_at_bob',
            body={'device_id': 'bob-pc', 'device_name': 'Bob PC', 'since_seq': 0, 'changes': {}},
        )
        self.assertGreater(s_bob3['public_catalog_seq'], pub_seq_before_edit)

    def test_04_fine_grained_admin_acl_and_forward_auth_hmac(self):
        # Reader denied on all admin routes
        st, _, _ = http_req(self.base, 'GET', '/admin/api/overview', token='cit_at_alice')
        self.assertEqual(st, 403)

        # Librarian (has vault:scan & books:write_public, NOT vault:backup / vault:trash / admin:*)
        st, _, _ = http_req(self.base, 'GET', '/admin/api/overview', token='cit_at_librarian')
        self.assertEqual(st, 200)
        st, _, _ = http_req(self.base, 'POST', '/admin/api/scan', token='cit_at_librarian')
        self.assertEqual(st, 200)
        st, _, _ = http_req(self.base, 'GET', '/admin/api/backups', token='cit_at_librarian')
        self.assertEqual(st, 403)
        st, _, _ = http_req(self.base, 'GET', '/admin/api/trash', token='cit_at_librarian')
        self.assertEqual(st, 403)
        st, _, _ = http_req(self.base, 'GET', '/admin/api/sessions', token='cit_at_librarian')
        self.assertEqual(st, 403)

        # ForwardAuth HMAC headers accepted on GET, rejected on forged signature, CSRF checked on POST
        fa_headers = self.citadel.sign_forward_auth(
            'user-lib', 'lib@example.com', 'Librarian', 'user', 'librarian', 'books:write_public,vault:scan'
        )
        st, _, _ = http_req(self.base, 'GET', '/admin/api/overview', headers=fa_headers)
        self.assertEqual(st, 200)

        # Mutating ForwardAuth POST without matching Origin rejected (CSRF)
        st, _, _ = http_req(
            self.base,
            'POST',
            '/admin/api/scan',
            headers={**fa_headers, 'Origin': 'https://evil.example'},
        )
        self.assertEqual(st, 403)

        # Mutating ForwardAuth POST with matching Citadel Public Origin succeeds
        st, _, _ = http_req(
            self.base,
            'POST',
            '/admin/api/scan',
            headers={**fa_headers, 'Origin': 'https://admin.example.com'},
        )
        self.assertEqual(st, 200)

        # Forged signature rejected
        bad_headers = {**fa_headers, 'X-Citadel-Signature': 'v1=' + '0' * 64}
        st, _, _ = http_req(self.base, 'GET', '/admin/api/overview', headers=bad_headers)
        self.assertEqual(st, 401)

    def test_05_introspect_cache_ttl_and_inactive_no_cache(self):
        # Unknown/inactive token is NOT cached -> once activated in Citadel, it immediately works!
        st, _, _ = http_req(self.base, 'GET', '/protocol/v1/auth/me', token='cit_at_newbie')
        self.assertEqual(st, 401)
        self.citadel.tokens['cit_at_newbie'] = {
            'active': True,
            'token_kind': 'oauth',
            'user': {'id': 'user-new', 'email': 'n@example.com', 'name': 'Newbie', 'global_role': 'user'},
            'app_id': 'omnivault',
            'allow_login': True,
            'allow_admin': False,
            'app_role': 'reader',
            'scopes': ['books:read'],
        }
        st, me, _ = http_req(self.base, 'GET', '/protocol/v1/auth/me', token='cit_at_newbie')
        self.assertEqual(st, 200)
        self.assertEqual(me['user']['id'], 'user-new')

        # Short-lived token (2s remaining) expires after 2s even though max cache TTL is 30s!
        st, _, _ = http_req(self.base, 'GET', '/protocol/v1/auth/me', token='cit_at_short')
        self.assertEqual(st, 200)
        time.sleep(2.3)
        st, _, _ = http_req(self.base, 'GET', '/protocol/v1/auth/me', token='cit_at_short')
        self.assertEqual(st, 401)

    def test_06_ftp_ssrf_block_and_auth_rate_limit(self):
        # Reader without books:write_public is denied on /protocol/v1/fetch
        st, _, _ = http_req(
            self.base,
            'POST',
            '/protocol/v1/fetch',
            token='cit_at_alice',
            body={'url': 'ftp://127.0.0.1:2121/secret.txt'},
        )
        self.assertEqual(st, 403)

        # Private loopback FTP is blocked by default even for admin/librarian callers
        st, body, _ = http_req(
            self.base,
            'POST',
            '/protocol/v1/fetch',
            token='cit_pat_admin',
            body={'url': 'ftp://127.0.0.1:2121/secret.txt'},
        )
        self.assertEqual(st, 400)
        self.assertIn('private', body['error']['message'].lower())

        # Brute force triggers 429 + Retry-After
        got_429 = False
        for _ in range(7):
            st, body, hdrs = http_req(self.base, 'GET', '/protocol/v1/books', token='cit_at_wrong')
            if st == 429:
                got_429 = True
                self.assertEqual(body['error']['code'], 'rate_limited')
                self.assertEqual(hdrs.get('retry-after'), '60')
                break
        self.assertTrue(got_429)


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""End-to-end verification suite for OmniVault v1.5.0:
- Multi-Storage Pool Registry CRUD, AES-256-GCM credential encryption at rest, SSRF/IMDS guard
- Real AWS Signature Version 4 verification against two in-process Mock-S3 servers (s3_a & s3_b)
- Direct upload to S3/R2 pool, 302 presigned URL direct download, ?delivery=proxy & Range streaming
- Cover proxy streaming from S3/R2 & remote metadata re-extraction
- Per-library storage pool binding override
- Live cross-storage transfers (local -> s3_a -> s3_b -> local) with SHA-256 verification & cleanup
- Non-empty pool delete protection (409) & empty pool deletion (200)
- Lightweight Manifest v4 backups with automatic remote gzipped SQLite sync & HEAD integrity verify
- Permanent trash purge GC cleaning up remote S3/R2 objects
"""

import gzip
import hashlib
import hmac
import http.server
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get(
    "OMNI_VAULT_BINARY",
    os.path.join(ROOT, "target", "debug", "omni-vault"),
)

# Clear proxy env vars so local loopback traffic never hits an HTTP proxy
for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
    os.environ.pop(k, None)
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0"
    b"\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def aws_uri_encode(val: str, encode_slash: bool = True) -> str:
    safe = "-_.~" if encode_slash else "-_.~/"
    return urllib.parse.quote(val, safe=safe)


def hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sigv4_signing_key(secret: str, date_stamp: str, region: str) -> bytes:
    k_date = hmac_sha256(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = hmac_sha256(k_date, region)
    k_service = hmac_sha256(k_region, "s3")
    return hmac_sha256(k_service, "aws4_request")


class MockS3Server:
    """In-process S3/R2 mock server with full AWS SigV4 header & presigned query signature validation."""

    def __init__(self, bucket: str, access_key: str, secret_key: str, region: str = "auto"):
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.objects = {}  # key -> (bytes, content_type)
        self.lock = threading.Lock()
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _parse_key(self):
                parsed = urllib.parse.urlsplit(self.path)
                raw_path = parsed.path
                prefix = f"/{parent.bucket}/"
                if not raw_path.startswith(prefix):
                    return None, parsed
                key = urllib.parse.unquote(raw_path[len(prefix):])
                return key, parsed

            def _verify_sigv4(self, method: str, parsed, body: bytes):
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                # Case 1: Query presigned URL (GET/HEAD)
                if "X-Amz-Signature" in qs:
                    algo = qs.get("X-Amz-Algorithm", [""])[0]
                    cred = qs.get("X-Amz-Credential", [""])[0]
                    amz_date = qs.get("X-Amz-Date", [""])[0]
                    signed_headers = qs.get("X-Amz-SignedHeaders", [""])[0]
                    provided_sig = qs.get("X-Amz-Signature", [""])[0]
                    if algo != "AWS4-HMAC-SHA256":
                        return False, "bad presign algorithm"
                    parts = cred.split("/")
                    if len(parts) != 5 or parts[0] != parent.access_key or parts[2] != parent.region or parts[3] != "s3":
                        return False, f"bad presign credential {cred}"
                    date_stamp = parts[1]
                    # Rebuild canonical query excluding X-Amz-Signature
                    pairs = []
                    for k, vals in qs.items():
                        if k == "X-Amz-Signature":
                            continue
                        for v in vals:
                            pairs.append((aws_uri_encode(k, True), aws_uri_encode(v, True)))
                    pairs.sort()
                    canonical_qs = "&".join(f"{k}={v}" for k, v in pairs)
                    host = self.headers.get("Host", f"127.0.0.1:{parent.port}")
                    canonical_headers = f"host:{host}\n"
                    canonical_req = (
                        f"{method}\n{parsed.path}\n{canonical_qs}\n"
                        f"{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
                    )
                    scope = f"{date_stamp}/{parent.region}/s3/aws4_request"
                    sts = (
                        f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
                        f"{hashlib.sha256(canonical_req.encode()).hexdigest()}"
                    )
                    key = sigv4_signing_key(parent.secret_key, date_stamp, parent.region)
                    expected_sig = hmac.new(key, sts.encode(), hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(provided_sig, expected_sig):
                        return False, f"presign signature mismatch: {provided_sig} != {expected_sig}"
                    return True, ""

                # Case 2: Header-signed SigV4
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("AWS4-HMAC-SHA256 "):
                    return False, "missing AWS4-HMAC-SHA256 auth header"
                kv = {}
                for part in auth[len("AWS4-HMAC-SHA256 "):].split(","):
                    k, _, v = part.strip().partition("=")
                    kv[k] = v
                cred = kv.get("Credential", "")
                signed_headers = kv.get("SignedHeaders", "")
                provided_sig = kv.get("Signature", "")
                parts = cred.split("/")
                if len(parts) != 5 or parts[0] != parent.access_key or parts[2] != parent.region or parts[3] != "s3":
                    return False, f"bad header credential {cred}"
                date_stamp = parts[1]
                amz_date = self.headers.get("x-amz-date", "")
                payload_hash = self.headers.get("x-amz-content-sha256", "")
                if payload_hash != "UNSIGNED-PAYLOAD":
                    actual_hash = hashlib.sha256(body).hexdigest()
                    if payload_hash != actual_hash:
                        return False, "payload sha256 mismatch"
                header_lines = []
                for h in signed_headers.split(";"):
                    val = self.headers.get(h, "").strip()
                    header_lines.append(f"{h}:{val}\n")
                canonical_headers = "".join(header_lines)
                pairs = []
                for k, vals in qs.items():
                    for v in vals:
                        pairs.append((aws_uri_encode(k, True), aws_uri_encode(v, True)))
                pairs.sort()
                canonical_qs = "&".join(f"{k}={v}" for k, v in pairs)
                canonical_req = (
                    f"{method}\n{parsed.path}\n{canonical_qs}\n"
                    f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
                )
                scope = f"{date_stamp}/{parent.region}/s3/aws4_request"
                sts = (
                    f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
                    f"{hashlib.sha256(canonical_req.encode()).hexdigest()}"
                )
                key = sigv4_signing_key(parent.secret_key, date_stamp, parent.region)
                expected_sig = hmac.new(key, sts.encode(), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(provided_sig, expected_sig):
                    return False, f"header signature mismatch: {provided_sig} != {expected_sig}"
                return True, ""

            def _send(self, status: int, body: bytes = b"", headers=None):
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                key, parsed = self._parse_key()
                if key is None:
                    return self._send(404, b"NoSuchBucket")
                ok, err = self._verify_sigv4("PUT", parsed, body)
                if not ok:
                    return self._send(403, err.encode())
                ct = self.headers.get("Content-Type", "application/octet-stream")
                with parent.lock:
                    parent.objects[key] = (body, ct)
                etag = '"' + hashlib.md5(body).hexdigest() + '"'
                self._send(200, b"", {"ETag": etag})

            def do_HEAD(self):
                key, parsed = self._parse_key()
                if key is None:
                    return self._send(404)
                ok, err = self._verify_sigv4("HEAD", parsed, b"")
                if not ok:
                    return self._send(403, err.encode())
                with parent.lock:
                    entry = parent.objects.get(key)
                if entry is None:
                    return self._send(404)
                data, ct = entry
                etag = '"' + hashlib.md5(data).hexdigest() + '"'
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("ETag", etag)
                self.end_headers()

            def do_GET(self):
                key, parsed = self._parse_key()
                if key is None:
                    return self._send(404, b"NoSuchBucket")
                ok, err = self._verify_sigv4("GET", parsed, b"")
                if not ok:
                    return self._send(403, err.encode())
                with parent.lock:
                    entry = parent.objects.get(key)
                if entry is None:
                    return self._send(404, b"NoSuchKey")
                data, ct = entry
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                headers = {
                    "Content-Type": qs.get("response-content-type", [ct])[0],
                    "ETag": '"' + hashlib.md5(data).hexdigest() + '"',
                    "Accept-Ranges": "bytes",
                }
                if "response-content-disposition" in qs:
                    headers["Content-Disposition"] = qs["response-content-disposition"][0]
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    spec = rng[len("bytes="):]
                    start_s, _, end_s = spec.partition("-")
                    start = int(start_s) if start_s else 0
                    end = int(end_s) if end_s else len(data) - 1
                    end = min(end, len(data) - 1)
                    chunk = data[start : end + 1]
                    headers["Content-Range"] = f"bytes {start}-{end}/{len(data)}"
                    return self._send(206, chunk, headers)
                self._send(200, data, headers)

            def do_DELETE(self):
                key, parsed = self._parse_key()
                if key is None:
                    return self._send(404, b"NoSuchBucket")
                ok, err = self._verify_sigv4("DELETE", parsed, b"")
                if not ok:
                    return self._send(403, err.encode())
                with parent.lock:
                    parent.objects.pop(key, None)
                self._send(204, b"")

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


DEFAULT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
NO_REDIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def api_req(method, url, body=None, headers=None, follow_redirects=True):
    hdrs = dict(headers or {})
    data = None
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, (bytes, bytearray)):
        data = bytes(body)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = DEFAULT_OPENER if follow_redirects else NO_REDIRECT_OPENER
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def multipart_upload(url, token, filename, content_bytes, library_ids=None):
    boundary = "----OmniVaultV15TestBoundary"
    parts = []
    if library_ids is not None:
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="library_ids"\r\n\r\n'
            f"{json.dumps(library_ids)}\r\n".encode("utf-8")
        )
    parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        + content_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(parts)
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    return api_req("POST", url, body=body, headers=headers)


def wait_health(base_url, proc, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"omni-vault exited early ({proc.returncode}): {proc.stderr.read().decode()}")
        try:
            code, _, _ = api_req("GET", f"{base_url}/healthz")
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for /healthz")


def wait_transfer_done(base_url, admin_headers, job_id, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, _, raw = api_req("GET", f"{base_url}/admin/api/storage/transfers", headers=admin_headers)
        assert code == 200, f"list transfers failed: {code} {raw}"
        jobs = json.loads(raw)["jobs"]
        found = next((j for j in jobs if j["id"] == job_id), None)
        assert found is not None, f"transfer {job_id} missing"
        if found["status"] != "running":
            return found
        time.sleep(0.15)
    raise RuntimeError(f"Transfer {job_id} timed out")


class MockCitadelServer:
    """Minimal Citadel introspect mock so protocol write endpoints (e.g. PUT /cover) run as primary admin."""

    def __init__(self, admin_token: str):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.admin_token = admin_token
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path == "/internal/v1/apps/register":
                    payload = {"ok": True}
                elif self.path == "/internal/v1/auth/introspect":
                    tok = body.get("token", "")
                    if tok == parent.admin_token:
                        payload = {
                            "active": True,
                            "token_kind": "access",
                            "allow_login": True,
                            "allow_admin": True,
                            "app_role": "admin",
                            "scopes": [
                                "profile", "email", "books:read", "books:write_public",
                                "sync:rw", "vault:scan", "vault:backup", "vault:trash",
                            ],
                            "user": {
                                "id": "usr_v15_admin",
                                "email": "admin@example.com",
                                "name": "V15 Admin",
                                "global_role": "super_admin",
                            },
                        }
                    else:
                        payload = {"active": False}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def main():
    assert os.path.isfile(BIN), f"Build omni-vault first: {BIN}"
    admin_token = "cit_at_v15_super_admin"
    catalog_token = admin_token
    citadel = MockCitadelServer(admin_token)
    s3_a = MockS3Server("books-a", "AKIA_MOCK_POOL_A_001", "SECRET_MOCK_POOL_A_XYZ987654321", "auto")
    s3_b = MockS3Server("books-b", "AKIA_MOCK_POOL_B_002", "SECRET_MOCK_POOL_B_UVW123456789", "us-east-1")

    tmpdir = tempfile.mkdtemp(prefix="omnivault-v15-test-")
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    master_key_hex = "0123456789abcdef" * 4  # 64 hex chars = 32 bytes

    env = os.environ.copy()
    env["OMNI_STORAGE_MASTER_KEY"] = master_key_hex

    proc = subprocess.Popen(
        [
            BIN,
            "--storage", tmpdir,
            "--host", "127.0.0.1",
            "--port", str(port),
            "--citadel-internal-url", citadel.url,
            "--citadel-internal-secret", "mock-citadel-secret",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        wait_health(base_url, proc)
        admin_h = {"Authorization": f"Bearer {admin_token}"}
        cat_h = {"Authorization": f"Bearer {catalog_token}"}

        # 1. Verify initial storage pool state (only built-in 'local')
        code, _, raw = api_req("GET", f"{base_url}/admin/api/storage/backends", headers=admin_h)
        assert code == 200, f"list backends failed: {code} {raw}"
        pools = json.loads(raw)["backends"]
        assert len(pools) == 1 and pools[0]["id"] == "local" and pools[0]["is_default"] is True

        # 2. Verify SSRF/IMDS guard rejects cloud metadata and embedded credentials
        for bad_ep in (
            "http://169.254.169.254",
            "http://metadata.google.internal",
            "https://user:pass@r2.example.com",
        ):
            code, _, _ = api_req(
                "POST",
                f"{base_url}/admin/api/storage/backends",
                body={
                    "name": "Bad Pool",
                    "endpoint": bad_ep,
                    "bucket": "bad-bucket",
                    "access_key_id": "AK_BAD",
                    "secret_access_key": "SK_BAD",
                },
                headers=admin_h,
            )
            assert code == 400, f"Expected 400 for blocked endpoint {bad_ep}, got {code}"

        # 3. Register s3_a (default + backup target + presign_redirect) and s3_b (proxy_stream)
        code, _, raw = api_req(
            "POST",
            f"{base_url}/admin/api/storage/backends",
            body={
                "name": "Mock R2 Pool A",
                "endpoint": s3_a.url,
                "region": "auto",
                "bucket": "books-a",
                "key_prefix": "vault-prod",
                "force_path_style": True,
                "delivery_mode": "presign_redirect",
                "presign_ttl_secs": 120,
                "access_key_id": s3_a.access_key,
                "secret_access_key": s3_a.secret_key,
                "is_default": True,
                "is_backup_target": True,
            },
            headers=admin_h,
        )
        assert code == 201, f"create s3_a failed: {code} {raw}"
        pool_a = json.loads(raw)
        pool_a_id = pool_a["id"]
        assert pool_a["is_default"] is True and pool_a["is_backup_target"] is True
        assert s3_a.secret_key not in raw.decode()
        assert s3_a.access_key not in raw.decode()
        assert pool_a["access_key_hint"].startswith("AKIA") and pool_a["access_key_hint"].endswith("001")

        code, _, raw = api_req(
            "POST",
            f"{base_url}/admin/api/storage/backends",
            body={
                "name": "Mock S3 Pool B",
                "endpoint": s3_b.url,
                "region": "us-east-1",
                "bucket": "books-b",
                "force_path_style": True,
                "delivery_mode": "proxy_stream",
                "access_key_id": s3_b.access_key,
                "secret_access_key": s3_b.secret_key,
            },
            headers=admin_h,
        )
        assert code == 201, f"create s3_b failed: {code} {raw}"
        pool_b_id = json.loads(raw)["id"]

        # 4. Verify AES-256-GCM encryption at rest inside SQLite
        db_conn = sqlite3.connect(os.path.join(tmpdir, ".vault-v2.sqlite"))
        row = db_conn.execute(
            "SELECT access_key_id_enc, secret_access_key_enc FROM storage_backends WHERE id = ?",
            (pool_a_id,),
        ).fetchone()
        db_conn.close()
        assert row and row[0].startswith("enc:v1:") and row[1].startswith("enc:v1:")
        assert s3_a.access_key not in row[0] and s3_a.secret_key not in row[1]

        # 5. Live connectivity tests (PUT + HEAD + DELETE with strict SigV4 verification)
        for bid in ("local", pool_a_id, pool_b_id):
            code, _, raw = api_req(
                "POST", f"{base_url}/admin/api/storage/backends/{bid}/test", headers=admin_h
            )
            assert code == 200, f"test backend {bid} failed: {code} {raw}"
            res = json.loads(raw)
            assert res["ok"] is True

        # 6. Upload book to default pool (s3_a), attach custom cover, test 302 presigned redirect & proxy Range
        r2_book_bytes = b"Chapter 1\n\nCloudflare R2 multi-pool storage integration book payload!\n" * 40
        code, _, raw = multipart_upload(
            f"{base_url}/admin/api/books/upload", admin_token, "r2-direct.txt", r2_book_bytes
        )
        assert code == 201, f"upload to s3_a failed: {code} {raw}"
        book_a = json.loads(raw)
        book_a_id = book_a["id"]
        assert any(k.startswith("vault-prod/blobs/") for k in s3_a.objects), f"expected blob in s3_a: {list(s3_a.objects.keys())}"
        code, _, raw_books = api_req("GET", f"{base_url}/admin/api/books", headers=admin_h)
        assert code == 200
        row_a = next(b for b in json.loads(raw_books)["items"] if b["id"] == book_a_id)
        assert row_a["storage_backend_id"] == pool_a_id

        # Put custom PNG cover -> stored in s3_a, proxied via /cover
        code, _, raw = api_req(
            "PUT",
            f"{base_url}/protocol/v1/books/{book_a_id}/cover",
            body=TINY_PNG,
            headers={**cat_h, "Content-Type": "image/png"},
        )
        assert code == 200, f"put cover failed: {code} {raw}"
        assert any(k.startswith("vault-prod/covers/") for k in s3_a.objects)

        code, hdrs, cover_bytes = api_req(
            "GET", f"{base_url}/protocol/v1/books/{book_a_id}/cover", headers=cat_h
        )
        assert code == 200 and cover_bytes == TINY_PNG, f"cover proxy mismatch: {code}"
        assert "private" in hdrs.get("cache-control", "")

        # Admin Console same-origin cover thumbnail proxy also serves remote S3 cover bytes
        code, _, admin_cover_bytes = api_req(
            "GET", f"{base_url}/admin/api/books/{book_a_id}/cover", headers=admin_h
        )
        assert code == 200 and admin_cover_bytes == TINY_PNG, f"admin cover proxy mismatch: {code}"

        # Book content -> 302 presigned redirect to s3_a
        code, hdrs, _ = api_req(
            "GET",
            f"{base_url}/protocol/v1/books/{book_a_id}/content",
            headers=cat_h,
            follow_redirects=False,
        )
        assert code == 302, f"Expected 302 presign redirect, got {code}"
        assert hdrs.get("x-omnivault-delivery") == "presign-redirect"
        presigned_url = hdrs.get("location", "")
        assert presigned_url.startswith(f"{s3_a.url}/books-a/vault-prod/blobs/")
        assert "X-Amz-Signature=" in presigned_url

        # Follow presigned URL directly with NO OmniVault Authorization header -> MockS3 validates SigV4 query signature!
        code, _, dl_bytes = api_req("GET", presigned_url)
        assert code == 200 and dl_bytes == r2_book_bytes, f"Presigned direct download failed: {code}"

        # Explicit ?delivery=proxy with Range header -> 206 Partial Content streamed through OmniVault
        code, hdrs, part = api_req(
            "GET",
            f"{base_url}/protocol/v1/books/{book_a_id}/content?delivery=proxy",
            headers={**cat_h, "Range": "bytes=0-15"},
        )
        assert code == 206 and part == r2_book_bytes[:16], f"Proxy Range failed: {code}"
        assert hdrs.get("x-omnivault-delivery") == "proxy-stream"

        # Remote metadata re-extraction works cleanly on S3-backed book
        code, _, raw = api_req(
            "POST", f"{base_url}/admin/api/books/{book_a_id}/reextract", headers=admin_h
        )
        assert code == 200, f"reextract on S3 book failed: {code} {raw}"

        # 7. Per-library storage binding override (bind a library explicitly to 'local')
        code, _, raw = api_req(
            "POST",
            f"{base_url}/admin/api/libraries",
            body={
                "name": "Local-Bound Library",
                "visibility": "public",
                "storage_backend_id": "local",
            },
            headers=admin_h,
        )
        assert code == 201, f"create local-bound library failed: {code} {raw}"
        local_lib_id = json.loads(raw)["id"]

        local_book_bytes = b"Chapter 1\n\nBook bound explicitly to local disk pool!\n" * 20
        code, _, raw = multipart_upload(
            f"{base_url}/admin/api/books/upload",
            admin_token,
            "local-bound.txt",
            local_book_bytes,
            library_ids=[local_lib_id],
        )
        assert code == 201, f"upload to local-bound lib failed: {code} {raw}"
        book_local = json.loads(raw)
        book_local_id = book_local["id"]
        code, _, raw_books = api_req("GET", f"{base_url}/admin/api/books", headers=admin_h)
        assert code == 200
        row_local = next(b for b in json.loads(raw_books)["items"] if b["id"] == book_local_id)
        assert row_local["storage_backend_id"] == "local"

        # 8. Manifest v4 Backup: lightweight remote references + automatic gzipped SQLite sync + remote HEAD verify
        code, _, raw = api_req("POST", f"{base_url}/admin/api/backups", headers=admin_h)
        assert code == 200, f"create backup failed: {code} {raw}"
        bk = json.loads(raw)
        bk_name = bk["name"]
        assert bk["manifest_version"] == 4
        assert bk["local_blob_count"] == 1
        assert bk["remote_blob_count"] == 1
        assert bk["synced_backend_id"] == pool_a_id
        assert bk.get("remote_sync_error") is None

        db_backup_key = f"vault-prod/backups/db/{bk_name}.sqlite.gz"
        manifest_backup_key = f"vault-prod/backups/db/{bk_name}.manifest.json"
        assert db_backup_key in s3_a.objects, f"Missing gzipped DB in s3_a: {list(s3_a.objects.keys())}"
        assert manifest_backup_key in s3_a.objects
        sqlite_bytes = gzip.decompress(s3_a.objects[db_backup_key][0])
        assert sqlite_bytes.startswith(b"SQLite format 3\x00")

        code, _, raw = api_req("POST", f"{base_url}/admin/api/backups/{bk_name}/verify", headers=admin_h)
        assert code == 200, f"verify backup failed: {code} {raw}"
        ver = json.loads(raw)
        assert ver["ok"] is True and ver["checked_blobs"] == 1 and ver["db_backup_present"] is True and ver["missing"] == []

        # 9. Non-empty pool delete guard -> 409 Conflict
        code, _, _ = api_req("DELETE", f"{base_url}/admin/api/storage/backends/{pool_a_id}", headers=admin_h)
        assert code == 409, f"Expected 409 deleting non-empty pool, got {code}"

        # 10. Cross-storage transfer: local -> s3_a (keep_source=False)
        code, _, raw = api_req(
            "POST",
            f"{base_url}/admin/api/storage/transfers",
            body={
                "source_backend_id": "local",
                "target_backend_id": pool_a_id,
                "keep_source": False,
            },
            headers=admin_h,
        )
        assert code == 202, f"start local->s3_a transfer failed: {code} {raw}"
        job1 = wait_transfer_done(base_url, admin_h, json.loads(raw)["id"])
        assert job1["status"] == "completed" and job1["completed_blobs"] == 1 and job1["failed_blobs"] == 0

        # Verify local-bound book now redirects via s3_a presigned URL and downloads exact bytes
        code, hdrs, _ = api_req(
            "GET", f"{base_url}/protocol/v1/books/{book_local_id}/content", headers=cat_h, follow_redirects=False
        )
        assert code == 302
        code, _, dl_local_migrated = api_req("GET", hdrs["location"])
        assert code == 200 and dl_local_migrated == local_book_bytes

        # 11. Cross-storage transfer: s3_a -> s3_b (proxy_stream pool, keep_source=False)
        code, _, raw = api_req(
            "POST",
            f"{base_url}/admin/api/storage/transfers",
            body={
                "source_backend_id": pool_a_id,
                "target_backend_id": pool_b_id,
                "keep_source": False,
            },
            headers=admin_h,
        )
        assert code == 202, f"start s3_a->s3_b transfer failed: {code} {raw}"
        job2 = wait_transfer_done(base_url, admin_h, json.loads(raw)["id"])
        assert job2["status"] == "completed" and job2["completed_blobs"] == 2 and job2["failed_blobs"] == 0

        # Source book blobs & cover in s3_a should be cleaned up; s3_b now holds both books + cover
        assert not any(k.startswith("vault-prod/blobs/") for k in s3_a.objects)
        assert not any(k.startswith("vault-prod/covers/") for k in s3_a.objects)
        assert sum(1 for k in s3_b.objects if k.startswith("blobs/")) == 2
        assert sum(1 for k in s3_b.objects if k.startswith("covers/")) == 1

        # Pool B is configured as proxy_stream -> GET /content streams 200 directly via OmniVault
        code, hdrs, dl_b = api_req(
            "GET", f"{base_url}/protocol/v1/books/{book_a_id}/content", headers=cat_h, follow_redirects=False
        )
        assert code == 200 and dl_b == r2_book_bytes
        assert hdrs.get("x-omnivault-delivery") == "proxy-stream"

        # Cover also still works cleanly from s3_b
        code, _, cover_b = api_req(
            "GET", f"{base_url}/protocol/v1/books/{book_a_id}/cover", headers=cat_h
        )
        assert code == 200 and cover_b == TINY_PNG

        # 12. Cross-storage transfer back: s3_b -> local (keep_source=False)
        code, _, raw = api_req(
            "POST",
            f"{base_url}/admin/api/storage/transfers",
            body={
                "source_backend_id": pool_b_id,
                "target_backend_id": "local",
                "keep_source": False,
            },
            headers=admin_h,
        )
        assert code == 202, f"start s3_b->local transfer failed: {code} {raw}"
        job3 = wait_transfer_done(base_url, admin_h, json.loads(raw)["id"])
        assert job3["status"] == "completed" and job3["completed_blobs"] == 2 and job3["failed_blobs"] == 0
        assert len(s3_b.objects) == 0

        # Content & cover served from local disk again
        code, _, dl_local_back = api_req("GET", f"{base_url}/protocol/v1/books/{book_a_id}/content", headers=cat_h)
        assert code == 200 and dl_local_back == r2_book_bytes
        code, _, cover_local_back = api_req("GET", f"{base_url}/protocol/v1/books/{book_a_id}/cover", headers=cat_h)
        assert code == 200 and cover_local_back == TINY_PNG

        # Empty pool_b can now be deleted cleanly
        code, _, raw = api_req("DELETE", f"{base_url}/admin/api/storage/backends/{pool_b_id}", headers=admin_h)
        assert code == 200 and json.loads(raw)["deleted"] is True

        # 13. Remote trash purge GC deletes remote S3/R2 blob & cover cleanly
        ephemeral_bytes = b"Chapter 1\n\nEphemeral R2 book to be purged permanently.\n" * 10
        code, _, raw = multipart_upload(
            f"{base_url}/admin/api/books/upload", admin_token, "ephemeral-r2.txt", ephemeral_bytes
        )
        assert code == 201
        eph_id = json.loads(raw)["id"]
        assert any(k.startswith("vault-prod/blobs/") for k in s3_a.objects)
        code, _, _ = api_req("DELETE", f"{base_url}/admin/api/books/{eph_id}", headers=admin_h)
        assert code == 200
        code, _, raw = api_req("DELETE", f"{base_url}/admin/api/trash/{eph_id}", headers=admin_h)
        assert code == 200 and json.loads(raw)["blob_deleted"] is True
        assert not any(k.startswith("vault-prod/blobs/") for k in s3_a.objects)

        # 14. Live Runtime Settings API (hot-reload server_name, public_catalog, default quotas, reset)
        code, _, raw = api_req("GET", f"{base_url}/admin/api/settings", headers=admin_h)
        assert code == 200, f"get settings failed: {code} {raw}"
        st = json.loads(raw)
        assert st["effective"]["public_catalog"] is False
        assert st["citadel"]["enabled"] is True

        # Anonymous access initially blocked (401)
        code, _, _ = api_req("GET", f"{base_url}/protocol/v1/libraries")
        assert code == 401

        # Hot-enable public_catalog + rename server_name via PATCH /admin/api/settings
        code, _, raw = api_req(
            "PATCH",
            f"{base_url}/admin/api/settings",
            body={
                "server_name": "Study Vault Live",
                "public_catalog": True,
                "backup_retention": 15,
                "default_library_max_books": 55,
            },
            headers=admin_h,
        )
        assert code == 200, f"patch settings failed: {code} {raw}"
        st2 = json.loads(raw)
        assert st2["effective"]["server_name"] == "Study Vault Live"
        assert st2["effective"]["public_catalog"] is True
        assert "server_name" in st2["overridden_keys"]

        # Reflected immediately in discovery & anonymous protocol auth without restart!
        code, _, raw_wk = api_req("GET", f"{base_url}/.well-known/omnireader")
        assert code == 200 and json.loads(raw_wk)["server"]["name"] == "Study Vault Live"
        code, _, _ = api_req("GET", f"{base_url}/protocol/v1/libraries")
        assert code == 200, f"expected 200 after hot-enabling public_catalog, got {code}"

        # Reset back to env defaults -> anonymous blocked (401) again immediately
        code, _, raw = api_req("POST", f"{base_url}/admin/api/settings/reset", body={}, headers=admin_h)
        assert code == 200 and json.loads(raw)["overridden_keys"] == []
        code, _, _ = api_req("GET", f"{base_url}/protocol/v1/libraries")
        assert code == 401

        print("PASS: OmniVault v1.5 Multi-Storage Pool, SigV4 S3/R2, Cross-Storage Transfer, Runtime Settings & Manifest v4 Backup E2E")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        s3_a.stop()
        s3_b.stop()
        citadel.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

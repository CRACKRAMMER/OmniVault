#!/usr/bin/env python3
"""Security audit regression tests for Solo-mode OmniVault (OV-H1, OV-M9, CSP/headers, restore.py symlinks)."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target/debug/omni-vault"
ADMIN_DIR = ROOT / "admin-web/dist"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(base, method, path, token=None, body=None, headers=None):
    hdrs = dict(headers or {})
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = None
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
    req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            parsed = json.loads(raw) if "application/json" in ctype and raw else raw
            return resp.status, parsed, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = raw
        return e.code, parsed, {k.lower(): v for k, v in e.headers.items()}


def multipart_upload(base, token, filename, content_bytes, library_ids=None):
    boundary = "----OmniVaultSecTestBoundary"
    parts = []
    if library_ids is not None:
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="library_ids"\r\n\r\n'
            f"{json.dumps(library_ids)}\r\n".encode()
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
        + content_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    return http_req(
        base,
        "POST",
        "/protocol/v1/books/upload",
        token=token,
        body=b"".join(parts),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )


def test_solo_mode_security():
    assert BINARY.is_file(), f"Build omni-vault first: {BINARY}"
    tmp = Path(tempfile.mkdtemp(prefix="omnivault_sec_"))
    storage = tmp / "books"
    storage.mkdir()
    (storage / "welcome.md").write_bytes(b"# Welcome\n\nPublic book.\n")

    port = free_port()
    cat_secret = "sec-catalog-secret-1234567890"
    sync_secret = "sec-sync-secret-1234567890"
    admin_secret = "sec-admin-secret-1234567890"

    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("OMNI_") and not k.startswith("CITADEL_")
    }
    proc = subprocess.Popen(
        [
            str(BINARY),
            "--host", "127.0.0.1",
            "--port", str(port),
            "--storage", str(storage),
            "--admin-dir", str(ADMIN_DIR),
            "--public-catalog",
            "--catalog-token", cat_secret,
            "--sync-token", sync_secret,
            "--admin-token", admin_secret,
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                st, _, _ = http_req(base, "GET", "/healthz")
                if st == 200:
                    break
            except OSError:
                time.sleep(0.05)

        # 1. Global security headers on protocol & Admin CSP on /admin/
        st, _, h_hdrs = http_req(base, "GET", "/protocol/v1/health")
        assert st == 200
        assert h_hdrs.get("x-content-type-options") == "nosniff", h_hdrs
        assert h_hdrs.get("x-frame-options") == "DENY", h_hdrs
        assert h_hdrs.get("referrer-policy") == "no-referrer", h_hdrs

        st, _, a_hdrs = http_req(base, "GET", "/admin/")
        assert st == 200
        assert "default-src 'self'" in a_hdrs.get("content-security-policy", ""), a_hdrs
        assert "frame-ancestors 'none'" in a_hdrs.get("content-security-policy", ""), a_hdrs

        # 2. CORS must NOT be emitted for /admin/api/* even with allowed Origin
        st, _, cors_hdrs = http_req(
            base, "GET", "/admin/api/overview", headers={"Origin": "http://localhost:1420"}
        )
        assert st == 401
        assert "access-control-allow-origin" not in cors_hdrs, cors_hdrs

        # 3. OV-M9: Cookie-authenticated admin mutations enforce Origin / Sec-Fetch-Site CSRF
        st, _, login_hdrs = http_req(
            base, "POST", "/admin/api/login", body={"token": admin_secret}
        )
        assert st == 200
        assert "no-store" in login_hdrs.get("cache-control", "").lower(), login_hdrs
        cookie_pair = login_hdrs["set-cookie"].split(";", 1)[0]

        # Enable allow_client_upload on lib_public via admin cookie + matching Origin
        st, _, _ = http_req(
            base,
            "PATCH",
            "/admin/api/libraries/lib_public",
            headers={"Cookie": cookie_pair},
            body={"allow_client_upload": True},
        )
        assert st == 403, f"Cookie mutation without Origin MUST fail CSRF with 403, got {st}"

        st, _, _ = http_req(
            base,
            "PATCH",
            "/admin/api/libraries/lib_public",
            headers={"Cookie": cookie_pair, "Origin": "https://evil.example"},
            body={"allow_client_upload": True},
        )
        assert st == 403, f"Cookie mutation with cross-origin MUST fail CSRF with 403, got {st}"

        st, lib_updated, _ = http_req(
            base,
            "PATCH",
            "/admin/api/libraries/lib_public",
            headers={"Cookie": cookie_pair, "Origin": base, "Sec-Fetch-Site": "same-origin"},
            body={"allow_client_upload": True},
        )
        assert st == 200 and lib_updated["allow_client_upload"] is True, (st, lib_updated)

        # 4. OV-H1: Even with allow_client_upload=true, OMNI_CATALOG_TOKEN & its paired ov2_* token MUST NOT write!
        st, cat_sess, sess_hdrs = http_req(
            base,
            "POST",
            "/protocol/v1/auth/sessions",
            token=cat_secret,
            body={"device_name": "Catalog Reader", "platform": "web"},
        )
        assert st == 201
        assert "no-store" in sess_hdrs.get("cache-control", "").lower(), sess_hdrs
        cat_tok = cat_sess["session_token"]

        st, libs_cat, _ = http_req(base, "GET", "/protocol/v1/libraries", token=cat_tok)
        assert st == 200
        assert all(not lib["can_upload"] for lib in libs_cat["libraries"]), libs_cat
        st, me_cat, _ = http_req(base, "GET", "/protocol/v1/auth/me", token=cat_tok)
        assert st == 200
        assert "catalog.write.library" not in me_cat["granted_capabilities"], me_cat

        st, _, _ = multipart_upload(base, cat_secret, "raw-pairing.md", b"# Blocked\n", ["lib_public"])
        assert st == 403, f"Raw OMNI_CATALOG_TOKEN must be blocked from upload (403), got {st}"

        st, _, _ = multipart_upload(base, cat_tok, "paired-cat.md", b"# Blocked\n", ["lib_public"])
        assert st == 403, f"Paired catalog ov2_* token must be blocked from upload (403), got {st}"

        # 5. Logout CSRF check & revocation
        st, _, _ = http_req(base, "POST", "/admin/api/logout", headers={"Cookie": cookie_pair})
        assert st == 403, f"Cookie logout without Origin must fail CSRF (403), got {st}"
        st, _, _ = http_req(
            base, "POST", "/admin/api/logout", headers={"Cookie": cookie_pair, "Origin": base}
        )
        assert st == 200, st
        st, _, _ = http_req(base, "GET", "/admin/api/overview", headers={"Cookie": cookie_pair})
        assert st == 401, st

        print("PASS: Solo-mode OV-H1 (pairing token write block), OV-M9 (cookie CSRF), Admin CSP & CORS scope verified")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def test_restore_rejects_symlinks():
    sys.path.insert(0, str(ROOT / "tools"))
    import restore  # type: ignore

    tmp = Path(tempfile.mkdtemp(prefix="omnivault_restore_sec_"))
    try:
        outside = tmp / "outside_secret.json"
        outside.write_text('{"version": 3}', encoding="utf-8")
        backup_dir = tmp / "backup"
        backup_dir.mkdir()
        (backup_dir / "manifest.json").symlink_to(outside)

        try:
            restore.restore(backup_dir, tmp / "dest")
            raise AssertionError("restore.py MUST reject symlinked manifest.json")
        except ValueError as exc:
            assert "symbolic link" in str(exc).lower() or "manifest" in str(exc).lower(), exc

        print("PASS: tools/restore.py symlink rejection verified")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_solo_mode_security()
    test_restore_rejects_symlinks()

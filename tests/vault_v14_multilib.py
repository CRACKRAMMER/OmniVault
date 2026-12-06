#!/usr/bin/env python3
"""End-to-end verification suite for OmniVault v1.4.0:
- Multi-library CRUD & many-to-many zero-duplicate blob storage
- Public vs Private library toggling & zero private-library ID leakage
- Curated-only policy (normal readers & tokens blocked 403 on protocol upload/edit/delete)
- Citadel OAuth2 + pre-login email grant promotion + per-library grants
- Librarian assigned-library scoping (cannot touch unassigned libraries or trash shared books)
- Dual-entry scoped `ov2_*` token issuance (user self-service + admin console),
  unified Citadel user sync space, anti-escalation, and instant grant-revocation effect
"""

import hashlib
import hmac
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("OMNI_VAULT_BINARY", os.path.join(ROOT, "target", "debug", "omni-vault"))
ADMIN_DIR = os.path.join(ROOT, "admin-web", "dist")
HMAC_SECRET = "test-citadel-hmac-secret-v14"
INTERNAL_SECRET = "test-citadel-internal-secret-v14"

MOCK_TOKENS = {
    "cit_at_admin": {
        "active": True,
        "token_kind": "access",
        "allow_login": True,
        "allow_admin": True,
        "app_role": "admin",
        "scopes": ["profile", "email", "books:read", "books:write_public", "sync:rw", "vault:scan", "vault:backup", "vault:trash"],
        "user": {"id": "usr_admin", "email": "admin@example.com", "name": "Super Admin", "global_role": "super_admin"},
    },
    "cit_at_librarian": {
        "active": True,
        "token_kind": "access",
        "allow_login": True,
        "allow_admin": True,
        "app_role": "librarian",
        "scopes": ["profile", "email", "books:read", "books:write_public", "sync:rw", "vault:scan"],
        "user": {"id": "usr_librarian", "email": "lib@example.com", "name": "Librarian", "global_role": "user"},
    },
    "cit_at_bob": {
        "active": True,
        "token_kind": "access",
        "allow_login": True,
        "allow_admin": False,
        "app_role": "viewer",
        "scopes": ["profile", "email", "books:read", "sync:rw"],
        "user": {"id": "usr_bob", "email": "bob@example.com", "name": "Bob Reader", "global_role": "user"},
    },
    "cit_at_alice": {
        "active": True,
        "token_kind": "access",
        "allow_login": True,
        "allow_admin": False,
        "app_role": "viewer",
        "scopes": ["profile", "email", "books:read", "sync:rw"],
        "user": {"id": "usr_alice", "email": "Alice@Example.com", "name": "Alice Reader", "global_role": "user"},
    },
}


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MockCitadelHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/internal/v1/apps/register":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        if self.path == "/internal/v1/auth/introspect":
            tok = body.get("token", "")
            resp = MOCK_TOKENS.get(tok, {"active": False})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp).encode())
            return
        self.send_response(404)
        self.end_headers()


def forward_auth_headers(uid, email, name, global_role, app_role, perms, public_url, allow_admin=True):
    ts = str(int(time.time()))
    allow_str = "true" if allow_admin else "false"
    canonical = f"v2\n{ts}\nomnivault\n{uid}\n{email}\n{name}\n{global_role}\n{app_role}\n{allow_str}\n{perms}"
    sig = "v2=" + hmac.new(HMAC_SECRET.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    return {
        "X-Citadel-Timestamp": ts,
        "X-Citadel-App-Id": "omnivault",
        "X-Citadel-User-Id": uid,
        "X-Citadel-Email": email,
        "X-Citadel-Name": name,
        "X-Citadel-Global-Role": global_role,
        "X-Citadel-App-Role": app_role,
        "X-Citadel-Allow-Admin": allow_str,
        "X-Citadel-Permissions": perms,
        "X-Citadel-Signature": sig,
        "Origin": public_url,
    }


def req(url, method="GET", token=None, headers=None, json_body=None, raw_body=None, content_type=None):
    hdrs = dict(headers or {})
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    data = raw_body
    if json_body is not None:
        data = json.dumps(json_body).encode()
        hdrs["Content-Type"] = "application/json"
    elif content_type:
        hdrs["Content-Type"] = content_type
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, (json.loads(raw) if "application/json" in ctype and raw else raw)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            body = json.loads(raw)
        except Exception:
            body = raw.decode(errors="replace")
        return e.code, body


def multipart_upload(url, filename, content_bytes, library_ids=None, token=None, headers=None, extra_fields=None):
    boundary = "----OmniVaultTestBoundary140"
    parts = []
    if library_ids is not None:
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="library_ids"\r\n\r\n'
            f"{json.dumps(library_ids)}\r\n".encode()
        )
    for k, v in (extra_fields or {}).items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode()
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
        + content_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    body = b"".join(parts)
    return req(
        url,
        method="POST",
        token=token,
        headers=headers,
        raw_body=body,
        content_type=f"multipart/form-data; boundary={boundary}",
    )


def wait_health(base):
    for _ in range(50):
        try:
            st, _ = req(f"{base}/healthz")
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("OmniVault failed to start")


def main():
    citadel_port = free_port()
    vault_port = free_port()
    citadel_url = f"http://127.0.0.1:{citadel_port}"
    base = f"http://127.0.0.1:{vault_port}"

    citadel_srv = http.server.ThreadingHTTPServer(("127.0.0.1", citadel_port), MockCitadelHandler)
    t = threading.Thread(target=citadel_srv.serve_forever, daemon=True)
    t.start()

    tmpdir = tempfile.mkdtemp(prefix="omnivault-v14-test-")
    proc = None
    try:
        env = os.environ.copy()
        env.update(
            {
                "OMNI_PUBLIC_CATALOG": "true",
                "CITADEL_INTERNAL_URL": citadel_url,
                "CITADEL_PUBLIC_URL": citadel_url,
                "CITADEL_INTERNAL_SECRET": INTERNAL_SECRET,
                "CITADEL_HEADER_HMAC_SECRET": HMAC_SECRET,
                "CITADEL_APP_ID": "omnivault",
                "CITADEL_BRAND_NAME": "CRMR",
            }
        )
        proc = subprocess.Popen(
            [
                BIN,
                "--host",
                "127.0.0.1",
                "--port",
                str(vault_port),
                "--storage",
                tmpdir,
                "--admin-dir",
                ADMIN_DIR,
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        wait_health(base)

        # 1. Discovery checks
        st, doc = req(f"{base}/.well-known/omnireader")
        assert st == 200, (st, doc)
        assert doc["server"]["version"] == "1.5.0", doc
        assert doc["server"]["admin_console_url"] is None, doc
        assert "catalog.libraries" in doc["capabilities"], doc
        assert "catalog.write.private" not in doc["capabilities"], doc
        assert "catalog.write.public" not in doc["capabilities"], doc
        oauth_m = [m for m in doc["auth"] if m["type"] == "oauth2_pkce"][0]
        assert oauth_m["supports_signup"] is False, oauth_m
        assert any(m["type"] == "none" and m["scope"] == "public_catalog" for m in doc["auth"]), doc
        assert any(m["type"] == "bearer_token" for m in doc["auth"]), doc
        print("PASS 1: Discovery hides signup & admin URL & upload capabilities, advertises libraries + public catalog")

        admin_hdrs = forward_auth_headers(
            "usr_admin",
            "admin@example.com",
            "Super Admin",
            "super_admin",
            "admin",
            "admin:*,books:read,books:write_public,sync:rw,vault:scan,vault:backup,vault:trash",
            citadel_url,
        )
        lib_hdrs = forward_auth_headers(
            "usr_librarian",
            "lib@example.com",
            "Librarian",
            "user",
            "librarian",
            "books:read,books:write_public,sync:rw,vault:scan",
            citadel_url,
        )

        # 2. Multi-library CRUD & many-to-many zero-duplicate uploads
        st, lib_oss = req(
            f"{base}/admin/api/libraries",
            method="POST",
            headers=admin_hdrs,
            json_body={"name": "开源技术", "description": "Open Source Tech", "visibility": "public"},
        )
        assert st == 201, (st, lib_oss)
        st, lib_priv = req(
            f"{base}/admin/api/libraries",
            method="POST",
            headers=admin_hdrs,
            json_body={"name": "科幻私有库", "description": "Private Sci-Fi", "visibility": "private"},
        )
        assert st == 201, (st, lib_priv)

        book_a_bytes = b"# Shared Classic\n\nThis classic lives in multiple libraries with zero duplicate bytes.\n"
        book_b_bytes = b"# Secret Sci-Fi\n\nPrivate library exclusive story.\n"

        st, book_a = multipart_upload(
            f"{base}/admin/api/books/upload",
            "shared-classic.md",
            book_a_bytes,
            library_ids=["lib_public"],
            headers=admin_hdrs,
        )
        assert st == 201, (st, book_a)
        assert book_a["library_ids"] == ["lib_public"], book_a

        # Re-upload exact same bytes into private library -> 200 reuse, zero duplicate blobs!
        st, book_a_again = multipart_upload(
            f"{base}/admin/api/books/upload",
            "shared-classic.md",
            book_a_bytes,
            library_ids=[lib_priv["id"]],
            headers=admin_hdrs,
        )
        assert st == 200, (st, book_a_again)
        assert book_a_again["id"] == book_a["id"], (book_a_again, book_a)
        assert set(book_a_again["library_ids"]) == {"lib_public", lib_priv["id"]}, book_a_again

        # Also link Book A into lib_oss via PUT /admin/api/books/:id/libraries
        st, linked = req(
            f"{base}/admin/api/books/{book_a['id']}/libraries",
            method="PUT",
            headers=admin_hdrs,
            json_body={"library_ids": ["lib_public", lib_oss["id"], lib_priv["id"]]},
        )
        assert st == 200 and len(linked["library_ids"]) == 3, (st, linked)

        # Upload private-only Book B into lib_priv
        st, book_b = multipart_upload(
            f"{base}/admin/api/books/upload",
            "secret-scifi.md",
            book_b_bytes,
            library_ids=[lib_priv["id"]],
            headers=admin_hdrs,
        )
        assert st == 201 and book_b["visibility"] == "private", (st, book_b)

        # Verify physical dedup: only 2 blobs total for 4 library-book memberships!
        st, ov = req(f"{base}/admin/api/overview", headers=admin_hdrs)
        assert st == 200 and ov["stats"]["blob_count"] == 2, (st, ov)
        assert ov["stats"]["libraries_total"] == 3, ov["stats"]
        print("PASS 2: Multi-library many-to-many zero-duplicate storage verified (2 blobs across 4 links)")

        # 3. Anonymous guest & unauthorized registered user Bob isolation + read-only protocol
        st, guest_libs = req(f"{base}/protocol/v1/libraries")
        assert st == 200, (st, guest_libs)
        guest_lib_ids = [l["id"] for l in guest_libs["libraries"]]
        assert "lib_public" in guest_lib_ids and lib_oss["id"] in guest_lib_ids
        assert lib_priv["id"] not in guest_lib_ids, guest_lib_ids

        st, guest_books = req(f"{base}/protocol/v1/books")
        assert st == 200 and guest_books["total"] == 1, (st, guest_books)
        # Critical: Book A's library_ids MUST NOT leak private library id!
        assert lib_priv["id"] not in guest_books["items"][0]["library_ids"], guest_books["items"][0]
        assert guest_books["items"][0]["can_edit"] is False

        st, _ = req(f"{base}/protocol/v1/books/{book_b['id']}")
        assert st == 404, f"Guest saw private book metadata: {st}"
        st, _ = req(f"{base}/protocol/v1/books/{book_b['id']}/content")
        assert st == 404, f"Guest downloaded private book: {st}"
        st, _ = req(f"{base}/protocol/v1/books?library_id={lib_priv['id']}")
        assert st == 403, f"Guest queried private library: {st}"

        # Registered user Bob (unauthorized for private library): sees public only, CAN sync, CANNOT upload
        st, bob_libs = req(f"{base}/protocol/v1/libraries", token="cit_at_bob")
        assert st == 200 and lib_priv["id"] not in [l["id"] for l in bob_libs["libraries"]]
        st, _ = req(f"{base}/protocol/v1/books/{book_b['id']}", token="cit_at_bob")
        assert st == 404, f"Unauthorized registered user saw private book: {st}"
        st, _ = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "user-attempt.md",
            b"# Nope",
            token="cit_at_bob",
        )
        assert st == 403, f"Normal user upload must be 403, got {st}"
        st, _ = req(f"{base}/protocol/v1/books/{book_a['id']}", method="DELETE", token="cit_at_bob")
        assert st == 403, f"Normal user delete must be 403, got {st}"
        st, sync_res = req(
            f"{base}/protocol/v1/sync",
            method="POST",
            token="cit_at_bob",
            json_body={"since_seq": 0, "device_id": "bob-phone", "device_name": "Bob Phone", "changes": {}},
        )
        assert st == 200, (st, sync_res)
        print("PASS 3: Anonymous guest & unauthorized user isolation + disabled user uploads verified")

        # 4. Pre-login email grant promotion for Alice + Librarian assigned-library scoping
        st, grant_res = req(
            f"{base}/admin/api/libraries/{lib_priv['id']}/grants",
            method="POST",
            headers=admin_hdrs,
            json_body={"email": "alice@example.com", "role": "reader"},
        )
        assert st == 200 and grant_res["pending_email"] is True, (st, grant_res)

        # Alice logs in for first time -> email grant automatically promoted -> sees lib_priv & Book B!
        st, alice_libs = req(f"{base}/protocol/v1/libraries", token="cit_at_alice")
        assert st == 200 and lib_priv["id"] in [l["id"] for l in alice_libs["libraries"]], alice_libs
        st, alice_priv_books = req(
            f"{base}/protocol/v1/books?library_id={lib_priv['id']}", token="cit_at_alice"
        )
        assert st == 200 and alice_priv_books["total"] == 2, (st, alice_priv_books)
        st, content_b = req(f"{base}/protocol/v1/books/{book_b['id']}/content", token="cit_at_alice")
        assert st == 200 and b"Private library exclusive story" in content_b

        # Librarian initially has NO assigned libraries -> cannot upload into lib_oss or lib_priv
        st, _ = multipart_upload(
            f"{base}/admin/api/books/upload",
            "lib-try.md",
            b"# Try",
            library_ids=[lib_oss["id"]],
            headers=lib_hdrs,
        )
        assert st == 403, f"Unassigned librarian uploaded: {st}"

        # Super Admin grants Librarian manager role ONLY on lib_oss
        st, _ = req(
            f"{base}/admin/api/libraries/{lib_oss['id']}/grants",
            method="POST",
            headers=admin_hdrs,
            json_body={"email": "lib@example.com", "role": "manager"},
        )
        assert st == 200
        # Librarian logs into admin overview -> promotes email grant -> can upload into lib_oss, NOT lib_priv
        st, _ = req(f"{base}/admin/api/overview", headers=lib_hdrs)
        assert st == 200
        st, lib_book = multipart_upload(
            f"{base}/admin/api/books/upload",
            "oss-guide.md",
            b"# OSS Guide\n",
            library_ids=[lib_oss["id"]],
            headers=lib_hdrs,
        )
        assert st == 201, (st, lib_book)
        st, _ = multipart_upload(
            f"{base}/admin/api/books/upload",
            "priv-try.md",
            b"# Forbidden",
            library_ids=[lib_priv["id"]],
            headers=lib_hdrs,
        )
        assert st == 403, f"Librarian crossed into unmanaged private library: {st}"
        # Librarian CANNOT trash shared Book A (also in unmanaged lib_public & lib_priv)
        st, _ = req(f"{base}/admin/api/books/{book_a['id']}", method="DELETE", headers=lib_hdrs)
        assert st == 403, f"Librarian trashed shared book: {st}"
        print("PASS 4: Pre-login email grant promotion & Librarian assigned-library scoping verified")

        # 5. Dual-entry scoped `ov2_*` token issuance, unified user sync space, anti-escalation, instant revocation
        st, alice_me = req(f"{base}/protocol/v1/auth/me", token="cit_at_alice")
        assert st == 200 and alice_me["can_issue_tokens"] is True, alice_me

        # Alice self-mints catalog-only token pinned strictly to lib_priv
        st, tok_cat = req(
            f"{base}/protocol/v1/auth/tokens",
            method="POST",
            token="cit_at_alice",
            json_body={
                "device_name": "Alice Boox",
                "platform": "android",
                "scope": "catalog",
                "library_ids": [lib_priv["id"]],
            },
        )
        assert st == 201 and tok_cat["token"].startswith("ov2_"), (st, tok_cat)
        cat_token = tok_cat["token"]

        # Token 1 sees ONLY lib_priv (even though Alice also sees public libs), cannot sync, cannot mint tokens, cannot enter admin
        st, t1_libs = req(f"{base}/protocol/v1/libraries", token=cat_token)
        assert st == 200 and [l["id"] for l in t1_libs["libraries"]] == [lib_priv["id"]], t1_libs
        st, _ = req(
            f"{base}/protocol/v1/sync",
            method="POST",
            token=cat_token,
            json_body={"since_seq": 0, "device_id": "d1", "device_name": "d1", "changes": {}},
        )
        assert st == 403, f"Catalog token allowed sync: {st}"
        st, _ = req(
            f"{base}/protocol/v1/auth/tokens",
            method="POST",
            token=cat_token,
            json_body={"device_name": "escalate", "scope": "all"},
        )
        assert st == 403, f"ov2 token spawned child token: {st}"
        st, _ = req(f"{base}/admin/api/overview", token=cat_token)
        assert st in (401, 403), f"ov2 token accessed admin: {st}"

        # Alice self-mints sync-only token -> writes progress -> readable via Alice's Citadel OAuth token!
        st, tok_sync = req(
            f"{base}/protocol/v1/auth/tokens",
            method="POST",
            token="cit_at_alice",
            json_body={"device_name": "Alice Phone Sync", "platform": "android", "scope": "sync"},
        )
        assert st == 201 and tok_sync["token"].startswith("ov2_"), (st, tok_sync)
        sync_token = tok_sync["token"]

        st, _ = req(f"{base}/protocol/v1/books", token=sync_token)
        assert st == 403, f"Sync token read books: {st}"
        st, push_res = req(
            f"{base}/protocol/v1/sync",
            method="POST",
            token=sync_token,
            json_body={
                "since_seq": 0,
                "device_id": "alice-spare",
                "device_name": "Alice Phone Sync",
                "changes": {
                    "reading_progress": [
                        {
                            "book_key": book_b["book_key"],
                            "locator": {"percentage": 0.42},
                            "percentage": 0.42,
                            "device_id": "alice-spare",
                            "device_name": "Alice Phone Sync",
                            "updated_at": int(time.time() * 1000),
                        }
                    ]
                },
            },
        )
        assert st == 200 and push_res["head_seq"] >= 1, (st, push_res)

        # Pull with Alice's Citadel OAuth token -> sees the exact same progress (unified user_id space!)
        st, pull_res = req(
            f"{base}/protocol/v1/sync",
            method="POST",
            token="cit_at_alice",
            json_body={"since_seq": 0, "device_id": "alice-web", "device_name": "Web", "changes": {}},
        )
        assert st == 200 and len(pull_res["deltas"]["reading_progress"]) == 1, (st, pull_res)
        assert abs(pull_res["deltas"]["reading_progress"][0]["percentage"] - 0.42) < 1e-6

        # Revoke Alice's library grant -> previously minted cat_token IMMEDIATELY loses access!
        st, _ = req(
            f"{base}/admin/api/libraries/{lib_priv['id']}/grants?user_id=usr_alice",
            method="DELETE",
            headers=admin_hdrs,
        )
        assert st == 204
        st, t1_after = req(f"{base}/protocol/v1/libraries", token=cat_token)
        assert st == 200 and t1_after["libraries"] == [], t1_after
        st, _ = req(f"{base}/protocol/v1/books/{book_b['id']}", token=cat_token)
        assert st == 404, f"Revoked grant still accessible via cached ov2 token: {st}"

        # Admin mints token for Bob via POST /admin/api/sessions & revokes it
        st, admin_tok = req(
            f"{base}/admin/api/sessions",
            method="POST",
            headers=admin_hdrs,
            json_body={"user_id": "usr_bob", "device_name": "Bob Kindle", "scope": "all", "library_ids": [lib_oss["id"]]},
        )
        assert st == 201 and admin_tok["token"].startswith("ov2_"), (st, admin_tok)
        st, bob_tok_libs = req(f"{base}/protocol/v1/libraries", token=admin_tok["token"])
        assert st == 200 and [l["id"] for l in bob_tok_libs["libraries"]] == [lib_oss["id"]]
        st, _ = req(f"{base}/admin/api/sessions/{admin_tok['session_id']}", method="DELETE", headers=admin_hdrs)
        assert st == 204
        st, _ = req(f"{base}/protocol/v1/libraries", token=admin_tok["token"])
        assert st == 401
        print("PASS 5: Dual-entry scoped ov2_* tokens, unified Citadel sync space & instant revocation verified")

        # 6. Dynamic visibility toggle: lib_priv private -> public -> private
        st, toggled = req(
            f"{base}/admin/api/libraries/{lib_priv['id']}",
            method="PATCH",
            headers=admin_hdrs,
            json_body={"visibility": "public"},
        )
        assert st == 200 and toggled["visibility"] == "public"
        st, guest_b = req(f"{base}/protocol/v1/books/{book_b['id']}")
        assert st == 200, f"Toggled-public library book should be readable by guest: {st}"
        st, _ = req(
            f"{base}/admin/api/libraries/{lib_priv['id']}",
            method="PATCH",
            headers=admin_hdrs,
            json_body={"visibility": "private"},
        )
        assert st == 200
        st, _ = req(f"{base}/protocol/v1/books/{book_b['id']}")
        assert st == 404, f"Toggled-back-private book should hide from guest: {st}"
        print("PASS 6: Dynamic library visibility toggle (public <-> private) verified")

        # 7. Mode B: Per-library opt-in client uploads, contributor role, 200M/100 defaults,
        #    quota enforcement (413), magic-byte validation (400), hash dedup (200), scoped exists,
        #    ov2_* token upload rejection (403), and safe contributor unlink preserving shared books.
        st, contrib_lib = req(
            f"{base}/admin/api/libraries",
            method="POST",
            headers=admin_hdrs,
            json_body={"name": "投稿测试库", "visibility": "private"},
        )
        assert st == 201, (st, contrib_lib)
        assert contrib_lib["allow_client_upload"] is False
        assert contrib_lib["max_books"] == 100
        assert contrib_lib["max_bytes"] == 200 * 1024 * 1024

        # Enable client upload with strict quota max_books=1, max_bytes=200 MiB
        st, contrib_lib = req(
            f"{base}/admin/api/libraries/{contrib_lib['id']}",
            method="PATCH",
            headers=admin_hdrs,
            json_body={"allow_client_upload": True, "max_books": 1},
        )
        assert st == 200 and contrib_lib["allow_client_upload"] is True and contrib_lib["max_books"] == 1

        # Grant Bob reader (read-only) and Alice contributor
        st, _ = req(
            f"{base}/admin/api/libraries/{contrib_lib['id']}/grants",
            method="POST",
            headers=admin_hdrs,
            json_body={"user_id": "usr_bob", "role": "reader"},
        )
        assert st == 200
        st, _ = req(
            f"{base}/admin/api/libraries/{contrib_lib['id']}/grants",
            method="POST",
            headers=admin_hdrs,
            json_body={"user_id": "usr_alice", "role": "contributor"},
        )
        assert st == 200

        # Bob (reader) sees can_upload=False and gets 403 on upload
        st, bob_libs2 = req(f"{base}/protocol/v1/libraries", token="cit_at_bob")
        bob_cl = [l for l in bob_libs2["libraries"] if l["id"] == contrib_lib["id"]][0]
        assert bob_cl["allow_client_upload"] is True and bob_cl["can_upload"] is False, bob_cl
        st, _ = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "bob-try.md",
            b"# Bob cannot upload",
            library_ids=[contrib_lib["id"]],
            token="cit_at_bob",
        )
        assert st == 403, f"Reader must not upload: {st}"

        # Alice (contributor) sees can_upload=True on contrib_lib ONLY
        st, alice_libs2 = req(f"{base}/protocol/v1/libraries", token="cit_at_alice")
        alice_cl = [l for l in alice_libs2["libraries"] if l["id"] == contrib_lib["id"]][0]
        assert alice_cl["can_upload"] is True and alice_cl["max_books"] == 1, alice_cl

        # Scoped ov2_* token minted by Alice MUST NOT allow uploading (can_upload=False & 403)
        st, alice_ov2 = req(
            f"{base}/protocol/v1/auth/tokens",
            method="POST",
            token="cit_at_alice",
            json_body={"device_name": "Alice Reader Only", "scope": "all", "library_ids": [contrib_lib["id"]]},
        )
        assert st == 201, (st, alice_ov2)
        st, ov2_libs = req(f"{base}/protocol/v1/libraries", token=alice_ov2["token"])
        assert ov2_libs["libraries"][0]["can_upload"] is False, ov2_libs
        st, _ = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "ov2-try.md",
            b"# ov2 token cannot upload",
            library_ids=[contrib_lib["id"]],
            token=alice_ov2["token"],
        )
        assert st == 403, f"Scoped ov2 token must not upload: {st}"

        # Magic-byte validation rejects disguised binaries (ELF as .txt, garbage as .epub, garbage as .pdf)
        for bad_name, bad_bytes in [
            ("evil.txt", b"\x7fELF\x00\x01\x01\x00binary"),
            ("fake.epub", b"not a zip archive at all"),
            ("fake.pdf", b"<html>not a pdf</html>"),
        ]:
            st, _ = multipart_upload(
                f"{base}/protocol/v1/books/upload",
                bad_name,
                bad_bytes,
                library_ids=[contrib_lib["id"]],
                token="cit_at_alice",
            )
            assert st == 400, f"Magic check must reject {bad_name}, got {st}"

        # Alice uploads a genuine Markdown book into contrib_lib -> 201 Created!
        alice_md_bytes = b"# Alice Contribution\n\nGenuine contributor story.\n"
        alice_md_hash = hashlib.sha256(alice_md_bytes).hexdigest()
        st, alice_book = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "alice-story.md",
            alice_md_bytes,
            library_ids=[contrib_lib["id"]],
            token="cit_at_alice",
        )
        assert st == 201 and alice_book["can_edit"] is True and alice_book["can_delete"] is True, (st, alice_book)

        # Pre-upload hash dedup via POST /protocol/v1/books/exists scoped to library_id
        st, ex_hit = req(
            f"{base}/protocol/v1/books/exists",
            method="POST",
            token="cit_at_alice",
            json_body={"hashes": [alice_md_hash], "library_id": contrib_lib["id"]},
        )
        assert st == 200 and alice_md_hash in ex_hit["existing"], (st, ex_hit)
        # Same hash NOT in lib_public -> returns empty for lib_public!
        st, ex_miss = req(
            f"{base}/protocol/v1/books/exists",
            method="POST",
            token="cit_at_alice",
            json_body={"hashes": [alice_md_hash], "library_id": "lib_public"},
        )
        assert st == 200 and alice_md_hash not in ex_miss["existing"], (st, ex_miss)
        # Re-uploading identical bytes into contrib_lib returns 200 OK (zero quota consumed!)
        st, alice_dup = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "alice-story.md",
            alice_md_bytes,
            library_ids=[contrib_lib["id"]],
            token="cit_at_alice",
        )
        assert st == 200 and alice_dup["id"] == alice_book["id"], (st, alice_dup)

        # Uploading a SECOND distinct book hits max_books=1 quota -> 413 Payload Too Large!
        st, _ = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "second-book.md",
            b"# Over Quota\n\nSecond distinct book.\n",
            library_ids=[contrib_lib["id"]],
            token="cit_at_alice",
        )
        assert st == 413, f"Expected 413 quota exceeded, got {st}"

        # Alice edits her own book -> 200 OK; Bob (reader) cannot edit -> 403!
        st, edited = req(
            f"{base}/protocol/v1/books/{alice_book['id']}",
            method="PATCH",
            token="cit_at_alice",
            json_body={"title": "Alice Story (Edited)"},
        )
        assert st == 200 and edited["title"] == "Alice Story (Edited)", (st, edited)
        st, _ = req(
            f"{base}/protocol/v1/books/{alice_book['id']}",
            method="PATCH",
            token="cit_at_bob",
            json_body={"title": "Hijacked"},
        )
        assert st == 403, f"Reader must not edit book: {st}"

        # Admin also links Alice's book into lib_public -> Alice now CANNOT edit metadata (shared with public),
        # and when Alice deletes it, it ONLY unlinks from contrib_lib without deleting the public copy!
        st, _ = req(
            f"{base}/admin/api/libraries/lib_public/books/{alice_book['id']}",
            method="POST",
            headers=admin_hdrs,
        )
        assert st == 200
        st, _ = req(
            f"{base}/protocol/v1/books/{alice_book['id']}",
            method="PATCH",
            token="cit_at_alice",
            json_body={"title": "Should Fail Shared"},
        )
        assert st == 403, f"Contributor must not edit metadata of book shared with unmanaged public lib: {st}"
        st, del_res = req(
            f"{base}/protocol/v1/books/{alice_book['id']}",
            method="DELETE",
            token="cit_at_alice",
        )
        assert st == 200 and del_res["soft_deleted"] is False and del_res["unlinked_libraries"] == [contrib_lib["id"]], (st, del_res)
        # Public copy is completely intact for anonymous guests!
        st, pub_check = req(f"{base}/protocol/v1/books/{alice_book['id']}")
        assert st == 200 and pub_check["title"] == "Alice Story (Edited)", (st, pub_check)

        print("PASS 7: Per-library opt-in client uploads, contributor role, 200M/100 quotas, magic check, hash dedup & safe unlink verified")

        # 8. Security Audit Regressions (OV-H2, OV-H3, OV-H4, OV-M12, OV-M13)
        import io, zipfile

        # OV-H2: Librarian CANNOT hijack Admin's private book_b into lib_oss or edit/reextract shared book_a
        st, _ = req(
            f"{base}/admin/api/books/{book_b['id']}/libraries",
            method="PUT",
            headers=lib_hdrs,
            json_body={"library_ids": [lib_oss["id"]]},
        )
        assert st == 403, f"Librarian hijacked private book via PUT libraries: {st}"
        st, _ = req(
            f"{base}/admin/api/libraries/{lib_oss['id']}/books/{book_b['id']}",
            method="POST",
            headers=lib_hdrs,
        )
        assert st == 403, f"Librarian hijacked private book via POST library book: {st}"
        st, _ = req(
            f"{base}/admin/api/books/{book_a['id']}",
            method="PATCH",
            headers=lib_hdrs,
            json_body={"title": "Librarian Tamper Shared"},
        )
        assert st == 403, f"Librarian tampered shared book metadata: {st}"
        st, _ = req(
            f"{base}/admin/api/books/{book_a['id']}/reextract",
            method="POST",
            headers=lib_hdrs,
        )
        assert st == 403, f"Librarian reextracted shared book: {st}"

        # OV-H3: Cross-library dedup MUST isolate logical book metadata and never resurrect Admin's trashed book
        st, lib_secret = req(
            f"{base}/admin/api/libraries",
            method="POST",
            headers=admin_hdrs,
            json_body={"name": "机密档案", "visibility": "private"},
        )
        assert st == 201, (st, lib_secret)
        secret_bytes = b"# Classified Dossier\n\nSame physical bytes uploaded later by another user.\n"
        st, secret_book = multipart_upload(
            f"{base}/admin/api/books/upload",
            "dossier.md",
            secret_bytes,
            library_ids=[lib_secret["id"]],
            headers=admin_hdrs,
            extra_fields={"description": "TOP_SECRET_ADMIN_NOTE", "tags": "eyes-only,classified"},
        )
        assert st == 201, (st, secret_book)

        # Increase contrib_lib quota so Alice can upload more test books
        st, _ = req(
            f"{base}/admin/api/libraries/{contrib_lib['id']}",
            method="PATCH",
            headers=admin_hdrs,
            json_body={"max_books": 10},
        )
        assert st == 200
        st, alice_iso = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "public-copy.md",
            secret_bytes,
            library_ids=[contrib_lib["id"]],
            token="cit_at_alice",
        )
        assert st == 201, (st, alice_iso)
        assert alice_iso["id"] != secret_book["id"], "Cross-library dedup leaked Admin's logical book row!"
        assert alice_iso["description"] != "TOP_SECRET_ADMIN_NOTE", alice_iso
        assert "eyes-only" not in alice_iso["tags"], alice_iso

        # Admin soft-deletes secret_book; Alice deletes & re-uploads same bytes -> Admin's trash MUST stay trashed!
        st, _ = req(f"{base}/admin/api/books/{secret_book['id']}", method="DELETE", headers=admin_hdrs)
        assert st == 200, st
        st, _ = req(f"{base}/protocol/v1/books/{alice_iso['id']}", method="DELETE", token="cit_at_alice")
        assert st == 200, st
        st, alice_iso2 = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "public-copy-2.md",
            secret_bytes,
            library_ids=[contrib_lib["id"]],
            token="cit_at_alice",
        )
        assert st in (200, 201), (st, alice_iso2)
        assert alice_iso2["id"] != secret_book["id"], "Re-upload resurrected Admin's trashed book!"
        st, trash_list = req(f"{base}/admin/api/trash", headers=admin_hdrs)
        assert st == 200 and any(t["id"] == secret_book["id"] for t in trash_list["items"]), trash_list

        # OV-H4: Oversized multipart text field (>16 KiB) rejected with 400
        st, _ = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "tiny.md",
            b"# Tiny\n",
            library_ids=[contrib_lib["id"]],
            token="cit_at_alice",
            extra_fields={"description": "A" * 20000},
        )
        assert st == 400, f"Oversized description must return 400, got {st}"

        # OV-M12: Fake EPUB (valid ZIP missing META-INF/container.xml) rejected with 400; SVG cover rejected with 400
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("hello.txt", "not an epub")
        st, _ = multipart_upload(
            f"{base}/protocol/v1/books/upload",
            "fake.epub",
            zip_buf.getvalue(),
            library_ids=[contrib_lib["id"]],
            token="cit_at_alice",
        )
        assert st == 400, f"Fake EPUB without META-INF/container.xml must return 400, got {st}"
        st, _ = req(
            f"{base}/protocol/v1/books/{alice_iso2['id']}/cover",
            method="PUT",
            token="cit_at_alice",
            raw_body=b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
            content_type="image/svg+xml",
        )
        assert st == 400, f"SVG cover must be rejected with 400, got {st}"

        # OV-M13: Oversized sync preferences (>64 KiB) rejected with 400
        st, _ = req(
            f"{base}/protocol/v1/sync",
            method="POST",
            token="cit_at_alice",
            json_body={
                "since_seq": 0,
                "device_id": "alice-phone",
                "device_name": "Alice Phone",
                "changes": {
                    "preferences": {
                        "updated_at": int(time.time() * 1000),
                        "preferences": {"blob": "X" * 70000},
                    }
                },
            },
        )
        assert st == 400, f"Oversized sync preferences must return 400, got {st}"

        # Backup response must NOT leak host filesystem path
        st, backup_res = req(f"{base}/admin/api/backups", method="POST", headers=admin_hdrs)
        assert st == 200 and "path" not in backup_res, (st, backup_res)

        print("PASS 8: Security audit regressions (OV-H2/H3/H4/M12/M13 & backup path redaction) verified")
        print("\nALL OMNIVAULT v1.4.0 MULTI-LIBRARY, CLIENT-UPLOAD & TOKEN TESTS PASSED!")
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        citadel_srv.shutdown()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

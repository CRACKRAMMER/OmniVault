# Open Book Library & Sync Protocol v1 (`OBLP v1`)

`OBLP v1` decouples local-first e-book readers (such as **OmniReader**) from online book library & reading-state sync servers (such as **OmniVault** or third-party backends). Readers rely exclusively on this protocol and standard auth drivers without hardcoding any vendor server or Identity Provider (IdP).

---

## 1. Core Concepts & Capability Layering

### 1.1 Content-Addressed Identity
Books are identified across devices and sources by their raw file content SHA-256:

```text
BookKey = "book:{format}:{sha256_hex}"
```

- `format`: one of `txt`, `md`, `epub`, `pdf`.
- `sha256_hex`: lowercase 64-char hex SHA-256 of the raw book bytes.
- Read-only third-party sources (e.g., OPDS/WebDAV) that do not advertise SHA-256 before download are represented provisionally by `(source_id, remote_id)` and automatically promoted to canonical `BookKey` once downloaded.

### 1.2 Unified Permissions, Scopes & Capabilities
The exact same permission identifiers are shared across Discovery `auth[].scopes`, external IdP role definitions (e.g., Citadel `defined_roles`), `/protocol/v1/auth/me`, and fine-grained `/admin/api/*` authorization:

| Permission / Scope | Protocol Capability / Scope | Description |
| :--- | :--- | :--- |
| `profile`, `email` | Identity | Standard OAuth2 profile scopes |
| `books:read` | `catalog.read` | Browse public + own private books, stream content & covers |
| `books:upload_private` | `catalog.write.private` | Upload, edit, cover-override, and delete own private books |
| `books:write_public` | `catalog.write.public` + Admin catalog | Upload, edit, toggle visibility, and delete public books |
| `sync:rw` | `sync.state` | Per-user cursor-based reading state delta sync |
| `vault:scan` | Admin `/scan`, `/books/:id/reextract` | Scan server book directory and re-extract metadata |
| `vault:backup` | Admin `/backups` | List, create, and delete consistent snapshot backups |
| `vault:trash` | Admin `/trash` | List, restore, and purge trashed book entries |
| `admin:*` | All capabilities + Admin `/sessions`, `/overview` | Wildcard administrator permission |

Server administration UI is explicitly outside the reader protocol; servers may advertise an optional `server.admin_console_url` hyperlink in Discovery.

---

## 2. Canonical Models

### 2.1 `ReadingLocator` v1
```json
{
  "schema_version": 1,
  "chapterIndex": 2,
  "blockIndex": 14,
  "charOffset": 36,
  "charLength": 18,
  "blockProgress": 0.42,
  "percentage": 0.315,
  "chapterTitle": "Chapter 2",
  "snippet": "Selected or surrounding text excerpt",
  "cfi": "epubcfi(/6/6!/4/2/14/1:36)",
  "pdfRects": [{ "x": 0.12, "y": 0.34, "w": 0.45, "h": 0.025 }]
}
```
- `schema_version` defaults to `1` when omitted.
- `cfi` is optional for cross-reader EPUB interoperability.

### 2.2 Error Envelope
All non-`2xx` JSON responses use a uniform error envelope without leaking internal stack traces or SQL details:
```json
{
  "error": {
    "code": "rate_limited",
    "message": "Too many authentication failures. Please retry later.",
    "retry_after_sec": 60
  }
}
```
Standard codes: `bad_request` (400), `unauthorized` (401), `forbidden` (403), `not_found` (404), `conflict` (409), `payload_too_large` (413), `unsupported_media_type` (415), `validation_failed` (422), `rate_limited` (429), `internal_error` (500).

---

## 3. CORS Baseline & Service Discovery

### 3.1 CORS Baseline
Compliant servers MUST expose CORS headers for independent Web/PWA clients:
- `Access-Control-Allow-Methods`: `GET, HEAD, POST, PATCH, PUT, DELETE, OPTIONS`
- `Access-Control-Allow-Headers`: `Authorization, Content-Type, Range, If-None-Match, If-Range`
- `Access-Control-Expose-Headers`: `ETag, Content-Range, Accept-Ranges, Retry-After`

### 3.2 Discovery: `GET /.well-known/omnireader` (Unauthenticated)
Clients MUST resolve discovery subpath-first:
1. Given user URL `U` (trailing slash stripped), request `${U}/.well-known/omnireader`.
2. If `404` and `U` has a non-root pathname, fall back to `${origin(U)}/.well-known/omnireader`.
3. Resolve relative `api_base` against the URL where discovery succeeded.

Response (`Cache-Control: no-cache`):
```json
{
  "protocol": "omnireader-library",
  "protocol_version": 1,
  "server": {
    "name": "OmniVault",
    "software": "omnivault",
    "version": "2.0.0",
    "admin_console_url": "/admin/"
  },
  "api_base": "/protocol/v1",
  "limits": {
    "max_upload_bytes": 104857600,
    "supported_formats": ["txt", "md", "epub", "pdf"]
  },
  "capabilities": [
    "catalog.read",
    "catalog.write.private",
    "catalog.write.public",
    "sync.state"
  ],
  "auth": [
    {
      "type": "pairing_token",
      "label": "Master Pairing Secret",
      "pair_url": "/protocol/v1/auth/sessions"
    }
  ]
}
```

---

## 4. Standard Authentication Schemes

Supported `auth[].type` values: `none`, `basic`, `bearer_token`, `pairing_token`, `oauth2_pkce`.

- **`oauth2_pkce`** (RFC 7636 `S256` + `refresh_token`):
  - Web callback: `${window.location.origin}/auth/callback`
  - Native deep-link callback: `omnireader://auth/callback`
  - Desktop loopback fallback: `http://127.0.0.1:14290/auth/callback` (MUST bind with `SO_REUSEADDR` and return a clear fallback error if occupied)
  - Native desktop/Android clients SHOULD exchange/refresh tokens via native HTTP rather than WebView `fetch` to avoid custom-scheme CORS rejections (e.g., `tauri://localhost`).
- **External IdP Introspection Caching**:
  - Cache key MUST be `SHA-256(token) + app_id`.
  - Cache TTL MUST be `min(30s, max(0, expires_at - now))`.
  - `active: false` MUST NOT be cached.
- **Endpoints**:
  - `GET /protocol/v1/auth/me`: returns `{ user, role, permissions, granted_capabilities, auth_mode, session_id }`.
  - `POST /protocol/v1/auth/sessions` (`pairing_token` mode): exchanges master secret for per-device CSPRNG token (`201 Created`).
  - `DELETE /protocol/v1/auth/sessions/current` (`pairing_token` mode): revokes caller's current device session (`204 No Content`).

---

## 5. Catalog, Multi-User Visibility & Content

- **Physical Blob vs Logical Book Separation**:
  - Immutable file bytes and auto-extracted default covers live in `book_blobs` (`<storage>/.blobs/<h0..2>/<hash>.<ext>`), deduplicated across users by `content_hash`.
  - Directory scans read `<storage>/` (excluding dot-prefixed internal directories) and assign scanned books to `system_public` with `visibility = "public"`.
  - Logical `books` rows own `public_id` (`bk_*`), `owner_id`, `visibility` (`public` | `private`), metadata, and nullable `custom_cover_file` (so cover overrides never pollute other users or public entries).
  - Physical blob deletion MUST verify zero references across all `books` rows (including soft-deleted/trashed rows) rather than trusting mutable counters.
- **Duplicate & Listing Semantics**:
  - Re-uploading the same `(owner_id, content_hash)` is idempotent (`200 OK`, returns existing active book or restores trashed row).
  - Uploading a file already present as `public` into a user's `private` shelf reuses `book_blobs` and creates the user's logical row (`201 Created`).
  - `GET /protocol/v1/books` returns all non-deleted books where `visibility = 'public' OR owner_id = current_user.id`.
- **Endpoints**:
  - `GET /protocol/v1/books`: returns `{ items, total, page, page_size, catalog_version, public_catalog_seq, user_catalog_seq, tags }`.
  - `GET /protocol/v1/books/:id`: single book with `can_edit` and `can_delete`.
  - `GET /protocol/v1/books/:id/content`: Range + ETag + `X-Content-Type-Options: nosniff`.
  - `GET /protocol/v1/books/:id/cover`: `custom_cover_file` fallback to `extracted_cover_file` + `ETag` + `nosniff` + `Content-Security-Policy: default-src 'none'; sandbox`.
  - `POST /protocol/v1/books/upload`: multipart upload (`file`, optional `visibility`, `title`, `author`, `tags`).
  - `PATCH /protocol/v1/books/:id`: update metadata/visibility with owner/public-write ACL.
  - `PUT /protocol/v1/books/:id/cover`: set per-book `custom_cover_file`.
  - `DELETE /protocol/v1/books/:id`: delete logical book (owner or public-write ACL).
  - `POST /protocol/v1/fetch` (optional `proxy.fetch`): SSRF-filtered remote fetch.

---

## 6. Per-User Reading State Sync (`sync.state`)

### `POST /protocol/v1/sync`
Strictly isolated by `current_user.id`, keyed by `book_key` across all sources.
- **No-Echo Snapshot**: snapshot remote rows with `seq > since_seq` BEFORE applying incoming `changes`.
- **Paginated Pull (`has_more`)**: accepts optional `limit` (default `500`), returns `has_more: boolean` and safe `head_seq`. Clients MUST loop with `since_seq = head_seq` and empty `changes` until `has_more === false`.
- **O(1) Catalog Version**: returns `public_catalog_seq`, `user_catalog_seq`, and composite `catalog_version = "{public_catalog_seq}:{user_catalog_seq}"`.
- **Clock Clamping & LWW Convergence**: clamp future client timestamps to `server_now + 60_000`; return winning server rows in `deltas` whenever an incoming write loses LWW.
- **`reading_sessions` Merge**: idempotent by `(user_id, id)` using `duration_sec = MAX(existing, incoming)` and `ended_at = MAX(existing, incoming)`.

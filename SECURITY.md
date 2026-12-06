# Security Policy

## Supported Versions

Security updates are provided for the latest `1.x` release line of **OmniVault**.

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |
| `< 1.0` | No        |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues.

Instead, report vulnerabilities privately through **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab), or contact the repository maintainers directly. Include:

1. Affected component (`omni-vault` server, `admin-web` console, `restore.py`, Docker/deploy) and version.
2. Reproduction steps or a minimal proof of concept.
3. Expected impact (e.g., SSRF, auth bypass, path traversal, CSRF, privilege escalation).

We aim to acknowledge reports within 72 hours and provide a coordinated remediation plan.

## Self-Hosting Security Checklist

OmniVault is designed to run safely on both private LANs and reverse-proxied public servers when deployed with the following controls:

1. **Use Split Role Credentials or Citadel IdP**:
   - In Standalone mode, configure separate high-entropy secrets (`openssl rand -base64 32`):
     - `OMNI_ADMIN_TOKEN`: Admin Console login (`HttpOnly` SameSite session cookie) & device session administration only — never accepted on `/protocol/v1/*`.
     - `OMNI_CATALOG_TOKEN`: Read-only catalog & download pairing token (`ov2_*` device sessions).
     - `OMNI_SYNC_TOKEN`: Reading-state sync pairing token.
     - Keep `OMNI_PUBLIC_CATALOG=false` in production unless you explicitly want anonymous read-only access to public libraries.
   - In Citadel IdP mode, OmniVault advertises OAuth2 PKCE `authorize_url`, `token_url`, RFC 7009 `revoke_url`, and `logout_url` via `/.well-known/omnireader`, and verifies `X-Citadel-*` ForwardAuth v2 HMAC-SHA256 signatures plus strict `Origin` CSRF checks on all state-changing Admin API requests.
2. **Protect Object Storage Master Key (`OMNI_STORAGE_MASTER_KEY`)**:
   - Provide a 32-byte hex/base64 master key (`openssl rand -hex 32`) via `OMNI_STORAGE_MASTER_KEY` when using Cloudflare R2 or S3-compatible storage pools.
   - Pool credentials are encrypted at rest in SQLite with **AES-256-GCM** and never returned in API responses. Back up this key separately from SQLite snapshots so Manifest v4 restores remain decryptable.
   - S3 endpoint resolution blocks cloud metadata IP ranges (AWS/GCP/Alibaba IMDS, link-local, unspecified, multicast, IPv4-mapped IPv6) at both URL validation and custom DNS resolution time.
3. **Opt-In Client Uploads & Quotas**:
   - Per-library client uploads (`allow_client_upload`) are disabled by default and guarded by per-library book count (`max_books`) and storage (`max_bytes`) quotas.
4. **Terminate TLS and Configure Reverse-Proxy IP Forwarding**:
   - Place OmniVault behind a TLS-terminating reverse proxy (Nginx, Caddy, Cloudflare Tunnel) when exposed beyond your LAN, and enable `--secure-cookies` (`OMNI_SECURE_COOKIES=true`).
   - Enable `--trust-proxy-headers` (`OMNI_TRUST_PROXY_HEADERS=true`) **only** behind a trusted local/private reverse proxy so authentication rate limiting keys on real client IPs.
5. **Restrict CORS Origins & Keep FTP Disabled Unless Needed**:
   - Set `OMNI_ALLOWED_ORIGINS` strictly to your reader web origin(s).
   - Keep `OMNI_ENABLE_FTP=false` (default) unless fetching from a trusted internal NAS FTP server.
6. **HTTP Hardening & Sandboxed Downloads**:
   - Admin Console responses enforce a strict CSP (`default-src 'self'; script-src 'self'; img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'`).
   - Book downloads (`/protocol/v1/books/:id/content`) enforce `Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`, and `Content-Disposition: attachment`.
7. **Non-Root Execution & Graceful Shutdown**:
   - The official Docker image runs as non-root UID/GID `10001`; the reference `systemd` unit enables strict sandboxing (`ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`).

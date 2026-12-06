<div align="center">
  <img src="admin-web/public/icon-192.png" alt="OmniVault" width="80" height="80" />
  <h1>OmniVault</h1>
  <p><strong>Self-hosted, multi-library OBLP v1 book server with Cloudflare R2 / S3 storage pools, live migration &amp; a Warm Paper / Midnight Ink Admin Console</strong></p>
  <p>
    <strong>English</strong> · <a href="./README_zh.md">简体中文</a>
  </p>
  <p>
    <a href="https://github.com/CRACKRAMMER/OmniVault/releases"><img src="https://img.shields.io/github/v/release/CRACKRAMMER/OmniVault?style=flat-square&color=2b5f4c" alt="GitHub Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6b655c?style=flat-square" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/stack-Rust%20Axum%20%2B%20SQLite%20WAL%20%2B%20React-2b5f4c?style=flat-square" alt="Tech Stack" />
    <img src="https://img.shields.io/badge/storage-Local%20Disk%20%7C%20Cloudflare%20R2%20%7C%20S3-245b8f?style=flat-square" alt="Storage Pools" />
  </p>
</div>

**OmniVault** is a fast, content-addressed, multi-user **Open Book Library Protocol (OBLP v1)** book server and reading-state sync engine written in **Rust (Axum + SQLite WAL)**, paired with a standalone **React Admin Console** (`admin-web/`). It serves as the self-hosted companion backend to [OmniReader](https://github.com/CRACKRAMMER/OmniReader).

## Admin Console Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-overview-light.png" alt="OmniVault Overview & Storage Quotas (Light)" />
      <br />
      <sub><strong>Overview &amp; Quotas (Warm Paper)</strong> — Multi-library metrics, quick actions &amp; pool distribution</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-catalog-dark.png" alt="OmniVault Catalog with Covers in Midnight Ink Dark Mode" />
      <br />
      <sub><strong>Catalog &amp; Batch Upload (Midnight Ink Dark)</strong> — Real cover thumbnails, drag-and-drop uploads &amp; library badges</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-storage-pools.png" alt="OmniVault Multi-Storage Pools & Cross-Storage Migration" />
      <br />
      <sub><strong>Multi-Storage Pools &amp; Live Migration</strong> — Coexisting Local Disk + Cloudflare R2/S3 with zero-downtime transfers</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-settings-citadel.png" alt="OmniVault Runtime Settings & Citadel Architecture Boundary" />
      <br />
      <sub><strong>Live Settings &amp; Citadel Boundary</strong> — Hot-reloaded instance settings vs. Citadel-managed identity policies</sub>
    </td>
  </tr>
</table>

## Installation

### macOS & Linux (Homebrew)

```bash
brew tap crackrammer/tap
brew install omnivault
```

Start as a background service (or run `omni-vault` directly with your tokens):

```bash
brew services start omnivault
```

### Arch Linux (Pacman Repository)

Add the `[crackrammer]` repository to `/etc/pacman.conf`:

```ini
[crackrammer]
SigLevel = Optional TrustAll
Server = https://crackrammer.github.io/arch-repo/arch/$arch
```

Install the server, Admin Console bundles, and hardened `systemd` unit:

```bash
sudo pacman -Sy omnivault
sudo cp /etc/omnivault/omnivault.env.example /etc/omnivault/omnivault.env
# Edit /etc/omnivault/omnivault.env to set tokens & OMNI_STORAGE_MASTER_KEY
sudo systemctl enable --now omnivault
```

### Pre-built Static Binaries & Docker

Download static release archives (`linux-x86_64-musl`, `linux-aarch64-musl`, `macos-aarch64`, Arch `.pkg.tar.zst`) from [GitHub Releases](https://github.com/CRACKRAMMER/OmniVault/releases), or build the multi-stage container directly:

```bash
docker build -t omnivault:latest .
```

## Architecture

```mermaid
flowchart TB
    Client["OmniReader Clients (Web / Desktop / Android)"]
    Proxy["Reverse Proxy + Optional Citadel IdP<br/>ForwardAuth v2 · OAuth2 PKCE · Strict CSP"]
    Core["OmniVault Core (Rust Axum)<br/>OBLP v1 API · Admin API · Live Transfer Engine"]
    DB[("SQLite WAL<br/>Multi-Library RBAC · Sync Clocks · AES-256-GCM Pool Keys")]
    Local[("Local Disk Pool<br/>Content-Addressed .blobs/")]
    R2[("Cloudflare R2 / S3 Pools<br/>302 Presigned Direct · Proxy Stream · Manifest v4 Backups")]

    Client --> Proxy --> Core
    Core --> DB
    Core --> Local
    Core --> R2
```

## Highlights

- **Multi-Library & Fine-Grained RBAC**: Organize books into `public` and `private` libraries with per-library access grants (`viewer`, `librarian`, `admin`), scoped client device tokens (`ov2_*`), and **opt-in per-library client upload quotas** (`allow_client_upload`, `max_books`, `max_bytes` — off by default).
- **Content-Addressed Deduplication & Multi-Storage Pools**:
  - Mount **Local Disk**, **Cloudflare R2**, and any **S3-compatible** object storage simultaneously.
  - Pool credentials are encrypted at rest with **AES-256-GCM** (`OMNI_STORAGE_MASTER_KEY`) and blocked from SSRF via DNS-level metadata IP filtering.
  - Choose **302 Presigned Direct Downloads** (zero-egress R2 streaming) or **Server Proxy Streaming** per pool.
  - **Zero-Downtime Cross-Storage Migration**: Live SHA-256 verification → destination write → guarded atomic SQLite switch → optional source cleanup.
  - **Manifest v4 Disaster Recovery**: One-click SQLite snapshot + full content/cover sync & verification to an S3/R2 backup target, paired with `tools/restore.py`.
- **Redesigned Admin Console (`admin-web/`)**:
  - **Warm Paper Study (Light) + Midnight Ink Study (Dark)** adaptive 3-state color scheme (`System` / `Light` / `Dark`), automatic `zh-CN` / `en` i18n, and zero `localStorage` footprint under default system settings.
  - Authenticated book cover thumbnails (`GET /admin/api/books/:id/cover`), drag-and-drop batch uploader, grouped navigation, responsive mobile drawer, and native slide-over `<dialog>` editors.

## Configuration Boundary: OmniVault vs. Citadel

When paired with [Citadel](https://github.com/CRACKRAMMER/Citadel) (`CITADEL_INTERNAL_URL`), OmniVault enforces a strict single-source-of-truth boundary so policies never drift between consoles:

| Concern | Owner | How It Is Managed |
| --- | --- | --- |
| **Instance Display Name** (`OMNI_SERVER_NAME`) | **OmniVault** | Live hot-update in Admin Console → **Settings** (zero restart) |
| **Anonymous Public Catalog** (`OMNI_PUBLIC_CATALOG`) | **OmniVault** | Live hot-update in Admin Console → **Settings** (recommended `false` in production) |
| **Backup Retention & Default Library Quotas** | **OmniVault** | Live hot-update in Admin Console → **Settings** with 1-click reset to env defaults |
| **Storage Pools, R2/S3 Keys & Live Migrations** | **OmniVault** | Admin Console → **Storage Pools** (AES-256-GCM encrypted in SQLite) |
| **Libraries, Per-Library Grants & Scoped Tokens** | **OmniVault** | Admin Console → **Libraries** & **Access & Tokens** |
| **User Accounts, Passkeys / TOTP MFA & App Roles** | **Citadel** | Citadel Console `/users` & `/security` (1-click deep links from OmniVault Settings) |
| **Login Policy, Self-Registration & Portal Cards** | **Citadel** | Citadel Console `/apps` (OmniVault self-registers with `preserve_policy: true`) |

## Quick Start from Source

```bash
# 1. Build Admin Console (/admin/)
cd admin-web && npm ci && npm run build && cd ..

# 2. Start OmniVault in Solo mode
OMNI_ADMIN_TOKEN="$(openssl rand -base64 32)" \
OMNI_STORAGE_MASTER_KEY="$(openssl rand -hex 32)" \
OMNI_PUBLIC_CATALOG=false \
cargo run --release --locked -- \
  --host 127.0.0.1 --port 1430 --storage ./books --admin-dir ./admin-web/dist
```

Open `http://127.0.0.1:1430/admin/` and sign in with `OMNI_ADMIN_TOKEN`. For Citadel subpath deployment under `/library/`, build with `npm run build:library` and see [`deploy/`](deploy/).

## Documentation

- [简体中文介绍 (Chinese README)](README_zh.md)
- [OBLP v1 Protocol Specification](protocol/SPEC.md)
- [Security Policy](SECURITY.md)
- [Deploy Templates](deploy/)

## License

[MIT](LICENSE)

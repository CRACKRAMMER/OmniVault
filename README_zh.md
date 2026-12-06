<div align="center">
  <img src="admin-web/public/icon-192.png" alt="OmniVault" width="80" height="80" />
  <h1>OmniVault</h1>
  <p><strong>自托管多书库 OBLP v1 藏书与同步服务端，支持 Cloudflare R2 / S3 多存储池在线迁移与全新暗/亮双色管理后台</strong></p>
  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong>
  </p>
  <p>
    <a href="https://github.com/CRACKRAMMER/OmniVault/releases"><img src="https://img.shields.io/github/v/release/CRACKRAMMER/OmniVault?style=flat-square&color=2b5f4c" alt="GitHub Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6b655c?style=flat-square" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/技术栈-Rust%20Axum%20%2B%20SQLite%20WAL%20%2B%20React-2b5f4c?style=flat-square" alt="技术栈" />
    <img src="https://img.shields.io/badge/存储引擎-本地磁盘%20%7C%20Cloudflare%20R2%20%7C%20S3-245b8f?style=flat-square" alt="多存储池" />
  </p>
</div>

**OmniVault** 是采用 **Rust（Axum + SQLite WAL）** 编写的高性能、内容寻址去重、多用户 **OBLP v1（开放书库协议）** 电子书服务端与阅读进度同步引擎，附带全新设计的独立 **React 管理后台**（`admin-web/`），为 [OmniReader](https://github.com/CRACKRAMMER/OmniReader) 提供开箱即用的自托管书房后端。

## 管理后台预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-overview-light.png" alt="OmniVault 概览与存储配额（暖纸浅色）" />
      <br />
      <sub><strong>概览与存储配额（温润暖纸）</strong> — 多书库指标、快捷操作与存储池占比一目了然</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-catalog-dark.png" alt="OmniVault 书目列表与批量上传（墨夜深色）" />
      <br />
      <sub><strong>书目管理与批量拖拽上传（深墨暗色）</strong> — 真实书籍封面缩略图、多书库关联与 R2 存储徽章</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-storage-pools.png" alt="OmniVault 多存储池与跨存储在线迁移" />
      <br />
      <sub><strong>多存储池与跨存储一键迁移</strong> — 本地磁盘与 Cloudflare R2 / S3 共存，支持不停机在线搬迁</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/admin-settings-citadel.png" alt="OmniVault 系统设置与 Citadel 架构分工" />
      <br />
      <sub><strong>实时热更新设置与 Citadel 职责边界</strong> — 明确区分实例运行参数与统一身份安全策略</sub>
    </td>
  </tr>
</table>

## 安装方式

### macOS 与 Linux（Homebrew）

```bash
brew tap crackrammer/tap
brew install omnivault
```

可直接注册为后台服务启动：

```bash
brew services start omnivault
```

### Arch Linux（Pacman 仓库）

在 `/etc/pacman.conf` 中加入 `[crackrammer]` 仓库：

```ini
[crackrammer]
SigLevel = Optional TrustAll
Server = https://crackrammer.github.io/arch-repo/arch/$arch
```

安装服务端、管理后台与加固的 `systemd` 服务单元：

```bash
sudo pacman -Sy omnivault
sudo cp /etc/omnivault/omnivault.env.example /etc/omnivault/omnivault.env
# 编辑 /etc/omnivault/omnivault.env 配置令牌与 OMNI_STORAGE_MASTER_KEY
sudo systemctl enable --now omnivault
```

### 预编译静态包与 Docker

前往 [GitHub Releases](https://github.com/CRACKRAMMER/OmniVault/releases) 下载静态二进制发行包（`linux-x86_64-musl`、`linux-aarch64-musl`、`macos-aarch64`、Arch `.pkg.tar.zst`），或直接构建多阶段 Docker 镜像：

```bash
docker build -t omnivault:latest .
```

## 系统架构

```mermaid
flowchart TB
    Client["OmniReader 客户端 (Web / Desktop / Android)"]
    Proxy["反向代理 + 可选 Citadel 统一身份<br/>ForwardAuth v2 · OAuth2 PKCE · 严格 CSP"]
    Core["OmniVault 服务端 (Rust Axum)<br/>OBLP v1 接口 · 管理后台 API · 跨存储在线迁移引擎"]
    DB[("SQLite WAL<br/>多书库 RBAC · 同步游标 · AES-256-GCM 凭据库")]
    Local[("本地磁盘存储池<br/>内容寻址去重 .blobs/")]
    R2[("Cloudflare R2 / S3 存储池<br/>302 预签名直链 · 代理流 · Manifest v4 灾备")]

    Client --> Proxy --> Core
    Core --> DB
    Core --> Local
    Core --> R2
```

## 核心特性

- **多书库与精细化 RBAC 权限**：支持创建多个 `公开 (public)` 与 `私有 (private)` 书库，按用户粒度授予 `viewer` / `librarian` / `admin` 角色，签发绑定特定书库与权限域的设备访问令牌（`ov2_*`），并按书库独立控制**客户端上传与配额上限**（`allow_client_upload`、`max_books`、`max_bytes`，默认关闭）。
- **内容寻址去重与多存储池**：
  - 支持 **本地磁盘**、**Cloudflare R2** 与任意 **S3 兼容对象存储**同时挂载共存。
  - 凭据采用 **AES-256-GCM**（`OMNI_STORAGE_MASTER_KEY`）加密落库，并在自定义 DNS 解析层拦截云元数据 SSRF 风险。
  - 每个存储池可独立切换 **302 预签名直链下载**（充分利用 R2 零出口流量直传）或 **服务端流式代理**。
  - **跨存储零停机在线迁移**：全量 SHA-256 校验 → 目标池写入 → 数据库原子切换与竞态保护 → 按需清理源副本。
  - **Manifest v4 云端灾备**：支持将 SQLite 快照与全量书籍/封面对象同步并校验至指定 R2/S3 远程备份目标，配套 `tools/restore.py` 支持 v2/v3/v4 离线恢复。
- **全新设计的管理后台（`admin-web/`）**：
  - **温润暖纸（浅色） + 深墨书房（暗色）** 三态主题切换（跟随系统 / 浅色 / 暗色），自动跟随系统语言切换 **简体中文 / English**，且默认系统态零 `localStorage` 写入。
  - 内置鉴权封面缩略图接口（`GET /admin/api/books/:id/cover`）、多文件拖拽批量上传区、分组侧边栏、移动端抽屉导航及原生 `<dialog>` 侧滑编辑面板。

## 配置边界：OmniVault 与 Citadel 职责分工

当与 [Citadel](https://github.com/CRACKRAMMER/Citadel)（`CITADEL_INTERNAL_URL`）协同部署时，OmniVault 严格遵循单一真相源边界，避免同一策略在两套后台冲突：

| 配置类别 | 归属系统 | 管理方式 |
| --- | --- | --- |
| **服务显示名称**（`OMNI_SERVER_NAME`） | **OmniVault** | 管理后台 → **系统设置**，落库覆盖并即时热生效（无需重启） |
| **匿名公开书库开关**（`OMNI_PUBLIC_CATALOG`） | **OmniVault** | 管理后台 → **系统设置**，即时生效（生产建议保持关闭） |
| **本地快照保留份数与新建书库默认配额** | **OmniVault** | 管理后台 → **系统设置**，支持一键恢复全部为环境变量默认值 |
| **多存储池配置、R2/S3 凭据与跨存储迁移** | **OmniVault** | 管理后台 → **存储池与迁移**（凭据经 AES-256-GCM 加密落库） |
| **多书库、成员授权与设备作用域令牌** | **OmniVault** | 管理后台 → **书库与授权** / **访问与令牌** |
| **用户账号、Passkey / TOTP 双因素认证与角色** | **Citadel** | Citadel 控制台 `/users` 与 `/security`（设置页提供一键直达） |
| **登录策略、自助注册开关与门户展示卡片** | **Citadel** | Citadel 控制台 `/apps`（OmniVault 自注册启用 `preserve_policy: true`） |

## 从源码快速启动

```bash
# 1. 构建管理后台（/admin/）
cd admin-web && npm ci && npm run build && cd ..

# 2. 启动单机模式
OMNI_ADMIN_TOKEN="$(openssl rand -base64 32)" \
OMNI_STORAGE_MASTER_KEY="$(openssl rand -hex 32)" \
OMNI_PUBLIC_CATALOG=false \
cargo run --release --locked -- \
  --host 127.0.0.1 --port 1430 --storage ./books --admin-dir ./admin-web/dist
```

打开浏览器访问 `http://127.0.0.1:1430/admin/`，使用 `OMNI_ADMIN_TOKEN` 登录即可。若需配合 Citadel 部署至 `/library/` 子路径，请执行 `npm run build:library` 并参考 [`deploy/`](deploy/) 模板。

## 相关文档

- [English README](README.md)
- [OBLP v1 开放书库协议规范](protocol/SPEC.md)
- [安全政策 (SECURITY.md)](SECURITY.md)
- [生产部署配置模板](deploy/)

## 开源协议

[MIT](LICENSE)

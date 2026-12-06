#!/usr/bin/env node
/**
 * Generate bilingual (简体中文 + English) GitHub Release notes for OmniVault.
 *
 * Environment variables:
 *   RELEASE_TAG        Version tag being released (e.g. v1.5.0); falls back to GITHUB_REF_NAME or Cargo.toml.
 *   GITHUB_REPOSITORY  owner/repo slug (default: CRACKRAMMER/OmniVault).
 *   ASSETS_DIR         Optional directory containing packaged release assets (lists actual filenames & sizes).
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

const REPO = process.env.GITHUB_REPOSITORY || 'CRACKRAMMER/OmniVault';
const ASSETS_DIR = process.env.ASSETS_DIR || '';
const TAG_RE = /^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$/;

function git(args) {
    try {
        return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    } catch {
        return '';
    }
}

function resolveTag() {
    const raw = (process.env.RELEASE_TAG || process.env.GITHUB_REF_NAME || '').trim();
    let candidate = '';
    if (raw) {
        candidate = raw.startsWith('v') ? raw : `v${raw}`;
    } else {
        try {
            const cargo = readFileSync('Cargo.toml', 'utf8');
            const m = cargo.match(/^\s*version\s*=\s*"([^"]+)"/m);
            if (m) candidate = `v${m[1]}`;
        } catch { /* ignore */ }
    }
    if (!candidate) candidate = 'v0.0.0';
    if (!TAG_RE.test(candidate)) {
        throw new Error(`Invalid release tag format: ${candidate}`);
    }
    return candidate;
}

function findPreviousTag(currentTag) {
    const tags = git(['tag', '--list', 'v*', '--sort=-version:refname'])
        .split('\n')
        .map(s => s.trim())
        .filter(Boolean);
    const idx = tags.indexOf(currentTag);
    if (idx >= 0) {
        return tags[idx + 1] || '';
    }
    return tags[0] || '';
}

function listCommits(prevTag, currentTag) {
    const hasCurrent = Boolean(git(['rev-parse', '--verify', '--quiet', `refs/tags/${currentTag}`]));
    const headRef = hasCurrent ? currentTag : 'HEAD';
    const range = prevTag ? `${prevTag}..${headRef}` : `${headRef}`;
    const args = ['log', range, '--no-merges', '--pretty=format:%h\t%s'];
    if (!prevTag) args.push('-n', '30');
    const out = git(args);
    if (!out) return [];
    return out
        .split('\n')
        .map(line => {
            const idx = line.indexOf('\t');
            if (idx < 0) return null;
            return { hash: line.slice(0, idx), subject: sanitizeSubject(line.slice(idx + 1)) };
        })
        .filter(Boolean);
}

function sanitizeSubject(raw) {
    return raw
        .replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .trim();
}

function loadCuratedNotes(tag) {
    const baseDir = path.resolve('.github', 'release-notes');
    const candidate = path.resolve(baseDir, `${tag}.md`);
    if (!candidate.startsWith(baseDir + path.sep)) {
        return '';
    }
    return existsSync(candidate) ? readFileSync(candidate, 'utf8').trim() : '';
}

function classifyCommits(commits) {
    const groups = {
        feat: [],
        security: [],
        fix: [],
        ui: [],
        other: [],
    };
    for (const c of commits) {
        const lower = c.subject.toLowerCase();
        if (/^sec(urity)?(\([^)]*\))?[:!]/.test(lower) || /\b(security|cve|xss|csrf|audit|harden)\b/.test(lower)) {
            groups.security.push(c);
        } else if (/^feat(\([^)]*\))?[:!]/.test(lower)) {
            groups.feat.push(c);
        } else if (/^fix(\([^)]*\))?[:!]/.test(lower) || /^perf(\([^)]*\))?[:!]/.test(lower)) {
            groups.fix.push(c);
        } else if (/^(docs|style|ui|ux|refactor|i18n)(\([^)]*\))?[:!]/.test(lower)) {
            groups.ui.push(c);
        } else {
            groups.other.push(c);
        }
    }
    return groups;
}

function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function collectAssets() {
    if (!ASSETS_DIR || !existsSync(ASSETS_DIR)) return [];
    return readdirSync(ASSETS_DIR)
        .filter(name => name !== 'SHA256SUMS.txt' && !name.startsWith('.'))
        .sort()
        .map(name => {
            const st = statSync(path.join(ASSETS_DIR, name));
            return { name, size: formatBytes(st.size) };
        });
}

function describeAsset(name, lang) {
    const lower = name.toLowerCase();
    if (lower.includes('linux-x86_64')) {
        return lang === 'zh'
            ? ['Linux x86_64 (静态 musl)', '含 omni-vault 二进制、/admin/ & /library/ 管理后台与 restore.py']
            : ['Linux x86_64 (static musl)', 'Includes omni-vault binary, /admin/ & /library/ consoles & restore.py'];
    }
    if (lower.includes('linux-aarch64')) {
        return lang === 'zh'
            ? ['Linux ARM64 (静态 musl)', '适用于树莓派 / ARM 云主机，含完整管理后台与恢复工具']
            : ['Linux ARM64 (static musl)', 'For ARM64 servers / Raspberry Pi, with full Admin Consoles & restore.py'];
    }
    if (lower.includes('macos-aarch64')) {
        return lang === 'zh'
            ? ['macOS Apple Silicon (arm64)', '含 omni-vault 原生二进制、两套管理后台与 restore.py']
            : ['macOS Apple Silicon (arm64)', 'Native arm64 binary, both Admin Console bundles & restore.py'];
    }
    if (lower.endsWith('.pkg.tar.zst')) {
        return lang === 'zh'
            ? ['Arch Linux (x86_64)', 'Pacman 原生服务端安装包（含 systemd unit）']
            : ['Arch Linux (x86_64)', 'Native Pacman server package (with systemd unit)'];
    }
    return lang === 'zh' ? ['发行压缩包', '通用附件'] : ['Release Archive', 'Artifact'];
}

function renderCommitSection(groups, lang) {
    const sections = lang === 'zh'
        ? [
              ['feat', '#### ✨ 新特性与架构升级'],
              ['security', '#### 🛡️ 安全加固'],
              ['fix', '#### 🐛 问题修复与稳定性改进'],
              ['ui', '#### 🎨 管理后台 UI/UX 与文档'],
              ['other', '#### 🔧 其他维护'],
          ]
        : [
              ['feat', '#### ✨ New Features & Architecture'],
              ['security', '#### 🛡️ Security'],
              ['fix', '#### 🐛 Bug Fixes & Reliability'],
              ['ui', '#### 🎨 Admin Console UI/UX & Docs'],
              ['other', '#### 🔧 Maintenance'],
          ];
    const parts = [];
    for (const [key, title] of sections) {
        const items = groups[key];
        if (!items.length) continue;
        parts.push(title);
        for (const item of items) {
            parts.push(`- ${item.subject} (\`${item.hash}\`)`);
        }
        parts.push('');
    }
    if (!parts.length) {
        parts.push(lang === 'zh' ? '- 常规构建与版本发布。' : '- Maintenance release.');
        parts.push('');
    }
    return parts.join('\n').trim();
}

function renderAssetTable(assets, tag, lang) {
    if (assets.length > 0) {
        const header = lang === 'zh'
            ? '| 平台 | 文件名 | 大小 | 包含内容 |\n| --- | --- | --- | --- |'
            : '| Platform | File | Size | Contents |\n| --- | --- | --- | --- |';
        const rows = assets.map(a => {
            const [platform, notes] = describeAsset(a.name, lang);
            return `| **${platform}** | \`${a.name}\` | ${a.size} | ${notes} |`;
        });
        return [header, ...rows].join('\n');
    }
    return lang === 'zh'
        ? [
              '| 平台 | 压缩包 | 包含内容 |',
              '| --- | --- | --- |',
              `| **Linux x86_64 (musl)** | \`omnivault-${tag}-linux-x86_64-musl.tar.gz\` | \`omni-vault\` + \`admin/\` + \`admin-library/\` + \`restore.py\` + \`deploy/\` |`,
              `| **Linux ARM64 (musl)** | \`omnivault-${tag}-linux-aarch64-musl.tar.gz\` | \`omni-vault\` + \`admin/\` + \`admin-library/\` + \`restore.py\` + \`deploy/\` |`,
              `| **macOS Apple Silicon** | \`omnivault-${tag}-macos-aarch64.tar.gz\` | \`omni-vault\` + \`admin/\` + \`admin-library/\` + \`restore.py\` + \`deploy/\` |`,
          ].join('\n')
        : [
              '| Platform | Archive | Contents |',
              '| --- | --- | --- |',
              `| **Linux x86_64 (musl)** | \`omnivault-${tag}-linux-x86_64-musl.tar.gz\` | \`omni-vault\` + \`admin/\` + \`admin-library/\` + \`restore.py\` + \`deploy/\` |`,
              `| **Linux ARM64 (musl)** | \`omnivault-${tag}-linux-aarch64-musl.tar.gz\` | \`omni-vault\` + \`admin/\` + \`admin-library/\` + \`restore.py\` + \`deploy/\` |`,
              `| **macOS Apple Silicon** | \`omnivault-${tag}-macos-aarch64.tar.gz\` | \`omni-vault\` + \`admin/\` + \`admin-library/\` + \`restore.py\` + \`deploy/\` |`,
          ].join('\n');
}

function main() {
    const tag = resolveTag();
    const prevTag = findPreviousTag(tag);
    const commits = listCommits(prevTag, tag);
    const groups = classifyCommits(commits);
    const assets = collectAssets();
    const curated = loadCuratedNotes(tag);
    const compareUrl = prevTag
        ? `https://github.com/${REPO}/compare/${prevTag}...${tag}`
        : `https://github.com/${REPO}/commits/${tag}`;

    if (curated) {
        const rendered = curated
            .replaceAll('{{TAG}}', tag)
            .replaceAll('{{ASSETS_ZH}}', renderAssetTable(assets, tag, 'zh'))
            .replaceAll('{{ASSETS_EN}}', renderAssetTable(assets, tag, 'en'))
            .replaceAll('{{COMPARE_URL}}', compareUrl);
        process.stdout.write(`${rendered}\n`);
        return;
    }

    const out = [
        `> 🌐 **语言切换 / Language**: [🇨🇳 简体中文](#简体中文) · [🇬🇧 English](#english)`,
        '',
        `## 简体中文`,
        '',
        `**OmniVault ${tag}** 已发布！OmniVault 是采用 Rust（Axum + SQLite WAL）构建的多书库 **OBLP v1** 藏书与同步服务端，支持本地磁盘与 **Cloudflare R2 / S3** 多存储池共存、不停机在线跨存储迁移、Manifest v4 云端灾备及全新暖纸/深墨双色管理后台。`,
        '',
        `### 📦 发行压缩包说明`,
        '',
        renderAssetTable(assets, tag, 'zh'),
        '',
        `> 💡 **校验与快速安装**：可通过 Homebrew (\`brew install crackrammer/tap/omnivault\`)、Arch Pacman (\`sudo pacman -Sy omnivault\`) 或下载压缩包校验安装：`,
        '```bash',
        'sha256sum -c SHA256SUMS.txt --ignore-missing',
        `tar -xzf omnivault-${tag}-linux-x86_64-musl.tar.gz -C /tmp/omnivault-pkg`,
        '```',
        '',
        `### 📝 变更记录${prevTag ? `（自 \`${prevTag}\` 起）` : ''}`,
        '',
        renderCommitSection(groups, 'zh'),
        '',
        `完整提交对比：[${prevTag ? `${prevTag}...${tag}` : tag}](${compareUrl})`,
        '',
        '---',
        '',
        `## English`,
        '',
        `**OmniVault ${tag}** is out! OmniVault is a Rust (Axum + SQLite WAL) multi-library **OBLP v1** book server and reading-state sync engine featuring Local Disk + **Cloudflare R2 / S3** multi-storage pools, zero-downtime live cross-storage migration, Manifest v4 remote backups, and a redesigned Warm Paper / Midnight Ink Admin Console.`,
        '',
        `### 📦 Release Archives`,
        '',
        renderAssetTable(assets, tag, 'en'),
        '',
        `> 💡 **Verify & Install**: Install via Homebrew (\`brew install crackrammer/tap/omnivault\`), Arch Pacman (\`sudo pacman -Sy omnivault\`), or verify the tarball checksum:`,
        '```bash',
        'sha256sum -c SHA256SUMS.txt --ignore-missing',
        `tar -xzf omnivault-${tag}-linux-x86_64-musl.tar.gz -C /tmp/omnivault-pkg`,
        '```',
        '',
        `### 📝 Changelog${prevTag ? ` (since \`${prevTag}\`)` : ''}`,
        '',
        renderCommitSection(groups, 'en'),
        '',
        `Full Changelog: [${prevTag ? `${prevTag}...${tag}` : tag}](${compareUrl})`,
        '',
    ];

    process.stdout.write(out.join('\n'));
}

main();

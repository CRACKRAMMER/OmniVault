import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

for (const key of ['http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY']) {
    delete process.env[key];
}
process.env.NO_PROXY = '127.0.0.1,localhost';
process.env.no_proxy = '127.0.0.1,localhost';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VAULT_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(VAULT_ROOT, '..');
const VAULT_BIN = path.join(VAULT_ROOT, 'target/debug/omni-vault');
const ADMIN_DIST = path.join(VAULT_ROOT, 'admin-web/dist');
const VAULT_BASE_DIST = path.join(VAULT_ROOT, 'admin-web/dist-vault');

// Resolve playwright from env override, local admin-web/node_modules, sibling OmniReader, or global module path
const pwCandidates = [
    process.env.PLAYWRIGHT_MODULE_PATH,
    path.join(VAULT_ROOT, 'admin-web/node_modules/playwright/index.mjs'),
    path.join(VAULT_ROOT, 'node_modules/playwright/index.mjs'),
    path.join(REPO_ROOT, 'OmniReader/node_modules/playwright/index.mjs'),
    path.join(REPO_ROOT, 'omnireader/node_modules/playwright/index.mjs'),
    path.join(REPO_ROOT, 'OmniReader/omnireader/node_modules/playwright/index.mjs'),
].filter(Boolean);
const foundPw = pwCandidates.find(p => existsSync(p));
const { chromium } = await import(foundPw ? pathToFileURL(foundPw).href : 'playwright');

function resolveChromiumExecutable() {
    if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
        return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
    }
    try {
        const pinned = chromium.executablePath();
        if (pinned && existsSync(pinned)) return undefined;
    } catch {
        // fallback below
    }
    const cacheDir = path.join(homedir(), '.cache', 'ms-playwright');
    if (existsSync(cacheDir)) {
        const dirs = readdirSync(cacheDir)
            .filter(d => d.startsWith('chromium'))
            .sort()
            .reverse();
        for (const dir of dirs) {
            for (const rel of [
                path.join('chrome-linux64', 'chrome'),
                path.join('chrome-headless-shell-linux64', 'chrome-headless-shell'),
            ]) {
                const candidate = path.join(cacheDir, dir, rel);
                if (existsSync(candidate)) return candidate;
            }
        }
    }
    return undefined;
}

function getFreePort() {
    return new Promise((resolve, reject) => {
        const srv = createNetServer();
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            const port = addr.port;
            srv.close(() => resolve(port));
        });
    });
}

async function waitForHealth(baseUrl, proc, getStderr, timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (proc.exitCode !== null) {
            throw new Error(`omni-vault exited early (${proc.exitCode}): ${getStderr()}`);
        }
        try {
            const res = await fetch(`${baseUrl}/healthz`);
            if (res.ok) return;
        } catch {
            // retry
        }
        await new Promise(r => setTimeout(r, 120));
    }
    throw new Error(`Timed out waiting for ${baseUrl}/healthz; stderr: ${getStderr()}`);
}

function signCitadelHeaders(secret, { ts, appId, uid, email, name, globalRole, appRole, allowAdmin, perms }) {
    const allowStr = allowAdmin ? 'true' : 'false';
    const canonical = `v2\n${ts}\n${appId}\n${uid}\n${email}\n${name}\n${globalRole}\n${appRole}\n${allowStr}\n${perms}`;
    return 'v2=' + crypto.createHmac('sha256', secret).update(canonical).digest('hex');
}

function startVaultProxy(upstreamPort, citadelSecret, persona) {
    return new Promise((resolve, reject) => {
        const server = http.createServer(async (req, res) => {
            try {
                const reqUrl = req.url || '/';
                if (!reqUrl.startsWith('/vault/')) {
                    res.writeHead(404);
                    res.end('Outside /vault/ prefix');
                    return;
                }
                const upstreamPath = '/admin/' + reqUrl.slice('/vault/'.length);
                const chunks = [];
                for await (const c of req) chunks.push(c);
                const bodyBuf = Buffer.concat(chunks);

                const ts = String(Math.floor(Date.now() / 1000));
                const allowAdmin = persona.allowAdmin !== false;
                const sig = signCitadelHeaders(citadelSecret, {
                    ts,
                    appId: 'omnivault',
                    uid: persona.uid,
                    email: persona.email,
                    name: persona.name,
                    globalRole: persona.globalRole || 'user',
                    appRole: persona.role,
                    allowAdmin,
                    perms: persona.perms,
                });

                const headers = {
                    'X-Citadel-User-Id': persona.uid,
                    'X-Citadel-Email': persona.email,
                    'X-Citadel-Name': persona.name,
                    'X-Citadel-Global-Role': persona.globalRole || 'user',
                    'X-Citadel-App-Id': 'omnivault',
                    'X-Citadel-App-Role': persona.role,
                    'X-Citadel-Allow-Admin': allowAdmin ? 'true' : 'false',
                    'X-Citadel-Permissions': persona.perms,
                    'X-Citadel-Timestamp': ts,
                    'X-Citadel-Signature': sig,
                };
                if (req.headers['content-type']) {
                    headers['Content-Type'] = req.headers['content-type'];
                }
                if (req.headers.origin) headers.Origin = req.headers.origin;
                if (req.headers.referer) headers.Referer = req.headers.referer;

                const upstreamRes = await fetch(`http://127.0.0.1:${upstreamPort}${upstreamPath}`, {
                    method: req.method,
                    headers,
                    body: ['GET', 'HEAD'].includes(req.method || 'GET') ? undefined : bodyBuf,
                });

                const buf = Buffer.from(await upstreamRes.arrayBuffer());
                const outHeaders = {};
                upstreamRes.headers.forEach((v, k) => {
                    const lower = k.toLowerCase();
                    if (lower !== 'transfer-encoding' && lower !== 'content-encoding' && lower !== 'content-length') {
                        outHeaders[k] = v;
                    }
                });
                outHeaders['content-length'] = String(buf.byteLength);
                res.writeHead(upstreamRes.status, outHeaders);
                res.end(buf);
            } catch (err) {
                res.writeHead(502);
                res.end(String(err));
            }
        });
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const addr = server.address();
            resolve({ server, url: `http://127.0.0.1:${addr.port}` });
        });
    });
}

async function runSoloAdminTest(browser) {
    const dataDir = mkdtempSync(path.join(tmpdir(), 'omnivault-admin-solo-'));
    const port = await getFreePort();
    const token = 'admin-solo-master-secret-999';
    writeFileSync(
        path.join(dataDir, 'scanned-classic.txt'),
        'Chapter 1\n\nScanned top-level public classic for Admin Console E2E.\n',
    );

    const proc = spawn(
        VAULT_BIN,
        [
            '--storage',
            dataDir,
            '--host',
            '127.0.0.1',
            '--port',
            String(port),
            '--token',
            token,
            '--admin-dir',
            ADMIN_DIST,
        ],
        { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let stderr = '';
    proc.stderr.on('data', d => { stderr += d.toString(); });
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        await waitForHealth(baseUrl, proc, () => stderr);

        // Create a pairing session so Access & Sessions has one to revoke
        const sessRes = await fetch(`${baseUrl}/protocol/v1/auth/sessions`, {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${token}`,
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ device_name: 'Admin E2E Tablet', platform: 'web' }),
        });
        assert.equal(sessRes.status, 201);
        const sessData = await sessRes.json();

        const context = await browser.newContext({
            viewport: { width: 1280, height: 800 },
            locale: 'en-US',
        });
        const page = await context.newPage();
        const errors = [];
        page.on('pageerror', e => errors.push(`pageerror: ${e.message}`));
        page.on('console', msg => {
            if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
        });

        await page.goto(`${baseUrl}/admin/`, { waitUntil: 'networkidle' });
        await page.getByTestId('admin-login-screen').waitFor();
        // Reset expected unauthenticated 401 probe before signing in
        errors.length = 0;
        await page.getByTestId('admin-token-input').fill(token);
        await page.getByTestId('admin-login-submit').click();
        await page.getByTestId('admin-console').waitFor();

        // Verify HttpOnly cookie login never persists plaintext secrets in Web Storage
        const storageSecrets = await page.evaluate(() => ({
            sessionLen: sessionStorage.length,
            localLen: localStorage.length,
        }));
        assert.equal(storageSecrets.sessionLen, 0, 'Admin login must not write tokens to sessionStorage');
        assert.equal(storageSecrets.localLen, 0, 'Admin login must not write tokens to localStorage');

        // 1. Overview & i18n auto-detection + manual override + reset to auto
        assert.equal(await page.getByTestId('stat-public-books').textContent(), '1 / 0');
        await page.getByTestId('admin-auth-modes').waitFor();
        assert.equal(await page.evaluate(() => document.documentElement.lang), 'en');
        await page.getByText('Overview & Storage Quotas').waitFor();
        // Manually switch to Simplified Chinese -> UI updates immediately and persists across reload
        await page.getByTestId('admin-locale-select').selectOption('zh-CN');
        assert.equal(await page.evaluate(() => document.documentElement.lang), 'zh-CN');
        await page.getByText('概览与存储配额').waitFor();
        await page.reload({ waitUntil: 'networkidle' });
        await page.getByTestId('admin-console').waitFor();
        assert.equal(await page.evaluate(() => document.documentElement.lang), 'zh-CN');
        await page.getByText('概览与存储配额').waitFor();
        // Reset back to System Auto -> reverts to en-US and clears localStorage override
        await page.getByTestId('admin-locale-select').selectOption('auto');
        assert.equal(await page.evaluate(() => document.documentElement.lang), 'en');
        assert.equal(await page.evaluate(() => localStorage.length), 0);

        // Verify dark mode toggle sets color-scheme=dark and toggling back clears localStorage override
        await page.getByTestId('admin-theme-toggle').click();
        assert.equal(
            await page.evaluate(() => document.querySelector('meta[name="color-scheme"]')?.content),
            'dark',
        );
        await page.getByTestId('admin-theme-toggle').click();
        assert.equal(
            await page.evaluate(() => document.querySelector('meta[name="color-scheme"]')?.content),
            'light dark',
        );
        assert.equal(await page.evaluate(() => localStorage.length), 0);

        // 1b. Libraries & Grants: create private library via Drawer, pre-authorize email via Drawer
        await page.getByTestId('admin-nav-libraries').click();
        await page.getByTestId('admin-open-create-lib-btn').click();
        await page.getByTestId('admin-new-lib-name').fill('科幻私有库');
        await page.getByTestId('admin-new-lib-vis').selectOption('private');
        await page.getByTestId('admin-create-lib-btn').click();
        await page.getByTestId('admin-libraries-table').getByText('科幻私有库').waitFor();
        const privLibRow = page.locator('[data-testid^="admin-lib-row-"]').filter({ hasText: '科幻私有库' }).first();
        const privLibId = (await privLibRow.getAttribute('data-testid')).replace('admin-lib-row-', '');
        await page.getByTestId(`admin-manage-grants-${privLibId}`).click();
        await page.getByTestId('admin-grant-email-input').fill('reader@example.com');
        await page.getByTestId('admin-grant-submit').click();
        await page.getByTestId('admin-grants-table').getByText('reader@example.com').first().waitFor();
        await page.keyboard.press('Escape');

        // 2. Catalog: upload directly from browser UI, drop another file, scan, assign multi-library, re-extract, soft delete
        await page.getByTestId('admin-nav-catalog').click();
        const uploadTmpDir = mkdtempSync(path.join(tmpdir(), 'omnivault-admin-upload-'));
        const uploadPath = path.join(uploadTmpDir, 'admin-browser-upload.txt');
        writeFileSync(uploadPath, 'Chapter 1\n\nUploaded straight from Admin Console.\n');
        await page.getByTestId('admin-upload-input').setInputFiles(uploadPath);
        await page.getByTestId('admin-upload-btn').click();
        await page.getByText('admin-browser-upload.txt').waitFor();
        rmSync(uploadTmpDir, { recursive: true, force: true });

        writeFileSync(
            path.join(dataDir, 'second-scan.txt'),
            'Chapter 1\n\nSecond scanned book.\n',
        );
        await page.getByTestId('admin-scan-btn').click();
        await page.getByText('second-scan.txt').waitFor();

        const firstRow = page.locator('[data-testid^="admin-book-"]').first();
        const rowTestId = await firstRow.getAttribute('data-testid');
        const bookId = rowTestId.replace('admin-book-', '');

        await page.getByTestId(`admin-edit-libs-${bookId}`).click();
        await page.getByTestId(`admin-save-libs-${bookId}`).click();
        await page.getByTestId('admin-banner').waitFor();
        await page.getByTestId(`admin-reextract-${bookId}`).click();
        await page.getByTestId('admin-banner').waitFor();

        // Soft delete into trash
        await page.getByTestId(`admin-delete-${bookId}`).click();
        await page.getByTestId(`admin-book-${bookId}`).waitFor({ state: 'detached' });

        // 3. Storage Pools tab: verify Local Disk pool & R2 preset inside Drawer in en & zh-CN
        await page.getByTestId('admin-nav-pools').click();
        await page.getByTestId('admin-pools-table').waitFor();
        await page.getByTestId('admin-pool-row-local').waitFor();
        await page.getByTestId('admin-test-pool-local').click();
        await page.getByTestId('admin-banner').waitFor();
        await page.getByTestId('admin-open-add-pool-btn').click();
        await page.getByTestId('admin-pool-preset-r2').click();
        assert.equal(await page.getByTestId('admin-pool-region').inputValue(), 'auto');
        assert.equal(await page.getByTestId('admin-pool-bucket').inputValue(), 'omnivault-books');
        await page.keyboard.press('Escape');
        await page.getByTestId('admin-locale-select').selectOption('zh-CN');
        await page.getByText('多存储池与跨存储迁移').waitFor();
        await page.getByTestId('admin-locale-select').selectOption('auto');
        assert.equal(await page.evaluate(() => localStorage.length), 0);

        // 3a. Settings tab: verify live runtime settings edit & reset
        await page.getByTestId('admin-nav-settings').click();
        await page.getByTestId('admin-runtime-settings-card').waitFor();
        await page.getByTestId('admin-setting-server-name').fill('Warm Study Vault');
        await page.getByTestId('admin-settings-save-btn').click();
        await page.getByText('Saved and applied live runtime settings').waitFor();
        await page.getByTestId('admin-settings-reset-btn').click();
        await page.getByText('Reset overrides back to startup environment defaults').waitFor();

        // 3b. Trash & Backups: create backup, download .tar.gz, delete backup, restore, then trash again & purge permanently
        await page.getByTestId('admin-nav-storage').click();
        await page.getByTestId('admin-create-backup-btn').click();
        const backupRow = page.locator('[data-testid^="admin-backup-"]').first();
        await backupRow.waitFor();
        const backupName = (await backupRow.getAttribute('data-testid')).replace('admin-backup-', '');
        const [download] = await Promise.all([
            page.waitForEvent('download'),
            page.getByTestId(`admin-download-backup-${backupName}`).click(),
        ]);
        assert.equal(download.suggestedFilename(), `${backupName}.tar.gz`);
        const dlPath = await download.path();
        assert.ok(dlPath, 'Downloaded backup path should exist');
        await page.getByTestId(`admin-delete-backup-${backupName}`).click();
        await page.getByTestId(`admin-backup-${backupName}`).waitFor({ state: 'detached' });

        // Restore book from trash, then verify it returns to catalog, then trash + purge permanently
        await page.getByTestId(`admin-restore-${bookId}`).click();
        await page.getByTestId(`admin-trash-${bookId}`).waitFor({ state: 'detached' });

        await page.getByTestId('admin-nav-catalog').click();
        await page.getByTestId(`admin-delete-${bookId}`).click();
        await page.getByTestId('admin-nav-storage').click();
        await page.getByTestId(`admin-purge-${bookId}`).click();
        await page.getByText('freed physical blob').waitFor();

        // 4. Access & Tokens: issue scoped token + revoke pairing session and verify 401
        await page.getByTestId('admin-nav-access').click();
        await page.getByTestId('admin-token-device-input').fill('Browser E2E Kindle');
        await page.getByTestId('admin-issue-token-submit').click();
        await page.getByTestId('admin-minted-token-value').waitFor();
        const mintedVal = (await page.getByTestId('admin-minted-token-value').textContent()).trim();
        assert.ok(mintedVal.startsWith('ov2_'), `Expected ov2_ token, got ${mintedVal}`);
        await page.getByTestId(`admin-session-${sessData.session_id}`).waitFor();
        await page.getByTestId(`admin-revoke-session-${sessData.session_id}`).click();
        await page.getByTestId(`admin-session-${sessData.session_id}`).waitFor({ state: 'detached' });

        const checkRevoked = await fetch(`${baseUrl}/protocol/v1/auth/me`, {
            headers: { Authorization: `Bearer ${sessData.session_token}` },
        });
        assert.equal(checkRevoked.status, 401, 'Revoked pairing session must return 401');

        assert.deepEqual(errors, [], `Solo admin console errors: ${errors.join('; ')}`);
        await context.close();
        console.log('PASS: Admin Console Solo Mode (/admin/) E2E');
    } finally {
        proc.kill('SIGTERM');
        await new Promise(r => proc.once('exit', r));
        rmSync(dataDir, { recursive: true, force: true });
    }
}

async function runCitadelVaultSubpathTest(browser) {
    const dataDir = mkdtempSync(path.join(tmpdir(), 'omnivault-admin-vault-'));
    const vaultPort = await getFreePort();
    const hmacSecret = 'citadel-e2e-hmac-secret-xyz';
    writeFileSync(path.join(dataDir, 'public-guide.txt'), 'Public guide content\n');

    const librarianProxy = await startVaultProxy(vaultPort, hmacSecret, {
        uid: 'u_lib_1',
        email: 'librarian@example.com',
        name: 'Librarian',
        role: 'librarian',
        perms: 'books:read,books:upload_private,books:write_public,sync:rw,vault:scan,vault:trash',
    });

    // Start OmniVault with Citadel config + dist-vault built with VITE_ADMIN_BASE=/vault/
    const proc = spawn(
        VAULT_BIN,
        [
            '--storage',
            dataDir,
            '--host',
            '127.0.0.1',
            '--port',
            String(vaultPort),
            '--admin-dir',
            VAULT_BASE_DIST,
            '--citadel-internal-url',
            'http://127.0.0.1:9',
            '--citadel-public-url',
            librarianProxy.url,
            '--citadel-internal-secret',
            'unused-internal-secret',
            '--citadel-header-hmac-secret',
            hmacSecret,
        ],
        { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let stderr = '';
    proc.stderr.on('data', d => { stderr += d.toString(); });

    try {
        await waitForHealth(`http://127.0.0.1:${vaultPort}`, proc, () => stderr);

        const context = await browser.newContext({
            viewport: { width: 1280, height: 800 },
            locale: 'en-US',
        });
        const page = await context.newPage();
        const errors = [];
        const failedUrls = [];
        page.on('pageerror', e => errors.push(`pageerror: ${e.message}`));
        page.on('console', msg => {
            if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
        });
        page.on('response', res => {
            if (res.status() >= 400) failedUrls.push(`${res.status()} ${res.url()}`);
        });

        // Open deep subpath `/vault/catalog` directly to verify BASE_URL asset & API resolution!
        await page.goto(`${librarianProxy.url}/vault/catalog`, { waitUntil: 'networkidle' });
        await page.getByTestId('admin-console').waitFor();

        // ForwardAuth succeeded with zero login modal!
        assert.equal(await page.getByTestId('admin-login-screen').count(), 0);
        // Unassigned librarian sees Catalog & Trash, NOT Access (which requires admin:*), and sees 0 books until assigned a library
        await page.getByTestId('admin-nav-catalog').click();
        await page.getByText('No books found.').waitFor();
        assert.equal(await page.getByTestId('admin-nav-access').count(), 0, 'Librarian must not see admin-only Access tab');
        assert.equal(await page.getByTestId('admin-nav-pools').count(), 0, 'Librarian must not see admin-only Storage Pools tab');
        assert.equal(await page.getByTestId('admin-nav-settings').count(), 0, 'Librarian must not see admin-only Settings tab');
        await page.getByTestId('admin-nav-storage').click();
        assert.equal(await page.getByTestId('admin-create-backup-btn').count(), 0, 'Librarian without vault:backup must not see Create Backup');

        assert.deepEqual(failedUrls, [], `Unexpected HTTP >=400 under /vault/ subpath: ${failedUrls.join(', ')}`);
        assert.deepEqual(errors, [], `Vault subpath console errors: ${errors.join('; ')}`);
        await context.close();

        // Also verify automatic Chinese locale adaptation when browser/system prefers zh-CN
        const zhContext = await browser.newContext({
            viewport: { width: 1280, height: 800 },
            locale: 'zh-CN',
        });
        const zhPage = await zhContext.newPage();
        await zhPage.goto(`${librarianProxy.url}/vault/`, { waitUntil: 'networkidle' });
        await zhPage.getByTestId('admin-console').waitFor();
        assert.equal(await zhPage.evaluate(() => document.documentElement.lang), 'zh-CN');
        assert.equal(await zhPage.title(), 'OmniVault 管理后台');
        assert.equal(await zhPage.evaluate(() => localStorage.length), 0);
        await zhPage.getByTestId('admin-nav-overview').getByText('概览与配额').waitFor();
        await zhPage.getByTestId('admin-nav-catalog').click();
        await zhPage.getByText('未找到符合条件的书籍。').waitFor();
        await zhContext.close();
        console.log('PASS: Admin Console Citadel ForwardAuth Subpath (/vault/ + Librarian RBAC + zh-CN/en i18n) E2E');
    } finally {
        librarianProxy.server.close();
        proc.kill('SIGTERM');
        await new Promise(r => proc.once('exit', r));
        rmSync(dataDir, { recursive: true, force: true });
    }
}

async function main() {
    const executablePath = resolveChromiumExecutable();
    const browser = await chromium.launch({ headless: true, executablePath });
    try {
        await runSoloAdminTest(browser);
        await runCitadelVaultSubpathTest(browser);
    } finally {
        await browser.close();
    }
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});

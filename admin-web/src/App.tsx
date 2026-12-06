import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
    AlertCircle,
    Archive,
    ArrowLeft,
    BookOpen,
    CheckCircle2,
    HardDrive,
    KeyRound,
    LayoutDashboard,
    Library,
    LogOut,
    Menu,
    Moon,
    Settings,
    Sun,
    X,
} from 'lucide-react';
import {
    adminApi,
    AdminApiError,
    setEphemeralBearer,
    type AdminBookRow,
    type AdminLibraryRow,
    type AdminOverview,
    type AdminSettingsPayload,
    type AdminUserInfo,
    type BackupEntry,
    type CreatedSessionToken,
    type DeviceSessionInfo,
    type EffectiveSettings,
    type LibraryGrantInfo,
    type LibraryGrantRole,
    type StorageBackendRow,
    type StorageTransferJobRow,
} from './api.ts';
import { useI18n, type LocalePreference } from './i18n.tsx';
import { AccessTokensPage } from './pages/AccessTokensPage.tsx';
import { CatalogPage } from './pages/CatalogPage.tsx';
import { LibrariesPage } from './pages/LibrariesPage.tsx';
import { OverviewPage } from './pages/OverviewPage.tsx';
import { SettingsPage } from './pages/SettingsPage.tsx';
import { StoragePoolsPage } from './pages/StoragePoolsPage.tsx';
import { TrashBackupsPage } from './pages/TrashBackupsPage.tsx';
import { useTheme } from './theme.tsx';
import { hasPerm, safeHttpUrl } from './utils/format.ts';

type Tab = 'overview' | 'libraries' | 'catalog' | 'pools' | 'storage' | 'access' | 'settings';

const BRAND_ICON_SRC = `${
    import.meta.env.BASE_URL.endsWith('/') ? import.meta.env.BASE_URL : `${import.meta.env.BASE_URL}/`
}favicon.svg`;

function LocaleSwitcher() {
    const { systemLocale, preference, setPreference, t } = useI18n();
    const resolvedLabel = systemLocale === 'zh-CN' ? t('lang.zhCN') : t('lang.en');
    return (
        <select
            value={preference}
            onChange={e => setPreference(e.target.value as LocalePreference)}
            aria-label={t('lang.label')}
            data-testid="admin-locale-select"
            className="select locale-select"
        >
            <option value="auto">{t('lang.auto', { resolved: resolvedLabel })}</option>
            <option value="zh-CN">{t('lang.zhCN')}</option>
            <option value="en">{t('lang.en')}</option>
        </select>
    );
}

function ThemeToggleButton({ testId = 'admin-theme-toggle' }: { testId?: string }) {
    const { resolved, cycleTheme } = useTheme();
    const { t } = useI18n();
    const label = resolved === 'dark' ? t('theme.toggleToLight') : t('theme.toggleToDark');
    return (
        <button
            type="button"
            onClick={cycleTheme}
            aria-label={label}
            title={label}
            data-testid={testId}
            className="icon-btn"
        >
            {resolved === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
        </button>
    );
}

export function App() {
    const { t } = useI18n();

    const [tab, setTab] = useState<Tab>('overview');
    const [mobileNavOpen, setMobileNavOpen] = useState(false);
    const [overview, setOverview] = useState<AdminOverview | null>(null);
    const [authNeeded, setAuthNeeded] = useState(false);
    const [tokenInput, setTokenInput] = useState('');
    const [banner, setBanner] = useState<{ kind: 'info' | 'error'; text: string } | null>(null);
    const [busy, setBusy] = useState(false);

    // Domain data
    const [libraries, setLibraries] = useState<AdminLibraryRow[]>([]);
    const [users, setUsers] = useState<AdminUserInfo[]>([]);
    const [selectedGrantLibId, setSelectedGrantLibId] = useState('');
    const [grants, setGrants] = useState<LibraryGrantInfo[]>([]);

    const [books, setBooks] = useState<AdminBookRow[]>([]);
    const [searchQ, setSearchQ] = useState('');
    const [visFilter, setVisFilter] = useState<'all' | 'public' | 'private'>('all');
    const [libFilter, setLibFilter] = useState('all');
    const [uploadLibIds, setUploadLibIds] = useState<string[]>([]);

    const [trash, setTrash] = useState<AdminBookRow[]>([]);
    const [backups, setBackups] = useState<BackupEntry[]>([]);

    const [storagePools, setStoragePools] = useState<StorageBackendRow[]>([]);
    const [transfers, setTransfers] = useState<StorageTransferJobRow[]>([]);
    const [transferSrcId, setTransferSrcId] = useState('local');
    const [transferDstId, setTransferDstId] = useState('');

    const [sessions, setSessions] = useState<DeviceSessionInfo[]>([]);
    const [mintedToken, setMintedToken] = useState<CreatedSessionToken | null>(null);
    const [settings, setSettings] = useState<AdminSettingsPayload | null>(null);

    const libraryById = useMemo(() => {
        const map = new Map<string, AdminLibraryRow>();
        for (const lib of libraries) map.set(lib.id, lib);
        return map;
    }, [libraries]);

    const storagePoolById = useMemo(() => {
        const map = new Map<string, StorageBackendRow>();
        for (const pool of storagePools) map.set(pool.id, pool);
        return map;
    }, [storagePools]);

    const formatPoolName = useCallback(
        (id?: string | null) => {
            if (!id || id === 'local') {
                const local = storagePoolById.get('local');
                if (local && local.name && local.name !== 'Local Disk') return local.name;
                return t('overview.localDiskName');
            }
            return storagePoolById.get(id)?.name || id;
        },
        [storagePoolById, t],
    );

    const formatRoleLabel = useCallback(
        (role: string) => {
            if (role === 'admin') return t('role.admin');
            if (role === 'librarian') return t('role.librarian');
            if (role === 'viewer') return t('role.viewer');
            if (role === 'member') return t('role.member');
            if (role === 'guest') return t('role.guest');
            return role;
        },
        [t],
    );

    const formatAuthModeLabel = useCallback(
        (mode: string) => {
            if (mode === 'forward_auth') return t('authMode.forward_auth');
            if (mode === 'citadel_forward_auth') return t('authMode.citadel_forward_auth');
            if (mode === 'citadel_bearer') return t('authMode.citadel_bearer');
            if (mode === 'oauth2_pkce') return t('authMode.oauth2_pkce');
            if (mode === 'bearer_token') return t('authMode.bearer_token');
            if (mode === 'admin_session' || mode === 'admin_cookie')
                return t('authMode.admin_session');
            if (mode === 'admin_token') return t('authMode.admin_token');
            if (mode === 'legacy_token') return t('authMode.legacy_token');
            return mode;
        },
        [t],
    );

    const formatVisibilityLabel = useCallback(
        (vis: string) =>
            vis === 'public' ? t('libraries.visPublicBadge') : t('libraries.visPrivateBadge'),
        [t],
    );

    const formatGrantRoleBadge = useCallback(
        (role: LibraryGrantRole) => {
            if (role === 'manager') return t('grants.roleManagerBadge');
            if (role === 'contributor') return t('grants.roleContributorBadge');
            return t('grants.roleReaderBadge');
        },
        [t],
    );

    const formatScopeBadge = useCallback(
        (scope: string) => {
            if (scope === 'catalog') return t('access.scopeCatalogBadge');
            if (scope === 'sync') return t('access.scopeSyncBadge');
            if (scope === 'all') return t('access.scopeAllBadge');
            return scope || t('access.scopeLegacyBadge');
        },
        [t],
    );

    const formatTransferStatus = useCallback(
        (status: string) => {
            if (status === 'running') return t('pools.statusRunning');
            if (status === 'completed') return t('pools.statusCompleted');
            if (status === 'completed_with_errors' || status === 'partial_failed')
                return t('pools.statusPartialFailed');
            if (status === 'canceled' || status === 'cancelled') return t('pools.statusCancelled');
            return t('pools.statusFailed');
        },
        [t],
    );

    const loadOverview = useCallback(async () => {
        try {
            const ov = await adminApi.getOverview();
            setOverview(ov);
            setAuthNeeded(false);
            return ov;
        } catch (err) {
            if (err instanceof AdminApiError && err.status === 401) {
                setAuthNeeded(true);
                setOverview(null);
                return null;
            }
            setBanner({
                kind: 'error',
                text: err instanceof Error ? err.message : t('login.loadOverviewFailed'),
            });
            return null;
        }
    }, [t]);

    const loadLibraries = useCallback(async () => {
        const res = await adminApi.listLibraries();
        setLibraries(res.libraries);
        setUploadLibIds(prev => {
            const valid = prev.filter(id => res.libraries.some(l => l.id === id));
            if (valid.length > 0) return valid;
            return res.libraries[0] ? [res.libraries[0].id] : [];
        });
        return res.libraries;
    }, []);

    const loadUsers = useCallback(async () => {
        const res = await adminApi.listUsers();
        setUsers(res.users);
        return res.users;
    }, []);

    const loadGrantsFor = useCallback(async (libraryId: string) => {
        if (!libraryId) {
            setGrants([]);
            return;
        }
        const res = await adminApi.listLibraryGrants(libraryId);
        setGrants(res.grants);
    }, []);

    const filtersRef = useRef({ searchQ, visFilter, libFilter });
    filtersRef.current = { searchQ, visFilter, libFilter };
    const transferSrcRef = useRef(transferSrcId);
    transferSrcRef.current = transferSrcId;
    const overviewRef = useRef(overview);
    overviewRef.current = overview;
    const catalogSeqRef = useRef(0);

    const loadCatalog = useCallback(
        async (q?: string, vis?: 'all' | 'public' | 'private', lid?: string) => {
            const seq = ++catalogSeqRef.current;
            const cur = filtersRef.current;
            const res = await adminApi.listBooks({
                q: q ?? cur.searchQ,
                visibility: vis ?? cur.visFilter,
                library_id: lid ?? cur.libFilter,
            });
            if (seq === catalogSeqRef.current) {
                setBooks(res.items);
            }
        },
        [],
    );

    const loadStoragePools = useCallback(async () => {
        const res = await adminApi.listStorageBackends();
        setStoragePools(res.backends);
        const srcId = transferSrcRef.current;
        setTransferDstId(prev => {
            if (prev && res.backends.some(b => b.id === prev && b.id !== srcId)) {
                return prev;
            }
            const other = res.backends.find(b => b.id !== srcId);
            return other ? other.id : '';
        });
        return res.backends;
    }, []);

    const loadTransfers = useCallback(async () => {
        const res = await adminApi.listStorageTransfers();
        setTransfers(res.jobs);
        return res.jobs;
    }, []);

    const loadStorage = useCallback(
        async (ov: AdminOverview) => {
            const tasks: Promise<unknown>[] = [];
            if (hasPerm(ov, 'vault:trash')) {
                tasks.push(adminApi.listTrash().then(r => setTrash(r.items)));
            }
            if (hasPerm(ov, 'vault:backup')) {
                tasks.push(adminApi.listBackups().then(r => setBackups(r.backups)));
            }
            if (hasPerm(ov, 'admin:*')) {
                tasks.push(loadStoragePools());
            }
            await Promise.all(tasks);
        },
        [loadStoragePools],
    );

    const loadSessions = useCallback(
        async (ov: AdminOverview) => {
            if (!hasPerm(ov, 'admin:*')) return;
            const [res] = await Promise.all([
                adminApi.listSessions(),
                loadUsers(),
                loadLibraries(),
            ]);
            setSessions(res.sessions);
        },
        [loadUsers, loadLibraries],
    );

    const loadSettings = useCallback(async () => {
        const data = await adminApi.getSettings();
        setSettings(data);
        return data;
    }, []);

    useEffect(() => {
        void loadOverview();
    }, [loadOverview]);

    const authPrincipalKey = overview
        ? `${overview.principal.id}:${overview.principal.role}:${(overview.principal.permissions || []).join(',')}`
        : '';

    useEffect(() => {
        const ov = overviewRef.current;
        if (!ov || !authPrincipalKey) return;
        const onErr = (err: unknown) =>
            setBanner({
                kind: 'error',
                text: err instanceof Error ? err.message : t('common.failed'),
            });

        if (tab === 'overview') {
            if (hasPerm(ov, 'admin:*')) {
                void loadStoragePools().catch(() => {});
            }
        } else if (tab === 'libraries' && hasPerm(ov, 'books:write_public')) {
            const tasks: Promise<unknown>[] = [loadLibraries()];
            if (hasPerm(ov, 'admin:*')) {
                tasks.push(loadUsers(), loadStoragePools());
            }
            void Promise.all(tasks).catch(onErr);
        } else if (tab === 'catalog' && hasPerm(ov, 'books:write_public')) {
            const tasks: Promise<unknown>[] = [loadLibraries(), loadCatalog()];
            if (hasPerm(ov, 'admin:*')) tasks.push(loadStoragePools());
            void Promise.all(tasks).catch(onErr);
        } else if (tab === 'pools' && hasPerm(ov, 'admin:*')) {
            void Promise.all([loadStoragePools(), loadTransfers(), loadLibraries()]).catch(onErr);
        } else if (tab === 'storage') {
            void loadStorage(ov).catch(onErr);
        } else if (tab === 'access' && hasPerm(ov, 'admin:*')) {
            void loadSessions(ov).catch(onErr);
        } else if (tab === 'settings' && hasPerm(ov, 'admin:*')) {
            void loadSettings().catch(onErr);
        }
    }, [
        tab,
        authPrincipalKey,
        loadLibraries,
        loadUsers,
        loadCatalog,
        loadStoragePools,
        loadTransfers,
        loadStorage,
        loadSessions,
        loadSettings,
        t,
    ]);

    useEffect(() => {
        const ov = overviewRef.current;
        if (tab === 'libraries' && selectedGrantLibId && ov && hasPerm(ov, 'admin:*')) {
            void loadGrantsFor(selectedGrantLibId).catch(err =>
                setBanner({
                    kind: 'error',
                    text: err instanceof Error ? err.message : t('common.failed'),
                }),
            );
        }
    }, [tab, selectedGrantLibId, authPrincipalKey, loadGrantsFor, t]);

    const hasRunningTransfer = useMemo(
        () => transfers.some(job => job.status === 'running'),
        [transfers],
    );

    useEffect(() => {
        const ov = overviewRef.current;
        if (tab !== 'pools' || !hasRunningTransfer || !ov || !hasPerm(ov, 'admin:*')) {
            return;
        }
        const timer = window.setInterval(() => {
            void Promise.all([loadTransfers(), loadStoragePools(), loadOverview()]).catch(() => {});
        }, 1500);
        return () => window.clearInterval(timer);
    }, [tab, hasRunningTransfer, authPrincipalKey, loadTransfers, loadStoragePools, loadOverview]);

    const switchTab = (next: Tab) => {
        setTab(next);
        setMobileNavOpen(false);
    };

    // Auth handlers
    const handleTokenLogin = async (e: FormEvent) => {
        e.preventDefault();
        setBusy(true);
        setBanner(null);
        const secret = tokenInput.trim();
        try {
            if (secret.startsWith('cit_pat_') || secret.startsWith('cit_at_')) {
                setEphemeralBearer(secret);
                const ov = await loadOverview();
                if (!ov) {
                    setEphemeralBearer('');
                    setBanner({ kind: 'error', text: t('login.invalidCitadel') });
                } else {
                    setTokenInput('');
                }
                return;
            }
            setEphemeralBearer('');
            await adminApi.login(secret);
            const ov = await loadOverview();
            if (!ov) {
                setBanner({ kind: 'error', text: t('login.invalidPassword') });
            } else {
                setTokenInput('');
            }
        } catch (err) {
            setEphemeralBearer('');
            setBanner({
                kind: 'error',
                text: err instanceof Error ? err.message : t('login.invalidPassword'),
            });
        } finally {
            setBusy(false);
        }
    };

    const handleSignOut = async () => {
        setBusy(true);
        try {
            await adminApi.logout().catch(() => {});
        } finally {
            setEphemeralBearer('');
            setTokenInput('');
            setOverview(null);
            setLibraries([]);
            setUsers([]);
            setGrants([]);
            setSelectedGrantLibId('');
            setBooks([]);
            setTrash([]);
            setBackups([]);
            setStoragePools([]);
            setTransfers([]);
            setSessions([]);
            setMintedToken(null);
            setSettings(null);
            setAuthNeeded(true);
            setBusy(false);
        }
    };

    if (authNeeded) {
        return (
            <div className="login-shell" data-testid="admin-login-screen">
                <form className="card login-card" onSubmit={e => void handleTokenLogin(e)}>
                    <div
                        style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'flex-start',
                            gap: 10,
                        }}
                    >
                        <div className="brand-header" style={{ padding: 0 }}>
                            <img src={BRAND_ICON_SRC} alt="" className="brand-icon" />
                            <div>
                                <h1 className="brand-title">{t('app.brandAdmin')}</h1>
                                <div className="brand-sub">{t('login.subtitle')}</div>
                            </div>
                        </div>
                        <div className="toolbar" style={{ flexShrink: 0 }}>
                            <ThemeToggleButton />
                            <LocaleSwitcher />
                        </div>
                    </div>
                    {banner ? (
                        <div
                            className={`banner ${
                                banner.kind === 'error' ? 'banner-error' : 'banner-info'
                            }`}
                        >
                            <span className="banner-content">
                                {banner.kind === 'error' ? (
                                    <AlertCircle size={15} />
                                ) : (
                                    <CheckCircle2 size={15} />
                                )}
                                <span>{banner.text}</span>
                            </span>
                        </div>
                    ) : null}
                    <input
                        type="password"
                        required
                        autoFocus
                        placeholder={t('login.placeholder')}
                        value={tokenInput}
                        onChange={e => setTokenInput(e.target.value)}
                        data-testid="admin-token-input"
                        className="input"
                    />
                    <button
                        type="submit"
                        disabled={busy || !tokenInput.trim()}
                        data-testid="admin-login-submit"
                        className="btn btn-primary"
                    >
                        {t('login.submit')}
                    </button>
                </form>
            </div>
        );
    }

    if (!overview) {
        return (
            <div className="login-shell">
                <div className="card">{t('app.loading')}</div>
            </div>
        );
    }

    const canCatalog = hasPerm(overview, 'books:write_public');
    const canScan = hasPerm(overview, 'vault:scan');
    const canTrash = hasPerm(overview, 'vault:trash');
    const canBackup = hasPerm(overview, 'vault:backup');
    const canAdminAll = hasPerm(overview, 'admin:*');
    const displayBrand = overview.config.server_name || t('app.brand');

    return (
        <div className="layout" data-testid="admin-console">
            <div
                className={`sidebar-backdrop ${mobileNavOpen ? 'mobile-open' : ''}`}
                onClick={() => setMobileNavOpen(false)}
            />

            <aside className={`sidebar ${mobileNavOpen ? 'mobile-open' : ''}`}>
                <div className="sidebar-top">
                    <div className="brand-header">
                        <img src={BRAND_ICON_SRC} alt="" className="brand-icon" />
                        <div style={{ minWidth: 0 }}>
                            <h1 className="brand-title">{displayBrand}</h1>
                            <div className="brand-sub">
                                {t('app.consoleVersion', {
                                    version: overview.version,
                                    role: formatRoleLabel(overview.principal.role),
                                })}
                            </div>
                        </div>
                    </div>

                    <nav className="nav-sections" aria-label={t('app.brandAdmin')}>
                        <div className="nav-group">
                            <div className="nav-group-label">{t('nav.groupContent')}</div>
                            <button
                                type="button"
                                onClick={() => switchTab('overview')}
                                data-testid="admin-nav-overview"
                                className={`nav-btn ${tab === 'overview' ? 'active' : ''}`}
                            >
                                <span className="nav-btn-left">
                                    <LayoutDashboard size={16} />
                                    <span>{t('nav.overview')}</span>
                                </span>
                            </button>
                            {canCatalog ? (
                                <button
                                    type="button"
                                    onClick={() => switchTab('libraries')}
                                    data-testid="admin-nav-libraries"
                                    className={`nav-btn ${tab === 'libraries' ? 'active' : ''}`}
                                >
                                    <span className="nav-btn-left">
                                        <Library size={16} />
                                        <span>{t('nav.libraries')}</span>
                                    </span>
                                    <span className="badge">
                                        {overview.stats.libraries_total ?? libraries.length}
                                    </span>
                                </button>
                            ) : null}
                            {canCatalog || canScan ? (
                                <button
                                    type="button"
                                    onClick={() => switchTab('catalog')}
                                    data-testid="admin-nav-catalog"
                                    className={`nav-btn ${tab === 'catalog' ? 'active' : ''}`}
                                >
                                    <span className="nav-btn-left">
                                        <BookOpen size={16} />
                                        <span>{t('nav.catalog')}</span>
                                    </span>
                                    <span className="badge">
                                        {overview.stats.public_books + overview.stats.private_books}
                                    </span>
                                </button>
                            ) : null}
                        </div>

                        {canAdminAll || canTrash || canBackup ? (
                            <div className="nav-group">
                                <div className="nav-group-label">{t('nav.groupInfra')}</div>
                                {canAdminAll ? (
                                    <button
                                        type="button"
                                        onClick={() => switchTab('pools')}
                                        data-testid="admin-nav-pools"
                                        className={`nav-btn ${tab === 'pools' ? 'active' : ''}`}
                                    >
                                        <span className="nav-btn-left">
                                            <HardDrive size={16} />
                                            <span>{t('nav.pools')}</span>
                                        </span>
                                        <span className="badge">
                                            {overview.stats.storage_pools_total ??
                                                storagePools.length}
                                        </span>
                                    </button>
                                ) : null}
                                {canTrash || canBackup ? (
                                    <button
                                        type="button"
                                        onClick={() => switchTab('storage')}
                                        data-testid="admin-nav-storage"
                                        className={`nav-btn ${tab === 'storage' ? 'active' : ''}`}
                                    >
                                        <span className="nav-btn-left">
                                            <Archive size={16} />
                                            <span>{t('nav.storage')}</span>
                                        </span>
                                        <span className="badge">{overview.stats.trash_books}</span>
                                    </button>
                                ) : null}
                            </div>
                        ) : null}

                        {canAdminAll ? (
                            <div className="nav-group">
                                <div className="nav-group-label">{t('nav.groupSecurity')}</div>
                                <button
                                    type="button"
                                    onClick={() => switchTab('access')}
                                    data-testid="admin-nav-access"
                                    className={`nav-btn ${tab === 'access' ? 'active' : ''}`}
                                >
                                    <span className="nav-btn-left">
                                        <KeyRound size={16} />
                                        <span>{t('nav.access')}</span>
                                    </span>
                                    <span className="badge">{overview.stats.active_sessions}</span>
                                </button>
                                <button
                                    type="button"
                                    onClick={() => switchTab('settings')}
                                    data-testid="admin-nav-settings"
                                    className={`nav-btn ${tab === 'settings' ? 'active' : ''}`}
                                >
                                    <span className="nav-btn-left">
                                        <Settings size={16} />
                                        <span>{t('nav.settings')}</span>
                                    </span>
                                </button>
                            </div>
                        ) : null}
                    </nav>
                </div>

                <div className="sidebar-footer">
                    <div className="sidebar-controls">
                        <LocaleSwitcher />
                        <ThemeToggleButton />
                    </div>
                    <div className="user-pill">
                        <div className="user-pill-name">
                            {overview.principal.email || overview.principal.name}
                        </div>
                        <div className="user-pill-mode">
                            {formatAuthModeLabel(overview.principal.auth_mode)}
                        </div>
                    </div>
                    {overview.config.citadel.enabled &&
                    safeHttpUrl(overview.config.citadel.public_url) ? (
                        <a
                            href={safeHttpUrl(overview.config.citadel.public_url)!}
                            className="btn btn-sm"
                            style={{ width: '100%' }}
                        >
                            <ArrowLeft size={13} />
                            <span>{t('app.backToPortal').replace(/^←\s*/, '')}</span>
                        </a>
                    ) : null}
                    {overview.principal.auth_mode !== 'forward_auth' &&
                    overview.principal.auth_mode !== 'citadel_forward_auth' ? (
                        <button
                            type="button"
                            onClick={() => void handleSignOut()}
                            data-testid="admin-signout-btn"
                            className="btn btn-sm"
                            style={{ width: '100%' }}
                        >
                            <LogOut size={13} />
                            <span>{t('app.signOut')}</span>
                        </button>
                    ) : null}
                </div>
            </aside>

            <div className="main-col">
                <header className="mobile-topbar">
                    <button
                        type="button"
                        className="icon-btn"
                        aria-label={t('common.menu')}
                        onClick={() => setMobileNavOpen(v => !v)}
                    >
                        <Menu size={18} />
                    </button>
                    <div className="brand-header" style={{ padding: 0 }}>
                        <img
                            src={BRAND_ICON_SRC}
                            alt=""
                            className="brand-icon"
                            style={{ width: 28, height: 28 }}
                        />
                        <span style={{ fontFamily: 'var(--font-serif)', fontWeight: 700 }}>
                            {displayBrand}
                        </span>
                    </div>
                    <ThemeToggleButton testId="admin-theme-toggle-mobile" />
                </header>

                <main className="main">
                    {banner ? (
                        <div
                            data-testid="admin-banner"
                            className={`banner ${
                                banner.kind === 'error' ? 'banner-error' : 'banner-info'
                            }`}
                        >
                            <span className="banner-content">
                                {banner.kind === 'error' ? (
                                    <AlertCircle size={15} />
                                ) : (
                                    <CheckCircle2 size={15} />
                                )}
                                <span>{banner.text}</span>
                            </span>
                            <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                style={{ padding: '0 6px', height: 24 }}
                                aria-label={t('common.close')}
                                onClick={() => setBanner(null)}
                            >
                                <X size={14} />
                            </button>
                        </div>
                    ) : null}

                    {tab === 'overview' ? (
                        <OverviewPage
                            overview={overview}
                            storagePools={storagePools}
                            canCatalog={canCatalog}
                            canAdminAll={canAdminAll}
                            formatPoolName={formatPoolName}
                            onRefresh={() => {
                                void loadOverview();
                                if (canAdminAll) void loadStoragePools().catch(() => {});
                            }}
                            onNavigate={next => switchTab(next)}
                        />
                    ) : null}

                    {tab === 'libraries' && canCatalog ? (
                        <LibrariesPage
                            libraries={libraries}
                            users={users}
                            storagePools={storagePools}
                            canAdminAll={canAdminAll}
                            busy={busy}
                            defaultMaxBooks={overview.config.default_library_max_books ?? 100}
                            defaultMaxBytes={
                                overview.config.default_library_max_bytes ?? 200 * 1024 * 1024
                            }
                            selectedGrantLibId={selectedGrantLibId}
                            grants={grants}
                            formatRoleLabel={formatRoleLabel}
                            formatVisibilityLabel={formatVisibilityLabel}
                            formatGrantRoleBadge={formatGrantRoleBadge}
                            formatPoolName={formatPoolName}
                            onRefresh={() => void loadLibraries()}
                            onOpenCatalogForLibrary={lid => {
                                setLibFilter(lid);
                                switchTab('catalog');
                            }}
                            onCreateLibrary={async payload => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const created = await adminApi.createLibrary(payload);
                                    setBanner({
                                        kind: 'info',
                                        text: t('libraries.bannerCreated', {
                                            name: created.name,
                                            visibility: formatVisibilityLabel(created.visibility),
                                            uploadSuffix: created.allow_client_upload
                                                ? t('libraries.bannerCreatedUploadSuffix')
                                                : '',
                                        }),
                                    });
                                    await Promise.all([loadLibraries(), loadOverview()]);
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('libraries.bannerCreateFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onToggleVisibility={async lib => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const nextVis =
                                        lib.visibility === 'public' ? 'private' : 'public';
                                    await adminApi.updateLibrary(lib.id, { visibility: nextVis });
                                    setBanner({
                                        kind: 'info',
                                        text: t('libraries.bannerVisibilityUpdated', {
                                            name: lib.name,
                                            visibility: formatVisibilityLabel(nextVis),
                                        }),
                                    });
                                    await Promise.all([loadLibraries(), loadOverview()]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('libraries.bannerUpdateFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onToggleClientUpload={async lib => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const next = !lib.allow_client_upload;
                                    await adminApi.updateLibrary(lib.id, {
                                        allow_client_upload: next,
                                    });
                                    setBanner({
                                        kind: 'info',
                                        text: t('libraries.bannerUploadToggled', {
                                            name: lib.name,
                                            state: next
                                                ? t('common.enabled')
                                                : t('common.disabled'),
                                        }),
                                    });
                                    await loadLibraries();
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('libraries.bannerUpdateFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onChangeStoragePool={async (lib, backendId) => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.updateLibrary(lib.id, {
                                        storage_backend_id: backendId,
                                    });
                                    setBanner({
                                        kind: 'info',
                                        text: t('libraries.bannerStoragePoolUpdated', {
                                            name: lib.name,
                                            pool: backendId
                                                ? formatPoolName(backendId)
                                                : t('libraries.storagePoolInherit'),
                                        }),
                                    });
                                    await loadLibraries();
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('libraries.bannerUpdateFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onSaveQuota={async (libId, maxBooks, maxMb) => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.updateLibrary(libId, {
                                        max_books: maxBooks,
                                        max_bytes: maxMb * 1024 * 1024,
                                    });
                                    setBanner({
                                        kind: 'info',
                                        text: t('libraries.bannerQuotaUpdated', {
                                            maxBooks:
                                                maxBooks === 0
                                                    ? t('common.unlimited')
                                                    : String(maxBooks),
                                            maxMb:
                                                maxMb === 0
                                                    ? t('common.unlimited')
                                                    : `${maxMb} MiB`,
                                        }),
                                    });
                                    await loadLibraries();
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('libraries.bannerQuotaFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onDeleteLibrary={async lib => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.deleteLibrary(lib.id);
                                    if (selectedGrantLibId === lib.id) {
                                        setSelectedGrantLibId('');
                                        setGrants([]);
                                    }
                                    setBanner({
                                        kind: 'info',
                                        text: t('libraries.bannerDeleted', { name: lib.name }),
                                    });
                                    await Promise.all([loadLibraries(), loadOverview()]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('libraries.bannerDeleteFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onSelectGrantLib={libId => setSelectedGrantLibId(libId)}
                            onAddGrant={async payload => {
                                if (!selectedGrantLibId) return false;
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.upsertLibraryGrant(selectedGrantLibId, payload);
                                    setBanner({
                                        kind: 'info',
                                        text: t('grants.bannerGranted', {
                                            role: formatGrantRoleBadge(payload.role),
                                        }),
                                    });
                                    await Promise.all([
                                        loadGrantsFor(selectedGrantLibId),
                                        loadLibraries(),
                                        loadUsers(),
                                    ]);
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('grants.bannerGrantFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onRevokeGrant={async g => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.deleteLibraryGrant(g.library_id, {
                                        user_id: g.user_id || undefined,
                                        email: g.is_pending_email ? g.email : undefined,
                                    });
                                    setBanner({
                                        kind: 'info',
                                        text: t('grants.bannerRevoked', {
                                            target: g.name || g.email,
                                        }),
                                    });
                                    await Promise.all([
                                        loadGrantsFor(g.library_id),
                                        loadLibraries(),
                                        loadUsers(),
                                    ]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('grants.bannerRevokeFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                        />
                    ) : null}

                    {tab === 'catalog' ? (
                        <CatalogPage
                            books={books}
                            libraries={libraries}
                            libraryById={libraryById}
                            canCatalog={canCatalog}
                            canScan={canScan}
                            canAdminAll={canAdminAll}
                            busy={busy}
                            searchQ={searchQ}
                            visFilter={visFilter}
                            libFilter={libFilter}
                            uploadLibIds={uploadLibIds}
                            setSearchQ={setSearchQ}
                            setVisFilter={setVisFilter}
                            setLibFilter={setLibFilter}
                            setUploadLibIds={setUploadLibIds}
                            formatVisibilityLabel={formatVisibilityLabel}
                            formatPoolName={formatPoolName}
                            onSearch={(q, vis, lid) => void loadCatalog(q, vis, lid)}
                            onScan={async deep => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const report = await adminApi.scanDirectory(deep);
                                    setBanner({
                                        kind: 'info',
                                        text: t('catalog.bannerScanDone', {
                                            imported: report.imported,
                                            refreshed: report.refreshed,
                                            skipped: report.skipped,
                                        }),
                                    });
                                    const ov = await loadOverview();
                                    if (ov && hasPerm(ov, 'books:write_public')) {
                                        await Promise.all([loadLibraries(), loadCatalog()]);
                                    }
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('catalog.bannerScanFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onUploadFiles={async files => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    if (files.length === 1) {
                                        const uploaded = await adminApi.uploadBook(
                                            files[0],
                                            uploadLibIds,
                                        );
                                        setBanner({
                                            kind: 'info',
                                            text: t('catalog.bannerUploaded', {
                                                title: uploaded.title,
                                                count: uploaded.library_ids.length,
                                            }),
                                        });
                                    } else {
                                        let okCount = 0;
                                        let failCount = 0;
                                        for (const f of files) {
                                            try {
                                                await adminApi.uploadBook(f, uploadLibIds);
                                                okCount += 1;
                                            } catch {
                                                failCount += 1;
                                            }
                                        }
                                        setBanner({
                                            kind: failCount > 0 ? 'error' : 'info',
                                            text: t('catalog.bannerMultiUploaded', {
                                                ok: okCount,
                                                failSuffix:
                                                    failCount > 0
                                                        ? t('catalog.bannerMultiUploadFailSuffix', {
                                                              fail: failCount,
                                                          })
                                                        : '',
                                            }),
                                        });
                                    }
                                    await Promise.all([
                                        loadCatalog(),
                                        loadLibraries(),
                                        loadOverview(),
                                    ]);
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('catalog.bannerUploadFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onSaveBookDetails={async (book, title, author, libraryIds) => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const nextTitle = title.trim();
                                    const nextAuthor = author.trim();
                                    if (nextTitle !== book.title || nextAuthor !== (book.author || '')) {
                                        await adminApi.updateBook(book.id, {
                                            title: nextTitle,
                                            author: nextAuthor,
                                        });
                                    }
                                    await adminApi.setBookLibraries(book.id, libraryIds);
                                    setBanner({
                                        kind: 'info',
                                        text: t('catalog.bannerMetaUpdated', {
                                            title: nextTitle || book.title,
                                        }),
                                    });
                                    await Promise.all([
                                        loadCatalog(),
                                        loadLibraries(),
                                        loadOverview(),
                                    ]);
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('catalog.bannerLibsFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onReextract={async row => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.reextractBook(row.id);
                                    setBanner({
                                        kind: 'info',
                                        text: t('catalog.bannerReextracted', { title: row.title }),
                                    });
                                    await loadCatalog();
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('catalog.bannerReextractFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onSoftDelete={async row => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.deleteBook(row.id);
                                    setBanner({
                                        kind: 'info',
                                        text: t('catalog.bannerTrashed', { title: row.title }),
                                    });
                                    await Promise.all([
                                        loadCatalog(),
                                        loadLibraries(),
                                        loadOverview(),
                                    ]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('catalog.bannerDeleteFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                        />
                    ) : null}

                    {tab === 'pools' && canAdminAll ? (
                        <StoragePoolsPage
                            storagePools={storagePools}
                            transfers={transfers}
                            libraries={libraries}
                            libraryById={libraryById}
                            busy={busy}
                            transferSrcId={transferSrcId}
                            transferDstId={transferDstId}
                            setTransferSrcId={setTransferSrcId}
                            setTransferDstId={setTransferDstId}
                            formatPoolName={formatPoolName}
                            formatTransferStatus={formatTransferStatus}
                            onRefresh={() =>
                                void Promise.all([
                                    loadStoragePools(),
                                    loadTransfers(),
                                    loadOverview(),
                                ])
                            }
                            onCreatePool={async payload => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const created = await adminApi.createStorageBackend({
                                        ...payload,
                                        kind: 's3',
                                    });
                                    setBanner({
                                        kind: 'info',
                                        text: t('pools.bannerCreated', { name: created.name }),
                                    });
                                    await Promise.all([loadStoragePools(), loadOverview()]);
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('pools.bannerCreateFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onUpdatePool={async (id, patch) => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const updated = await adminApi.updateStorageBackend(id, patch);
                                    setBanner({
                                        kind: 'info',
                                        text: t('pools.bannerUpdated', { name: updated.name }),
                                    });
                                    await Promise.all([loadStoragePools(), loadOverview()]);
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('pools.bannerUpdateFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onTestPool={async pool => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const res = await adminApi.testStorageBackend(pool.id);
                                    setBanner({
                                        kind: res.ok ? 'info' : 'error',
                                        text: t('pools.bannerTestOk', {
                                            ms: res.latency_ms,
                                            message: res.message,
                                        }),
                                    });
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('pools.bannerTestFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onDeletePool={async pool => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.deleteStorageBackend(pool.id);
                                    setBanner({
                                        kind: 'info',
                                        text: t('pools.bannerDeleted', { name: pool.name }),
                                    });
                                    await Promise.all([loadStoragePools(), loadOverview()]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('pools.bannerDeleteFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onStartTransfer={async payload => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const job = await adminApi.startStorageTransfer(payload);
                                    setBanner({
                                        kind: 'info',
                                        text: t('pools.bannerTransferStarted', {
                                            src: formatPoolName(job.source_backend_id),
                                            dst: formatPoolName(job.target_backend_id),
                                            total: job.total_blobs,
                                        }),
                                    });
                                    await Promise.all([loadTransfers(), loadStoragePools()]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('pools.bannerTransferStartFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onCancelTransfer={async jobId => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.cancelStorageTransfer(jobId);
                                    setBanner({
                                        kind: 'info',
                                        text: t('pools.bannerTransferCancelled', { id: jobId }),
                                    });
                                    await loadTransfers();
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('pools.bannerTransferCancelFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                        />
                    ) : null}

                    {tab === 'storage' ? (
                        <TrashBackupsPage
                            trash={trash}
                            backups={backups}
                            storagePools={storagePools}
                            canTrash={canTrash}
                            canBackup={canBackup}
                            canAdminAll={canAdminAll}
                            busy={busy}
                            formatVisibilityLabel={formatVisibilityLabel}
                            formatPoolName={formatPoolName}
                            onCreateBackup={async () => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const created = await adminApi.createBackup();
                                    if (created.remote_sync_error) {
                                        setBanner({
                                            kind: 'error',
                                            text: t('storage.bannerBackupCreatedSyncWarn', {
                                                name: created.name,
                                                error: created.remote_sync_error,
                                            }),
                                        });
                                    } else {
                                        setBanner({
                                            kind: 'info',
                                            text: t('storage.bannerBackupCreated', {
                                                name: created.name,
                                            }),
                                        });
                                    }
                                    await loadStorage(overview);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('storage.bannerBackupFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onRestoreTrash={async row => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.restoreTrash(row.id);
                                    setBanner({
                                        kind: 'info',
                                        text: t('storage.bannerRestored', { title: row.title }),
                                    });
                                    await Promise.all([loadStorage(overview), loadOverview()]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('storage.bannerRestoreFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onPurgeTrash={async row => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const res = await adminApi.purgeTrash(row.id);
                                    setBanner({
                                        kind: 'info',
                                        text: res.blob_deleted
                                            ? t('storage.bannerPurgedFreed', { title: row.title })
                                            : t('storage.bannerPurgedShared', { title: row.title }),
                                    });
                                    await Promise.all([loadStorage(overview), loadOverview()]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('storage.bannerPurgeFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onDownloadBackup={async name => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const blob = await adminApi.downloadBackup(name);
                                    const url = URL.createObjectURL(blob);
                                    const anchor = document.createElement('a');
                                    anchor.href = url;
                                    anchor.download = `${name}.tar.gz`;
                                    document.body.appendChild(anchor);
                                    anchor.click();
                                    anchor.remove();
                                    setTimeout(() => URL.revokeObjectURL(url), 10_000);
                                    setBanner({
                                        kind: 'info',
                                        text: t('storage.bannerBackupDownloaded', { name }),
                                    });
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('storage.bannerBackupDownloadFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onSyncBackupRemote={async name => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const res = await adminApi.syncBackupRemote(name);
                                    setBanner({
                                        kind: 'info',
                                        text: t('storage.bannerBackupSynced', {
                                            name,
                                            pool: formatPoolName(res.backend_id),
                                        }),
                                    });
                                    await loadStorage(overview);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('storage.bannerBackupSyncFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onVerifyBackupRemote={async name => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const res = await adminApi.verifyBackupRemote(name);
                                    if (res.ok) {
                                        setBanner({
                                            kind: 'info',
                                            text: t('storage.bannerBackupVerifyOk', {
                                                name,
                                                blobs: res.checked_blobs,
                                                covers: res.checked_covers,
                                            }),
                                        });
                                    } else {
                                        setBanner({
                                            kind: 'error',
                                            text: t('storage.bannerBackupVerifyMissing', {
                                                name,
                                                count: res.missing.length,
                                            }),
                                        });
                                    }
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('storage.bannerBackupVerifyFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onDeleteBackup={async name => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.deleteBackup(name);
                                    setBanner({
                                        kind: 'info',
                                        text: t('storage.bannerBackupDeleted', { name }),
                                    });
                                    await loadStorage(overview);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('storage.bannerBackupDeleteFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                        />
                    ) : null}

                    {tab === 'access' && canAdminAll ? (
                        <AccessTokensPage
                            overview={overview}
                            users={users}
                            libraries={libraries}
                            libraryById={libraryById}
                            sessions={sessions}
                            mintedToken={mintedToken}
                            busy={busy}
                            formatRoleLabel={formatRoleLabel}
                            formatScopeBadge={formatScopeBadge}
                            onRefresh={() => void loadSessions(overview)}
                            onIssueToken={async payload => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const created = await adminApi.createSession({
                                        ...payload,
                                        platform: 'manual-token',
                                    });
                                    setMintedToken(created);
                                    setBanner({
                                        kind: 'info',
                                        text: t('access.bannerIssued', {
                                            scope: formatScopeBadge(created.scope),
                                            device: created.device_name,
                                        }),
                                    });
                                    await Promise.all([loadSessions(overview), loadOverview()]);
                                    return true;
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('access.bannerIssueFailed'),
                                    });
                                    return false;
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onRevokeSession={async id => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    await adminApi.revokeSession(id);
                                    setBanner({
                                        kind: 'info',
                                        text: t('access.bannerRevoked', { id }),
                                    });
                                    await Promise.all([loadSessions(overview), loadOverview()]);
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('access.bannerRevokeFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onCopySuccess={() =>
                                setBanner({ kind: 'info', text: t('common.copied') })
                            }
                        />
                    ) : null}

                    {tab === 'settings' && canAdminAll ? (
                        <SettingsPage
                            settings={settings}
                            busy={busy}
                            onRefresh={() => void loadSettings()}
                            onSave={async (patch: Partial<EffectiveSettings>) => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const updated = await adminApi.patchSettings(patch);
                                    setSettings(updated);
                                    setBanner({ kind: 'info', text: t('settings.bannerSaved') });
                                    await loadOverview();
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('settings.bannerSaveFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                            onReset={async key => {
                                setBusy(true);
                                setBanner(null);
                                try {
                                    const updated = await adminApi.resetSettings(key);
                                    setSettings(updated);
                                    setBanner({ kind: 'info', text: t('settings.bannerReset') });
                                    await loadOverview();
                                } catch (err) {
                                    setBanner({
                                        kind: 'error',
                                        text:
                                            err instanceof Error
                                                ? err.message
                                                : t('settings.bannerResetFailed'),
                                    });
                                } finally {
                                    setBusy(false);
                                }
                            }}
                        />
                    ) : null}
                </main>
            </div>
        </div>
    );
}

export default App;

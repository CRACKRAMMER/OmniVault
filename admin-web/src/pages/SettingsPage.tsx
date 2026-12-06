import { useEffect, useState, type FormEvent } from 'react';
import {
    ExternalLink,
    Globe,
    KeyRound,
    LayoutGrid,
    RefreshCw,
    RotateCcw,
    Save,
    Server,
    ShieldCheck,
    Sliders,
    Users,
} from 'lucide-react';
import type { AdminSettingsPayload, EffectiveSettings } from '../api.ts';
import { useI18n } from '../i18n.tsx';
import { formatBytes, safeHttpUrl } from '../utils/format.ts';

interface SettingsPageProps {
    settings: AdminSettingsPayload | null;
    busy: boolean;
    onRefresh: () => void;
    onSave: (patch: Partial<EffectiveSettings>) => Promise<void>;
    onReset: (key?: string) => Promise<void>;
}

export function SettingsPage({
    settings,
    busy,
    onRefresh,
    onSave,
    onReset,
}: SettingsPageProps) {
    const { t } = useI18n();

    const [serverName, setServerName] = useState('');
    const [publicCatalog, setPublicCatalog] = useState(false);
    const [backupRetention, setBackupRetention] = useState('10');
    const [defaultMaxBooks, setDefaultMaxBooks] = useState('100');
    const [defaultMaxMb, setDefaultMaxMb] = useState('200');

    useEffect(() => {
        if (!settings) return;
        setServerName(settings.effective.server_name);
        setPublicCatalog(settings.effective.public_catalog);
        setBackupRetention(String(settings.effective.backup_retention));
        setDefaultMaxBooks(String(settings.effective.default_library_max_books));
        setDefaultMaxMb(
            String(Math.round(settings.effective.default_library_max_bytes / (1024 * 1024))),
        );
    }, [settings]);

    const isOverridden = (key: string) =>
        Boolean(settings?.overridden_keys.includes(key));

    const handleSubmit = async (e: FormEvent) => {
        e.preventDefault();
        const ret = Math.max(1, Math.min(100, Math.floor(Number(backupRetention) || 10)));
        const maxB = Math.max(0, Math.floor(Number(defaultMaxBooks) || 0));
        const maxMb = Math.max(0, Math.floor(Number(defaultMaxMb) || 0));
        await onSave({
            server_name: serverName.trim(),
            public_catalog: publicCatalog,
            backup_retention: ret,
            default_library_max_books: maxB,
            default_library_max_bytes: maxMb * 1024 * 1024,
        });
    };

    return (
        <>
            <div className="header-row">
                <div>
                    <h2 className="page-title">{t('settings.title')}</h2>
                    <p className="page-subtitle">{t('settings.subtitle')}</p>
                </div>
                <button type="button" disabled={busy} onClick={onRefresh} className="btn btn-sm">
                    <RefreshCw size={14} />
                    <span>{t('common.refresh')}</span>
                </button>
            </div>

            {!settings ? (
                <div className="card empty-state">{t('app.loading')}</div>
            ) : (
                <div className="two-col-grid">
                    {/* Column 1: OmniVault Instance Live Runtime Settings */}
                    <div className="card" data-testid="admin-runtime-settings-card">
                        <div className="card-header">
                            <div>
                                <h3 className="card-title">
                                    <Sliders size={16} />
                                    <span>{t('settings.instanceCardTitle')}</span>
                                </h3>
                                <div className="brand-sub">{t('settings.instanceCardHint')}</div>
                            </div>
                        </div>

                        <form
                            style={{ display: 'flex', flexDirection: 'column', gap: 2 }}
                            onSubmit={e => void handleSubmit(e)}
                            data-testid="admin-settings-form"
                        >
                            <div className="setting-row">
                                <div className="setting-row-info">
                                    <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                                        {t('settings.serverNameLabel')}
                                    </div>
                                    <div className="field-hint">{t('settings.serverNameHint')}</div>
                                    <div className="toolbar" style={{ marginTop: 2 }}>
                                        {isOverridden('server_name') ? (
                                            <span className="badge badge-info">
                                                {t('settings.badgeOverridden')}
                                            </span>
                                        ) : null}
                                        <span className="badge mono">
                                            {t('settings.badgeEnvDefault', {
                                                value: settings.env_defaults.server_name,
                                            })}
                                        </span>
                                    </div>
                                </div>
                                <div className="setting-row-control">
                                    <input
                                        type="text"
                                        required
                                        maxLength={80}
                                        value={serverName}
                                        onChange={e => setServerName(e.target.value)}
                                        data-testid="admin-setting-server-name"
                                        className="input"
                                        style={{ width: '100%' }}
                                    />
                                </div>
                            </div>

                            <div className="setting-row">
                                <div className="setting-row-info">
                                    <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                                        {t('settings.publicCatalogLabel')}
                                    </div>
                                    <div className="field-hint">
                                        {t('settings.publicCatalogHint')}
                                    </div>
                                    <div className="toolbar" style={{ marginTop: 2 }}>
                                        {isOverridden('public_catalog') ? (
                                            <span className="badge badge-info">
                                                {t('settings.badgeOverridden')}
                                            </span>
                                        ) : null}
                                        <span className="badge mono">
                                            {t('settings.badgeEnvDefault', {
                                                value: settings.env_defaults.public_catalog
                                                    ? t('common.enabled')
                                                    : t('common.disabled'),
                                            })}
                                        </span>
                                    </div>
                                </div>
                                <div className="setting-row-control">
                                    <label className="checkbox-row">
                                        <input
                                            type="checkbox"
                                            checked={publicCatalog}
                                            onChange={e => setPublicCatalog(e.target.checked)}
                                            data-testid="admin-setting-public-catalog"
                                        />
                                        <span>
                                            {publicCatalog
                                                ? t('common.enabled')
                                                : t('common.disabled')}
                                        </span>
                                    </label>
                                </div>
                            </div>

                            <div className="setting-row">
                                <div className="setting-row-info">
                                    <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                                        {t('settings.backupRetentionLabel')}
                                    </div>
                                    <div className="field-hint">
                                        {t('settings.backupRetentionHint')}
                                    </div>
                                    <div className="toolbar" style={{ marginTop: 2 }}>
                                        {isOverridden('backup_retention') ? (
                                            <span className="badge badge-info">
                                                {t('settings.badgeOverridden')}
                                            </span>
                                        ) : null}
                                        <span className="badge mono">
                                            {t('settings.badgeEnvDefault', {
                                                value: settings.env_defaults.backup_retention,
                                            })}
                                        </span>
                                    </div>
                                </div>
                                <div className="setting-row-control">
                                    <input
                                        type="number"
                                        min={1}
                                        max={100}
                                        value={backupRetention}
                                        onChange={e => setBackupRetention(e.target.value)}
                                        data-testid="admin-setting-backup-retention"
                                        className="input"
                                        style={{ width: 110 }}
                                    />
                                </div>
                            </div>

                            <div className="setting-row">
                                <div className="setting-row-info">
                                    <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                                        {t('settings.defaultMaxBooksLabel')} /{' '}
                                        {t('settings.defaultMaxMbLabel')}
                                    </div>
                                    <div className="field-hint">
                                        {t('settings.defaultQuotaHint')}
                                    </div>
                                    <div className="toolbar" style={{ marginTop: 2 }}>
                                        {isOverridden('default_library_max_books') ||
                                        isOverridden('default_library_max_bytes') ? (
                                            <span className="badge badge-info">
                                                {t('settings.badgeOverridden')}
                                            </span>
                                        ) : null}
                                        <span className="badge mono">
                                            {t('settings.badgeEnvDefault', {
                                                value: `${settings.env_defaults.default_library_max_books} / ${formatBytes(
                                                    settings.env_defaults.default_library_max_bytes,
                                                )}`,
                                            })}
                                        </span>
                                    </div>
                                </div>
                                <div className="setting-row-control">
                                    <input
                                        type="number"
                                        min={0}
                                        value={defaultMaxBooks}
                                        onChange={e => setDefaultMaxBooks(e.target.value)}
                                        data-testid="admin-setting-default-max-books"
                                        className="input"
                                        style={{ width: 96 }}
                                        title={t('settings.defaultMaxBooksLabel')}
                                    />
                                    <input
                                        type="number"
                                        min={0}
                                        value={defaultMaxMb}
                                        onChange={e => setDefaultMaxMb(e.target.value)}
                                        data-testid="admin-setting-default-max-mb"
                                        className="input"
                                        style={{ width: 96 }}
                                        title={t('settings.defaultMaxMbLabel')}
                                    />
                                </div>
                            </div>

                            <div
                                className="toolbar"
                                style={{ justifyContent: 'space-between', marginTop: 16 }}
                            >
                                <button
                                    type="button"
                                    disabled={busy || settings.overridden_keys.length === 0}
                                    onClick={() => void onReset()}
                                    data-testid="admin-settings-reset-btn"
                                    className="btn btn-sm"
                                >
                                    <RotateCcw size={14} />
                                    <span>{t('settings.resetAllBtn')}</span>
                                </button>
                                <button
                                    type="submit"
                                    disabled={busy || !serverName.trim()}
                                    data-testid="admin-settings-save-btn"
                                    className="btn btn-primary btn-sm"
                                >
                                    <Save size={14} />
                                    <span>{t('settings.saveBtn')}</span>
                                </button>
                            </div>
                        </form>
                    </div>

                    {/* Column 2: Citadel Managed Policies + Read-Only Startup Posture */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                        <div className="card" data-testid="admin-citadel-settings-card">
                            <div className="card-header">
                                <div>
                                    <h3 className="card-title">
                                        <ShieldCheck size={16} />
                                        <span>{t('settings.citadelCardTitle')}</span>
                                    </h3>
                                    <div className="brand-sub">
                                        {settings.citadel.enabled
                                            ? t('settings.citadelCardHint')
                                            : t('settings.citadelStandaloneNotice')}
                                    </div>
                                </div>
                            </div>

                            {settings.citadel.enabled ? (
                                <>
                                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                                        <div className="citadel-policy-item">
                                            <span className="citadel-policy-icon">
                                                <KeyRound size={15} />
                                            </span>
                                            <div>
                                                <div style={{ fontWeight: 600, fontSize: 13 }}>
                                                    {t('settings.citadelItemLoginReg')}
                                                </div>
                                                <div className="field-hint">
                                                    {t('settings.citadelItemLoginRegDesc')}
                                                </div>
                                            </div>
                                        </div>
                                        <div className="citadel-policy-item">
                                            <span className="citadel-policy-icon">
                                                <Users size={15} />
                                            </span>
                                            <div>
                                                <div style={{ fontWeight: 600, fontSize: 13 }}>
                                                    {t('settings.citadelItemUsersRoles')}
                                                </div>
                                                <div className="field-hint">
                                                    {t('settings.citadelItemUsersRolesDesc')}
                                                </div>
                                            </div>
                                        </div>
                                        <div className="citadel-policy-item">
                                            <span className="citadel-policy-icon">
                                                <LayoutGrid size={15} />
                                            </span>
                                            <div>
                                                <div style={{ fontWeight: 600, fontSize: 13 }}>
                                                    {t('settings.citadelItemPortal')}
                                                </div>
                                                <div className="field-hint">
                                                    {t('settings.citadelItemPortalDesc')}
                                                </div>
                                            </div>
                                        </div>
                                    </div>

                                    <div className="toolbar">
                                        {safeHttpUrl(settings.citadel.apps_url) ? (
                                            <a
                                                href={safeHttpUrl(settings.citadel.apps_url)!}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                className="btn btn-primary btn-sm"
                                            >
                                                <ExternalLink size={13} />
                                                <span>{t('settings.citadelOpenApps')}</span>
                                            </a>
                                        ) : null}
                                        {safeHttpUrl(settings.citadel.users_url) ? (
                                            <a
                                                href={safeHttpUrl(settings.citadel.users_url)!}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                className="btn btn-sm"
                                            >
                                                <ExternalLink size={13} />
                                                <span>{t('settings.citadelOpenUsers')}</span>
                                            </a>
                                        ) : null}
                                        {safeHttpUrl(settings.citadel.security_url) ? (
                                            <a
                                                href={safeHttpUrl(settings.citadel.security_url)!}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                className="btn btn-sm"
                                            >
                                                <ExternalLink size={13} />
                                                <span>{t('settings.citadelOpenSecurity')}</span>
                                            </a>
                                        ) : null}
                                    </div>

                                    <div
                                        className="mono"
                                        style={{
                                            padding: '10px 12px',
                                            borderRadius: 10,
                                            background: 'var(--bg-input)',
                                            border: '1px solid var(--border)',
                                            color: 'var(--text-secondary)',
                                            display: 'flex',
                                            flexDirection: 'column',
                                            gap: 4,
                                        }}
                                    >
                                        <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                                            {t('settings.citadelMetaTitle')}
                                        </div>
                                        <div>app_id: {settings.citadel.app_id}</div>
                                        <div>public_url: {settings.citadel.public_url}</div>
                                        <div>admin_path: {settings.citadel.admin_path}</div>
                                    </div>
                                </>
                            ) : null}
                        </div>

                        <div className="card">
                            <div className="card-header">
                                <h3 className="card-title">
                                    <Server size={16} />
                                    <span>{t('settings.runtimeInfoTitle')}</span>
                                </h3>
                            </div>
                            <div className="toolbar">
                                <span className="badge mono">
                                    {t('settings.runtimeVersion')}: v{settings.runtime.version}
                                </span>
                                <span className="badge">
                                    <Globe size={11} />
                                    <span>
                                        {t('settings.runtimeSecureCookies')}:{' '}
                                        {settings.runtime.secure_cookies
                                            ? t('common.enabled')
                                            : t('common.disabled')}
                                    </span>
                                </span>
                                <span className="badge">
                                    {t('settings.runtimeTrustProxy')}:{' '}
                                    {settings.runtime.trust_proxy_headers
                                        ? t('common.enabled')
                                        : t('common.disabled')}
                                </span>
                                <span className="badge">
                                    {t('settings.runtimeFtp')}:{' '}
                                    {settings.runtime.ftp_enabled
                                        ? t('common.enabled')
                                        : t('common.disabled')}
                                </span>
                            </div>
                        </div>
                    </div>
                </div>
            )}
        </>
    );
}

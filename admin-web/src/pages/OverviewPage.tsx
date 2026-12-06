import {
    ArrowRight,
    BookOpen,
    Cloud,
    ExternalLink,
    HardDrive,
    KeyRound,
    Library,
    Plus,
    RefreshCw,
    Settings,
    ShieldCheck,
    Upload,
} from 'lucide-react';
import type { AdminOverview, StorageBackendRow } from '../api.ts';
import { useI18n } from '../i18n.tsx';
import { formatBytes, safeHttpUrl } from '../utils/format.ts';

interface OverviewPageProps {
    overview: AdminOverview;
    storagePools: StorageBackendRow[];
    canCatalog: boolean;
    canAdminAll: boolean;
    formatPoolName: (id?: string | null) => string;
    onRefresh: () => void;
    onNavigate: (tab: 'libraries' | 'catalog' | 'pools' | 'storage' | 'access' | 'settings') => void;
}

export function OverviewPage({
    overview,
    storagePools,
    canCatalog,
    canAdminAll,
    formatPoolName,
    onRefresh,
    onNavigate,
}: OverviewPageProps) {
    const { t } = useI18n();
    const dedupSaved = Math.max(0, overview.stats.logical_bytes - overview.stats.physical_bytes);
    const totalPoolBytes = storagePools.reduce((sum, p) => sum + Math.max(0, p.used_bytes), 0);

    return (
        <>
            <div className="header-row">
                <div>
                    <h2 className="page-title">{t('overview.title')}</h2>
                    <p className="page-subtitle">{t('overview.subtitle')}</p>
                </div>
                <button type="button" onClick={onRefresh} className="btn btn-sm">
                    <RefreshCw size={14} />
                    <span>{t('common.refresh')}</span>
                </button>
            </div>

            <div className="stats-grid" data-testid="admin-overview-stats">
                <div className="stat-card">
                    <div className="stat-top">
                        <span className="stat-label">{t('overview.librariesLabel')}</span>
                        <span className="stat-icon">
                            <Library size={17} />
                        </span>
                    </div>
                    <div className="stat-value" data-testid="stat-libraries">
                        {overview.stats.libraries_total ?? 0}
                    </div>
                    <div className="stat-sub">
                        {t('overview.librariesSub', {
                            pub: overview.stats.public_libraries ?? 0,
                            priv: overview.stats.private_libraries ?? 0,
                        })}
                    </div>
                </div>

                <div className="stat-card">
                    <div className="stat-top">
                        <span className="stat-label">{t('overview.booksLabel')}</span>
                        <span className="stat-icon info">
                            <BookOpen size={17} />
                        </span>
                    </div>
                    <div className="stat-value" data-testid="stat-public-books">
                        {overview.stats.public_books} / {overview.stats.private_books}
                    </div>
                    <div className="stat-sub">
                        {t('overview.booksSub', {
                            seq: overview.stats.public_catalog_seq,
                            users: overview.stats.users,
                        })}
                    </div>
                </div>

                <div className="stat-card">
                    <div className="stat-top">
                        <span className="stat-label">{t('overview.storageLabel')}</span>
                        <span className="stat-icon">
                            <HardDrive size={17} />
                        </span>
                    </div>
                    <div className="stat-value">{formatBytes(overview.stats.physical_bytes)}</div>
                    <div className="stat-sub">
                        {t('overview.storageSub', {
                            blobs: overview.stats.blob_count,
                            saved: formatBytes(dedupSaved),
                        })}
                    </div>
                </div>

                <div className="stat-card">
                    <div className="stat-top">
                        <span className="stat-label">{t('overview.trashLabel')}</span>
                        <span className="stat-icon warn">
                            <KeyRound size={17} />
                        </span>
                    </div>
                    <div className="stat-value">{overview.stats.trash_books}</div>
                    <div className="stat-sub">
                        {t('overview.trashSub', {
                            sessions: overview.stats.active_sessions,
                        })}
                    </div>
                </div>
            </div>

            <div className="card">
                <div className="card-header">
                    <h3 className="card-title">{t('overview.quickActions')}</h3>
                </div>
                <div className="quick-actions-grid">
                    {canCatalog ? (
                        <button
                            type="button"
                            className="quick-action-tile"
                            onClick={() => onNavigate('catalog')}
                        >
                            <Upload size={16} />
                            <span>{t('overview.actionUploadBook')}</span>
                            <ArrowRight size={14} style={{ marginLeft: 'auto', opacity: 0.65 }} />
                        </button>
                    ) : null}
                    {canAdminAll ? (
                        <>
                            <button
                                type="button"
                                className="quick-action-tile"
                                onClick={() => onNavigate('libraries')}
                            >
                                <Plus size={16} />
                                <span>{t('overview.actionCreateLibrary')}</span>
                                <ArrowRight size={14} style={{ marginLeft: 'auto', opacity: 0.65 }} />
                            </button>
                            <button
                                type="button"
                                className="quick-action-tile"
                                onClick={() => onNavigate('pools')}
                            >
                                <Cloud size={16} />
                                <span>{t('overview.actionManagePools')}</span>
                                <ArrowRight size={14} style={{ marginLeft: 'auto', opacity: 0.65 }} />
                            </button>
                            <button
                                type="button"
                                className="quick-action-tile"
                                onClick={() => onNavigate('settings')}
                            >
                                <Settings size={16} />
                                <span>{t('overview.actionOpenSettings')}</span>
                                <ArrowRight size={14} style={{ marginLeft: 'auto', opacity: 0.65 }} />
                            </button>
                        </>
                    ) : null}
                </div>
            </div>

            <div className="two-col-grid">
                <div className="card">
                    <div className="card-header">
                        <h3 className="card-title">
                            <ShieldCheck size={16} />
                            <span>{t('overview.runtimeTitle')}</span>
                        </h3>
                        {canAdminAll ? (
                            <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => onNavigate('settings')}
                            >
                                {t('nav.settings')}
                            </button>
                        ) : null}
                    </div>
                    <div className="toolbar" data-testid="admin-auth-modes">
                        <span className="badge">
                            {t('overview.citadelIdp', {
                                state: overview.config.citadel.enabled
                                    ? t('overview.citadelEnabled')
                                    : t('overview.citadelStandalone'),
                            })}
                        </span>
                        {overview.config.auth_modes ? (
                            <>
                                <span
                                    className={`badge ${
                                        overview.config.auth_modes.public_catalog
                                            ? 'badge-public'
                                            : ''
                                    }`}
                                >
                                    {t('overview.publicBookstore', {
                                        state: overview.config.auth_modes.public_catalog
                                            ? t('overview.publicOpen')
                                            : t('common.disabled'),
                                    })}
                                </span>
                                <span className="badge">{t('overview.privateLibraries')}</span>
                                <span className="badge">
                                    {t('overview.readingSync', {
                                        state: overview.config.auth_modes.sync_enabled
                                            ? t('common.enabled')
                                            : t('common.disabled'),
                                    })}
                                </span>
                                <span className="badge">{t('overview.clientUploads')}</span>
                            </>
                        ) : null}
                        <span className="badge">
                            {t('overview.backupRetention', {
                                count: overview.config.backup_retention,
                            })}
                        </span>
                        {overview.config.storage ? (
                            <>
                                <span className="badge badge-info">
                                    {t('overview.defaultPool', {
                                        name:
                                            overview.config.storage.default_backend_id === 'local' &&
                                            overview.config.storage.default_backend_name === 'Local Disk'
                                                ? t('overview.localDiskName')
                                                : overview.config.storage.default_backend_name,
                                    })}
                                </span>
                                <span className="badge">
                                    {t('overview.backupTarget', {
                                        name:
                                            overview.config.storage.backup_target_name ||
                                            t('overview.backupTargetNone'),
                                    })}
                                </span>
                            </>
                        ) : null}
                    </div>

                    {overview.config.citadel.enabled &&
                    safeHttpUrl(overview.config.citadel.users_url) ? (
                        <div className="toolbar" style={{ marginTop: 4 }}>
                            {safeHttpUrl(overview.config.citadel.apps_url) ? (
                                <a
                                    href={safeHttpUrl(overview.config.citadel.apps_url)!}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="btn btn-sm"
                                >
                                    <ExternalLink size={13} />
                                    <span>{t('settings.citadelOpenApps')}</span>
                                </a>
                            ) : null}
                            <a
                                href={safeHttpUrl(overview.config.citadel.users_url)!}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="btn btn-sm"
                            >
                                <ExternalLink size={13} />
                                <span>{t('overview.manageCitadelUsers')}</span>
                            </a>
                        </div>
                    ) : null}
                </div>

                {canAdminAll && storagePools.length > 0 ? (
                    <div className="card">
                        <div className="card-header">
                            <div>
                                <h3 className="card-title">
                                    <Cloud size={16} />
                                    <span>{t('overview.storageDistribution')}</span>
                                </h3>
                                <div className="brand-sub">
                                    {t('overview.storageDistributionSub')}
                                </div>
                            </div>
                            <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => onNavigate('pools')}
                            >
                                {t('nav.pools')}
                            </button>
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                            {storagePools.map(pool => {
                                const pct =
                                    totalPoolBytes > 0
                                        ? Math.round((pool.used_bytes / totalPoolBytes) * 100)
                                        : pool.is_default
                                          ? 100
                                          : 0;
                                return (
                                    <div key={pool.id}>
                                        <div
                                            style={{
                                                display: 'flex',
                                                justifyContent: 'space-between',
                                                alignItems: 'center',
                                                gap: 8,
                                                fontSize: 13,
                                            }}
                                        >
                                            <span style={{ fontWeight: 600 }}>
                                                {formatPoolName(pool.id)}
                                                {pool.is_default ? (
                                                    <span
                                                        className="badge badge-public"
                                                        style={{ marginLeft: 8 }}
                                                    >
                                                        {t('pools.badgeDefault')}
                                                    </span>
                                                ) : null}
                                            </span>
                                            <span className="mono" style={{ color: 'var(--text-muted)' }}>
                                                {t('pools.usageSummary', {
                                                    blobs: pool.blob_count,
                                                    bytes: formatBytes(pool.used_bytes),
                                                })}
                                            </span>
                                        </div>
                                        <div className="progress-track">
                                            <div
                                                className="progress-fill"
                                                style={{ width: `${Math.max(pct, pool.blob_count > 0 ? 4 : 0)}%` }}
                                            />
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    </div>
                ) : null}
            </div>
        </>
    );
}

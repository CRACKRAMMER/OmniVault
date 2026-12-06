import { useState, type FormEvent } from 'react';
import {
    Activity,
    ArrowLeftRight,
    Cloud,
    Database,
    HardDrive,
    Pencil,
    Plus,
    RefreshCw,
    Star,
    Trash2,
    XCircle,
} from 'lucide-react';
import type { AdminLibraryRow, StorageBackendRow, StorageTransferJobRow } from '../api.ts';
import { Drawer } from '../components/Drawer.tsx';
import { useI18n } from '../i18n.tsx';
import { formatBytes } from '../utils/format.ts';

interface StoragePoolsPageProps {
    storagePools: StorageBackendRow[];
    transfers: StorageTransferJobRow[];
    libraries: AdminLibraryRow[];
    libraryById: Map<string, AdminLibraryRow>;
    busy: boolean;
    transferSrcId: string;
    transferDstId: string;
    setTransferSrcId: (v: string) => void;
    setTransferDstId: (v: string) => void;
    formatPoolName: (id?: string | null) => string;
    formatTransferStatus: (status: string) => string;
    onRefresh: () => void;
    onCreatePool: (payload: {
        name: string;
        endpoint: string;
        region: string;
        bucket: string;
        key_prefix: string;
        force_path_style: boolean;
        delivery_mode: 'presign_redirect' | 'proxy_stream';
        presign_ttl_secs: number;
        public_download_host: string;
        access_key_id: string;
        secret_access_key: string;
        is_default: boolean;
        is_backup_target: boolean;
    }) => Promise<boolean>;
    onUpdatePool: (
        id: string,
        patch: {
            name?: string;
            endpoint?: string;
            region?: string;
            bucket?: string;
            key_prefix?: string;
            force_path_style?: boolean;
            delivery_mode?: 'presign_redirect' | 'proxy_stream';
            presign_ttl_secs?: number;
            public_download_host?: string;
            access_key_id?: string;
            secret_access_key?: string;
            is_default?: boolean;
            is_backup_target?: boolean;
        },
    ) => Promise<boolean>;
    onTestPool: (pool: StorageBackendRow) => Promise<void>;
    onDeletePool: (pool: StorageBackendRow) => Promise<void>;
    onStartTransfer: (payload: {
        source_backend_id: string;
        target_backend_id: string;
        library_id?: string;
        keep_source: boolean;
    }) => Promise<void>;
    onCancelTransfer: (jobId: string) => Promise<void>;
}

export function StoragePoolsPage({
    storagePools,
    transfers,
    libraries,
    libraryById,
    busy,
    transferSrcId,
    transferDstId,
    setTransferSrcId,
    setTransferDstId,
    formatPoolName,
    formatTransferStatus,
    onRefresh,
    onCreatePool,
    onUpdatePool,
    onTestPool,
    onDeletePool,
    onStartTransfer,
    onCancelTransfer,
}: StoragePoolsPageProps) {
    const { locale, t } = useI18n();

    const [addOpen, setAddOpen] = useState(false);
    const [poolName, setPoolName] = useState('');
    const [poolEndpoint, setPoolEndpoint] = useState('');
    const [poolBucket, setPoolBucket] = useState('');
    const [poolRegion, setPoolRegion] = useState('auto');
    const [poolKeyPrefix, setPoolKeyPrefix] = useState('');
    const [poolAccessKey, setPoolAccessKey] = useState('');
    const [poolSecretKey, setPoolSecretKey] = useState('');
    const [poolDeliveryMode, setPoolDeliveryMode] = useState<'presign_redirect' | 'proxy_stream'>(
        'presign_redirect',
    );
    const [poolPresignTtl, setPoolPresignTtl] = useState('120');
    const [poolPublicHost, setPoolPublicHost] = useState('');
    const [poolForcePathStyle, setPoolForcePathStyle] = useState(true);
    const [poolIsDefault, setPoolIsDefault] = useState(false);
    const [poolIsBackupTarget, setPoolIsBackupTarget] = useState(false);

    const [editingPool, setEditingPool] = useState<StorageBackendRow | null>(null);
    const [editName, setEditName] = useState('');
    const [editEndpoint, setEditEndpoint] = useState('');
    const [editBucket, setEditBucket] = useState('');
    const [editRegion, setEditRegion] = useState('auto');
    const [editKeyPrefix, setEditKeyPrefix] = useState('');
    const [editAccessKey, setEditAccessKey] = useState('');
    const [editSecretKey, setEditSecretKey] = useState('');
    const [editDeliveryMode, setEditDeliveryMode] = useState<'presign_redirect' | 'proxy_stream'>(
        'presign_redirect',
    );
    const [editPresignTtl, setEditPresignTtl] = useState('120');
    const [editPublicHost, setEditPublicHost] = useState('');
    const [editForcePathStyle, setEditForcePathStyle] = useState(true);

    const [transferLibId, setTransferLibId] = useState('');
    const [transferKeepSource, setTransferKeepSource] = useState(false);

    const applyR2Preset = () => {
        if (!poolName.trim()) setPoolName('Cloudflare R2');
        setPoolRegion('auto');
        setPoolForcePathStyle(true);
        setPoolDeliveryMode('presign_redirect');
        setPoolPresignTtl('120');
        if (!poolBucket.trim()) setPoolBucket('omnivault-books');
    };

    const applyGenericS3Preset = () => {
        if (!poolName.trim()) setPoolName('MinIO / S3');
        setPoolRegion('us-east-1');
        setPoolForcePathStyle(true);
        setPoolDeliveryMode('presign_redirect');
        setPoolPresignTtl('120');
    };

    const openEdit = (pool: StorageBackendRow) => {
        setEditingPool(pool);
        setEditName(pool.name);
        setEditEndpoint(pool.endpoint);
        setEditBucket(pool.bucket);
        setEditRegion(pool.region || 'auto');
        setEditKeyPrefix(pool.key_prefix || '');
        setEditAccessKey('');
        setEditSecretKey('');
        setEditDeliveryMode(
            pool.delivery_mode === 'proxy_stream' ? 'proxy_stream' : 'presign_redirect',
        );
        setEditPresignTtl(String(pool.presign_ttl_secs || 120));
        setEditPublicHost(pool.public_download_host || '');
        setEditForcePathStyle(pool.force_path_style);
    };

    const submitCreatePool = async (e: FormEvent) => {
        e.preventDefault();
        const ok = await onCreatePool({
            name: poolName.trim(),
            endpoint: poolEndpoint.trim(),
            region: poolRegion.trim() || 'auto',
            bucket: poolBucket.trim(),
            key_prefix: poolKeyPrefix.trim(),
            force_path_style: poolForcePathStyle,
            delivery_mode: poolDeliveryMode,
            presign_ttl_secs: Math.max(30, Math.min(3600, Math.floor(Number(poolPresignTtl) || 120))),
            public_download_host: poolPublicHost.trim(),
            access_key_id: poolAccessKey.trim(),
            secret_access_key: poolSecretKey.trim(),
            is_default: poolIsDefault,
            is_backup_target: poolIsBackupTarget,
        });
        if (ok) {
            setPoolName('');
            setPoolEndpoint('');
            setPoolBucket('');
            setPoolKeyPrefix('');
            setPoolAccessKey('');
            setPoolSecretKey('');
            setPoolPublicHost('');
            setPoolIsDefault(false);
            setPoolIsBackupTarget(false);
            setAddOpen(false);
        }
    };

    const submitEditPool = async (e: FormEvent) => {
        e.preventDefault();
        if (!editingPool) return;
        const patch: Parameters<StoragePoolsPageProps['onUpdatePool']>[1] = {
            name: editName.trim(),
            endpoint: editEndpoint.trim(),
            bucket: editBucket.trim(),
            region: editRegion.trim() || 'auto',
            key_prefix: editKeyPrefix.trim(),
            force_path_style: editForcePathStyle,
            delivery_mode: editDeliveryMode,
            presign_ttl_secs: Math.max(30, Math.min(3600, Math.floor(Number(editPresignTtl) || 120))),
            public_download_host: editPublicHost.trim(),
        };
        if (editAccessKey.trim()) patch.access_key_id = editAccessKey.trim();
        if (editSecretKey.trim()) patch.secret_access_key = editSecretKey.trim();
        const ok = await onUpdatePool(editingPool.id, patch);
        if (ok) {
            setEditAccessKey('');
            setEditSecretKey('');
            setEditingPool(null);
        }
    };

    const submitTransfer = async (e: FormEvent) => {
        e.preventDefault();
        if (!transferSrcId || !transferDstId || transferSrcId === transferDstId) return;
        await onStartTransfer({
            source_backend_id: transferSrcId,
            target_backend_id: transferDstId,
            library_id: transferLibId || undefined,
            keep_source: transferKeepSource,
        });
    };

    return (
        <>
            <div className="header-row">
                <div>
                    <h2 className="page-title">{t('pools.title')}</h2>
                    <p className="page-subtitle">{t('pools.subtitle')}</p>
                </div>
                <div className="toolbar">
                    <button type="button" disabled={busy} onClick={onRefresh} className="btn btn-sm">
                        <RefreshCw size={14} />
                        <span>{t('common.refresh')}</span>
                    </button>
                    <button
                        type="button"
                        onClick={() => setAddOpen(true)}
                        data-testid="admin-open-add-pool-btn"
                        className="btn btn-primary btn-sm"
                    >
                        <Plus size={14} />
                        <span>{t('pools.openAddBtn')}</span>
                    </button>
                </div>
            </div>

            <div className="pool-cards-grid" data-testid="admin-pools-table">
                {storagePools.map(pool => (
                    <div
                        key={pool.id}
                        data-testid={`admin-pool-row-${pool.id}`}
                        className={`pool-card ${pool.is_default ? 'is-default' : ''}`}
                    >
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                            <div className="card-header">
                                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                                    <span className={`stat-icon ${pool.kind === 's3' ? 'info' : ''}`}>
                                        {pool.kind === 's3' ? (
                                            <Cloud size={17} />
                                        ) : (
                                            <HardDrive size={17} />
                                        )}
                                    </span>
                                    <div>
                                        <div style={{ fontWeight: 650, fontSize: 15 }}>
                                            {formatPoolName(pool.id)}
                                        </div>
                                        <div className="mono" style={{ color: 'var(--text-muted)' }}>
                                            {pool.id}
                                        </div>
                                    </div>
                                </div>
                                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                                    {pool.is_default ? (
                                        <span className="badge badge-public">
                                            <Star size={11} />
                                            <span>{t('pools.badgeDefault')}</span>
                                        </span>
                                    ) : null}
                                    {pool.is_backup_target ? (
                                        <span className="badge badge-info">
                                            <Database size={11} />
                                            <span>{t('pools.badgeBackupTarget')}</span>
                                        </span>
                                    ) : null}
                                    {!pool.enabled ? (
                                        <span className="badge badge-danger">
                                            {t('pools.badgeDisabled')}
                                        </span>
                                    ) : null}
                                </div>
                            </div>

                            <div className="toolbar">
                                <span className={`badge ${pool.kind === 's3' ? 'badge-info' : ''}`}>
                                    {pool.kind === 's3' ? t('pools.kindS3') : t('pools.kindLocal')}
                                </span>
                                {pool.kind === 'local' ? (
                                    <span className="badge">{t('pools.deliveryLocal')}</span>
                                ) : pool.delivery_mode === 'proxy_stream' ? (
                                    <span className="badge badge-private">
                                        {t('pools.deliveryProxy')}
                                    </span>
                                ) : (
                                    <span className="badge badge-public">
                                        {t('pools.deliveryPresign', { ttl: pool.presign_ttl_secs })}
                                    </span>
                                )}
                                <span className="badge mono">
                                    {t('pools.usageSummary', {
                                        blobs: pool.blob_count,
                                        bytes: formatBytes(pool.used_bytes),
                                    })}
                                </span>
                            </div>

                            {pool.kind === 's3' ? (
                                <div
                                    className="mono"
                                    style={{
                                        color: 'var(--text-muted)',
                                        wordBreak: 'break-all',
                                        padding: '8px 10px',
                                        borderRadius: 8,
                                        background: 'var(--bg-input)',
                                        border: '1px solid var(--border)',
                                    }}
                                >
                                    <div>
                                        {pool.bucket}
                                        {pool.key_prefix ? `/${pool.key_prefix}` : ''} · {pool.region}
                                        {pool.access_key_hint ? ` · ${pool.access_key_hint}` : ''}
                                    </div>
                                    <div style={{ marginTop: 2 }}>{pool.endpoint}</div>
                                </div>
                            ) : null}
                        </div>

                        <div className="toolbar" style={{ paddingTop: 10, borderTop: '1px solid var(--border)' }}>
                            <button
                                type="button"
                                disabled={busy}
                                onClick={() => void onTestPool(pool)}
                                data-testid={`admin-test-pool-${pool.id}`}
                                className="btn btn-sm"
                            >
                                <Activity size={13} />
                                <span>{t('pools.actionTest')}</span>
                            </button>
                            {!pool.is_default && pool.enabled ? (
                                <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => void onUpdatePool(pool.id, { is_default: true })}
                                    data-testid={`admin-default-pool-${pool.id}`}
                                    className="btn btn-primary btn-sm"
                                >
                                    {t('pools.actionSetDefault')}
                                </button>
                            ) : null}
                            {pool.kind === 's3' ? (
                                <>
                                    <button
                                        type="button"
                                        disabled={busy}
                                        onClick={() =>
                                            void onUpdatePool(pool.id, {
                                                is_backup_target: !pool.is_backup_target,
                                            })
                                        }
                                        data-testid={`admin-backup-pool-${pool.id}`}
                                        className="btn btn-sm"
                                    >
                                        {pool.is_backup_target
                                            ? t('pools.actionUnsetBackup')
                                            : t('pools.actionSetBackup')}
                                    </button>
                                    <button
                                        type="button"
                                        disabled={busy}
                                        onClick={() =>
                                            void onUpdatePool(pool.id, {
                                                delivery_mode:
                                                    pool.delivery_mode === 'proxy_stream'
                                                        ? 'presign_redirect'
                                                        : 'proxy_stream',
                                            })
                                        }
                                        className="btn btn-sm"
                                    >
                                        {pool.delivery_mode === 'proxy_stream'
                                            ? t('pools.actionSwitchToPresign')
                                            : t('pools.actionSwitchToProxy')}
                                    </button>
                                    <button
                                        type="button"
                                        disabled={busy}
                                        onClick={() => openEdit(pool)}
                                        className="btn btn-sm"
                                    >
                                        <Pencil size={13} />
                                        <span>{t('pools.actionEdit')}</span>
                                    </button>
                                    <button
                                        type="button"
                                        disabled={busy || pool.blob_count > 0}
                                        onClick={() => void onDeletePool(pool)}
                                        data-testid={`admin-delete-pool-${pool.id}`}
                                        className="btn btn-danger btn-sm"
                                        aria-label={t('common.delete')}
                                    >
                                        <Trash2 size={13} />
                                    </button>
                                </>
                            ) : null}
                        </div>
                    </div>
                ))}
            </div>

            <div className="card">
                <div className="card-header">
                    <div>
                        <h3 className="card-title">
                            <ArrowLeftRight size={16} />
                            <span>{t('pools.transferTitle')}</span>
                        </h3>
                        <div className="brand-sub">{t('pools.transferHint')}</div>
                    </div>
                </div>
                <form
                    className="toolbar"
                    onSubmit={e => void submitTransfer(e)}
                    data-testid="admin-transfer-form"
                >
                    <label className="field-label">
                        <span>{t('pools.transferSource')}</span>
                        <select
                            value={transferSrcId}
                            onChange={e => {
                                const nextSrc = e.target.value;
                                setTransferSrcId(nextSrc);
                                if (transferDstId === nextSrc) {
                                    const other = storagePools.find(p => p.id !== nextSrc);
                                    setTransferDstId(other ? other.id : '');
                                }
                            }}
                            data-testid="admin-transfer-src"
                            className="select"
                        >
                            {storagePools.map(p => (
                                <option key={p.id} value={p.id}>
                                    {formatPoolName(p.id)} ({p.blob_count})
                                </option>
                            ))}
                        </select>
                    </label>
                    <label className="field-label">
                        <span>{t('pools.transferTarget')}</span>
                        <select
                            value={transferDstId}
                            onChange={e => setTransferDstId(e.target.value)}
                            data-testid="admin-transfer-dst"
                            className="select"
                        >
                            {storagePools
                                .filter(p => p.id !== transferSrcId && p.enabled)
                                .map(p => (
                                    <option key={p.id} value={p.id}>
                                        {formatPoolName(p.id)}
                                    </option>
                                ))}
                        </select>
                    </label>
                    <label className="field-label">
                        <span>{t('pools.transferScope')}</span>
                        <select
                            value={transferLibId}
                            onChange={e => setTransferLibId(e.target.value)}
                            data-testid="admin-transfer-scope"
                            className="select"
                        >
                            <option value="">{t('pools.transferScopeAll')}</option>
                            {libraries.map(lib => (
                                <option key={lib.id} value={lib.id}>
                                    {lib.name}
                                </option>
                            ))}
                        </select>
                    </label>
                    <label className="checkbox-row" style={{ marginTop: 18 }}>
                        <input
                            type="checkbox"
                            checked={transferKeepSource}
                            onChange={e => setTransferKeepSource(e.target.checked)}
                        />
                        <span>{t('pools.transferKeepSource')}</span>
                    </label>
                    <button
                        type="submit"
                        disabled={
                            busy || !transferSrcId || !transferDstId || transferSrcId === transferDstId
                        }
                        data-testid="admin-start-transfer-btn"
                        className="btn btn-primary btn-sm"
                        style={{ marginTop: 18 }}
                    >
                        <ArrowLeftRight size={14} />
                        <span>{t('pools.transferStartBtn')}</span>
                    </button>
                </form>

                <div style={{ fontWeight: 600, fontSize: 13.5, marginTop: 4 }}>
                    {t('pools.transferJobsTitle', { count: transfers.length })}
                </div>
                <div
                    className="table-wrap"
                    tabIndex={0}
                    role="region"
                    aria-label={t('pools.transferTitle')}
                >
                    <table data-testid="admin-transfers-table">
                        <thead>
                            <tr>
                                <th>{t('pools.transferColRoute')}</th>
                                <th>{t('pools.transferColStatus')}</th>
                                <th>{t('pools.transferColProgress')}</th>
                                <th>{t('pools.transferColTime')}</th>
                                <th>{t('pools.transferColActions')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {transfers.length === 0 ? (
                                <tr>
                                    <td colSpan={5} className="empty-state">
                                        {t('pools.transferEmpty')}
                                    </td>
                                </tr>
                            ) : (
                                transfers.map(job => {
                                    const pct =
                                        job.total_blobs > 0
                                            ? Math.min(
                                                  100,
                                                  Math.round(
                                                      ((job.completed_blobs + job.failed_blobs) /
                                                          job.total_blobs) *
                                                          100,
                                                  ),
                                              )
                                            : 100;
                                    return (
                                        <tr key={job.id} data-testid={`admin-transfer-${job.id}`}>
                                            <td>
                                                <div style={{ fontWeight: 600 }}>
                                                    {formatPoolName(job.source_backend_id)} →{' '}
                                                    {formatPoolName(job.target_backend_id)}
                                                </div>
                                                <div className="mono" style={{ color: 'var(--text-muted)' }}>
                                                    {job.library_id
                                                        ? libraryById.get(job.library_id)?.name ||
                                                          job.library_id
                                                        : t('pools.transferScopeAll')}
                                                    {job.keep_source
                                                        ? ` · ${t('pools.transferKeepTag')}`
                                                        : ''}
                                                </div>
                                            </td>
                                            <td>
                                                <span
                                                    className={`badge ${
                                                        job.status === 'completed'
                                                            ? 'badge-public'
                                                            : job.status === 'running'
                                                              ? 'badge-info'
                                                              : job.status === 'canceled' ||
                                                                  job.status === 'cancelled' ||
                                                                  job.status ===
                                                                      'completed_with_errors'
                                                                ? 'badge-private'
                                                                : 'badge-danger'
                                                    }`}
                                                >
                                                    {formatTransferStatus(job.status)}
                                                </span>
                                            </td>
                                            <td>
                                                <div className="mono">
                                                    {t('pools.transferProgressText', {
                                                        done: job.completed_blobs,
                                                        total: job.total_blobs,
                                                        bytes: formatBytes(job.transferred_bytes),
                                                        totalBytes: formatBytes(job.total_bytes),
                                                    })}
                                                    {job.failed_blobs > 0
                                                        ? ` ${t('pools.transferFailedCount', {
                                                              count: job.failed_blobs,
                                                          })}`
                                                        : ''}
                                                </div>
                                                <div className="progress-track">
                                                    <div
                                                        className="progress-fill"
                                                        style={{ width: `${pct}%` }}
                                                    />
                                                </div>
                                                {job.last_error ? (
                                                    <div
                                                        className="mono"
                                                        style={{ color: 'var(--danger)', marginTop: 4 }}
                                                    >
                                                        {job.last_error}
                                                    </div>
                                                ) : null}
                                            </td>
                                            <td>{new Date(job.created_at).toLocaleString(locale)}</td>
                                            <td>
                                                {job.status === 'running' ? (
                                                    <button
                                                        type="button"
                                                        disabled={busy}
                                                        onClick={() => void onCancelTransfer(job.id)}
                                                        className="btn btn-danger btn-sm"
                                                    >
                                                        <XCircle size={13} />
                                                        <span>{t('common.cancel')}</span>
                                                    </button>
                                                ) : (
                                                    '—'
                                                )}
                                            </td>
                                        </tr>
                                    );
                                })
                            )}
                        </tbody>
                    </table>
                </div>
            </div>

            {/* Slide-Over Drawer: Add S3 / R2 Pool */}
            <Drawer
                open={addOpen}
                title={t('pools.addTitle')}
                subtitle={t('pools.addHint')}
                closeLabel={t('common.close')}
                testId="admin-add-pool-drawer"
                onClose={() => setAddOpen(false)}
            >
                <div className="toolbar">
                    <button
                        type="button"
                        onClick={applyR2Preset}
                        data-testid="admin-pool-preset-r2"
                        className="btn btn-sm"
                    >
                        <Cloud size={13} />
                        <span>{t('pools.presetR2')}</span>
                    </button>
                    <button
                        type="button"
                        onClick={applyGenericS3Preset}
                        data-testid="admin-pool-preset-s3"
                        className="btn btn-sm"
                    >
                        {t('pools.presetS3')}
                    </button>
                </div>

                <form
                    style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
                    onSubmit={e => void submitCreatePool(e)}
                    data-testid="admin-create-pool-form"
                >
                    <label className="field-label">
                        <span>{t('pools.fieldName')}</span>
                        <input
                            type="text"
                            required
                            autoFocus
                            placeholder={t('pools.fieldNamePlaceholder')}
                            value={poolName}
                            onChange={e => setPoolName(e.target.value)}
                            data-testid="admin-pool-name"
                            className="input"
                        />
                    </label>
                    <label className="field-label">
                        <span>{t('pools.fieldEndpoint')}</span>
                        <input
                            type="url"
                            required
                            placeholder={t('pools.fieldEndpointPlaceholder')}
                            value={poolEndpoint}
                            onChange={e => setPoolEndpoint(e.target.value)}
                            data-testid="admin-pool-endpoint"
                            className="input"
                        />
                    </label>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('pools.fieldBucket')}</span>
                            <input
                                type="text"
                                required
                                placeholder={t('pools.fieldBucketPlaceholder')}
                                value={poolBucket}
                                onChange={e => setPoolBucket(e.target.value)}
                                data-testid="admin-pool-bucket"
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('pools.fieldRegion')}</span>
                            <input
                                type="text"
                                value={poolRegion}
                                onChange={e => setPoolRegion(e.target.value)}
                                data-testid="admin-pool-region"
                                className="input"
                            />
                        </label>
                    </div>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('pools.fieldAccessKey')}</span>
                            <input
                                type="password"
                                required
                                autoComplete="off"
                                value={poolAccessKey}
                                onChange={e => setPoolAccessKey(e.target.value)}
                                data-testid="admin-pool-ak"
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('pools.fieldSecretKey')}</span>
                            <input
                                type="password"
                                required
                                autoComplete="off"
                                value={poolSecretKey}
                                onChange={e => setPoolSecretKey(e.target.value)}
                                data-testid="admin-pool-sk"
                                className="input"
                            />
                        </label>
                    </div>
                    <label className="field-label">
                        <span>{t('pools.fieldDeliveryMode')}</span>
                        <select
                            value={poolDeliveryMode}
                            onChange={e =>
                                setPoolDeliveryMode(
                                    e.target.value as 'presign_redirect' | 'proxy_stream',
                                )
                            }
                            data-testid="admin-pool-delivery"
                            className="select"
                        >
                            <option value="presign_redirect">
                                {t('pools.deliveryOptionPresign')}
                            </option>
                            <option value="proxy_stream">{t('pools.deliveryOptionProxy')}</option>
                        </select>
                    </label>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('pools.fieldPresignTtl')}</span>
                            <input
                                type="number"
                                min={30}
                                max={3600}
                                value={poolPresignTtl}
                                onChange={e => setPoolPresignTtl(e.target.value)}
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('pools.fieldKeyPrefix')}</span>
                            <input
                                type="text"
                                placeholder={t('pools.fieldKeyPrefixPlaceholder')}
                                value={poolKeyPrefix}
                                onChange={e => setPoolKeyPrefix(e.target.value)}
                                className="input"
                            />
                        </label>
                    </div>
                    <label className="field-label">
                        <span>{t('pools.fieldPublicHost')}</span>
                        <input
                            type="text"
                            placeholder={t('pools.fieldPublicHostPlaceholder')}
                            value={poolPublicHost}
                            onChange={e => setPoolPublicHost(e.target.value)}
                            className="input"
                        />
                    </label>
                    <label className="checkbox-row">
                        <input
                            type="checkbox"
                            checked={poolForcePathStyle}
                            onChange={e => setPoolForcePathStyle(e.target.checked)}
                        />
                        <span>{t('pools.fieldPathStyle')}</span>
                    </label>
                    <label className="checkbox-row">
                        <input
                            type="checkbox"
                            checked={poolIsDefault}
                            onChange={e => setPoolIsDefault(e.target.checked)}
                        />
                        <span>{t('pools.fieldSetDefault')}</span>
                    </label>
                    <label className="checkbox-row">
                        <input
                            type="checkbox"
                            checked={poolIsBackupTarget}
                            onChange={e => setPoolIsBackupTarget(e.target.checked)}
                        />
                        <span>{t('pools.fieldSetBackup')}</span>
                    </label>
                    <div className="toolbar" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                        <button type="button" className="btn" onClick={() => setAddOpen(false)}>
                            {t('common.cancel')}
                        </button>
                        <button
                            type="submit"
                            disabled={
                                busy ||
                                !poolName.trim() ||
                                !poolEndpoint.trim() ||
                                !poolBucket.trim() ||
                                !poolAccessKey.trim() ||
                                !poolSecretKey.trim()
                            }
                            data-testid="admin-create-pool-btn"
                            className="btn btn-primary"
                        >
                            {t('pools.createBtn')}
                        </button>
                    </div>
                </form>
            </Drawer>

            {/* Slide-Over Drawer: Edit / Rotate Pool Credentials */}
            <Drawer
                open={Boolean(editingPool)}
                title={t('pools.editTitle', { name: editingPool ? formatPoolName(editingPool.id) : '' })}
                subtitle={t('pools.editSecretHint')}
                closeLabel={t('common.close')}
                testId="admin-edit-pool-card"
                onClose={() => setEditingPool(null)}
            >
                <form
                    style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
                    onSubmit={e => void submitEditPool(e)}
                >
                    <label className="field-label">
                        <span>{t('pools.fieldName')}</span>
                        <input
                            type="text"
                            required
                            autoFocus
                            value={editName}
                            onChange={e => setEditName(e.target.value)}
                            className="input"
                        />
                    </label>
                    <label className="field-label">
                        <span>{t('pools.fieldEndpoint')}</span>
                        <input
                            type="url"
                            required
                            value={editEndpoint}
                            onChange={e => setEditEndpoint(e.target.value)}
                            className="input"
                        />
                    </label>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('pools.fieldBucket')}</span>
                            <input
                                type="text"
                                required
                                value={editBucket}
                                onChange={e => setEditBucket(e.target.value)}
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('pools.fieldRegion')}</span>
                            <input
                                type="text"
                                value={editRegion}
                                onChange={e => setEditRegion(e.target.value)}
                                className="input"
                            />
                        </label>
                    </div>
                    <label className="field-label">
                        <span>{t('pools.fieldDeliveryMode')}</span>
                        <select
                            value={editDeliveryMode}
                            onChange={e =>
                                setEditDeliveryMode(
                                    e.target.value as 'presign_redirect' | 'proxy_stream',
                                )
                            }
                            className="select"
                        >
                            <option value="presign_redirect">
                                {t('pools.deliveryOptionPresign')}
                            </option>
                            <option value="proxy_stream">{t('pools.deliveryOptionProxy')}</option>
                        </select>
                    </label>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('pools.fieldPresignTtl')}</span>
                            <input
                                type="number"
                                min={30}
                                max={3600}
                                value={editPresignTtl}
                                onChange={e => setEditPresignTtl(e.target.value)}
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('pools.fieldKeyPrefix')}</span>
                            <input
                                type="text"
                                value={editKeyPrefix}
                                onChange={e => setEditKeyPrefix(e.target.value)}
                                className="input"
                            />
                        </label>
                    </div>
                    <label className="field-label">
                        <span>{t('pools.fieldPublicHost')}</span>
                        <input
                            type="text"
                            placeholder={t('pools.fieldPublicHostPlaceholder')}
                            value={editPublicHost}
                            onChange={e => setEditPublicHost(e.target.value)}
                            className="input"
                        />
                    </label>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('pools.fieldAccessKey')}</span>
                            <input
                                type="password"
                                autoComplete="off"
                                value={editAccessKey}
                                onChange={e => setEditAccessKey(e.target.value)}
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('pools.fieldSecretKey')}</span>
                            <input
                                type="password"
                                autoComplete="off"
                                value={editSecretKey}
                                onChange={e => setEditSecretKey(e.target.value)}
                                className="input"
                            />
                        </label>
                    </div>
                    <label className="checkbox-row">
                        <input
                            type="checkbox"
                            checked={editForcePathStyle}
                            onChange={e => setEditForcePathStyle(e.target.checked)}
                        />
                        <span>{t('pools.fieldPathStyle')}</span>
                    </label>
                    <div className="toolbar" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                        <button type="button" className="btn" onClick={() => setEditingPool(null)}>
                            {t('common.cancel')}
                        </button>
                        <button type="submit" disabled={busy} className="btn btn-primary">
                            {t('common.save')}
                        </button>
                    </div>
                </form>
            </Drawer>
        </>
    );
}

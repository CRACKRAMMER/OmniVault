import { useState } from 'react';
import {
    Archive,
    CloudUpload,
    Download,
    Plus,
    RotateCcw,
    ShieldCheck,
    Trash2,
} from 'lucide-react';
import type { AdminBookRow, BackupEntry, StorageBackendRow } from '../api.ts';
import { BookCoverThumb } from '../components/BookCoverThumb.tsx';
import { useI18n } from '../i18n.tsx';
import { formatBytes } from '../utils/format.ts';

interface TrashBackupsPageProps {
    trash: AdminBookRow[];
    backups: BackupEntry[];
    storagePools: StorageBackendRow[];
    canTrash: boolean;
    canBackup: boolean;
    canAdminAll: boolean;
    busy: boolean;
    formatVisibilityLabel: (vis: string) => string;
    formatPoolName: (id?: string | null) => string;
    onCreateBackup: () => Promise<void>;
    onRestoreTrash: (row: AdminBookRow) => Promise<void>;
    onPurgeTrash: (row: AdminBookRow) => Promise<void>;
    onDownloadBackup: (name: string) => Promise<void>;
    onSyncBackupRemote: (name: string) => Promise<void>;
    onVerifyBackupRemote: (name: string) => Promise<void>;
    onDeleteBackup: (name: string) => Promise<void>;
}

export function TrashBackupsPage({
    trash,
    backups,
    storagePools,
    canTrash,
    canBackup,
    canAdminAll,
    busy,
    formatVisibilityLabel,
    formatPoolName,
    onCreateBackup,
    onRestoreTrash,
    onPurgeTrash,
    onDownloadBackup,
    onSyncBackupRemote,
    onVerifyBackupRemote,
    onDeleteBackup,
}: TrashBackupsPageProps) {
    const { locale, t } = useI18n();
    const [subTab, setSubTab] = useState<'all' | 'trash' | 'backups'>('all');
    const hasBackupTarget = storagePools.some(p => p.is_backup_target && p.enabled);

    return (
        <>
            <div className="header-row">
                <div>
                    <h2 className="page-title">{t('storage.title')}</h2>
                    <p className="page-subtitle">{t('storage.subtitle')}</p>
                </div>
                <div className="toolbar">
                    {canTrash && canBackup ? (
                        <div className="segmented" role="tablist">
                            <button
                                type="button"
                                role="tab"
                                aria-selected={subTab === 'all'}
                                className={`segmented-btn ${subTab === 'all' ? 'active' : ''}`}
                                onClick={() => setSubTab('all')}
                            >
                                <span>{t('common.all')}</span>
                            </button>
                            <button
                                type="button"
                                role="tab"
                                aria-selected={subTab === 'trash'}
                                className={`segmented-btn ${subTab === 'trash' ? 'active' : ''}`}
                                onClick={() => setSubTab('trash')}
                            >
                                <Trash2 size={13} />
                                <span>{t('storage.tabTrash', { count: trash.length })}</span>
                            </button>
                            <button
                                type="button"
                                role="tab"
                                aria-selected={subTab === 'backups'}
                                className={`segmented-btn ${subTab === 'backups' ? 'active' : ''}`}
                                onClick={() => setSubTab('backups')}
                            >
                                <Archive size={13} />
                                <span>{t('storage.tabBackups', { count: backups.length })}</span>
                            </button>
                        </div>
                    ) : null}
                    {canBackup ? (
                        <button
                            type="button"
                            disabled={busy}
                            onClick={() => void onCreateBackup()}
                            data-testid="admin-create-backup-btn"
                            className="btn btn-primary btn-sm"
                        >
                            <Plus size={14} />
                            <span>{t('storage.createBackupBtn')}</span>
                        </button>
                    ) : null}
                </div>
            </div>

            {canTrash && (subTab === 'all' || subTab === 'trash') ? (
                <div className="card">
                    <div className="card-header">
                        <h3 className="card-title">
                            <Trash2 size={16} />
                            <span>{t('storage.trashTitle', { count: trash.length })}</span>
                        </h3>
                    </div>
                    <div
                        className="table-wrap"
                        tabIndex={0}
                        role="region"
                        aria-label={t('storage.trashTitle', { count: trash.length })}
                    >
                        <table data-testid="admin-trash-table">
                            <thead>
                                <tr>
                                    <th>{t('storage.colTitle')}</th>
                                    <th>{t('storage.colVisibility')}</th>
                                    <th>{t('storage.colOwner')}</th>
                                    <th>{t('storage.colActions')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {trash.length === 0 ? (
                                    <tr>
                                        <td colSpan={4} className="empty-state">
                                            {t('storage.trashEmpty')}
                                        </td>
                                    </tr>
                                ) : (
                                    trash.map(row => (
                                        <tr key={row.id} data-testid={`admin-trash-${row.id}`}>
                                            <td>
                                                <div className="book-cell">
                                                    <BookCoverThumb
                                                        bookId={row.id}
                                                        title={row.title}
                                                        format={row.format}
                                                        hasCover={row.has_cover}
                                                    />
                                                    <div>
                                                        <div style={{ fontWeight: 600 }}>
                                                            {row.title}
                                                        </div>
                                                        <div
                                                            className="mono"
                                                            style={{ color: 'var(--text-muted)' }}
                                                        >
                                                            {row.filename}
                                                        </div>
                                                    </div>
                                                </div>
                                            </td>
                                            <td>
                                                <span
                                                    className={`badge ${
                                                        row.visibility === 'public'
                                                            ? 'badge-public'
                                                            : 'badge-private'
                                                    }`}
                                                >
                                                    {formatVisibilityLabel(row.visibility)}
                                                </span>
                                            </td>
                                            <td>{row.owner_name || row.owner_id}</td>
                                            <td>
                                                <div className="toolbar">
                                                    <button
                                                        type="button"
                                                        disabled={busy}
                                                        onClick={() => void onRestoreTrash(row)}
                                                        data-testid={`admin-restore-${row.id}`}
                                                        className="btn btn-sm"
                                                    >
                                                        <RotateCcw size={13} />
                                                        <span>{t('storage.actionRestore')}</span>
                                                    </button>
                                                    <button
                                                        type="button"
                                                        disabled={busy}
                                                        onClick={() => void onPurgeTrash(row)}
                                                        data-testid={`admin-purge-${row.id}`}
                                                        className="btn btn-danger btn-sm"
                                                    >
                                                        <Trash2 size={13} />
                                                        <span>{t('storage.actionPurge')}</span>
                                                    </button>
                                                </div>
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>
                </div>
            ) : null}

            {canBackup && (subTab === 'all' || subTab === 'backups') ? (
                <div className="card">
                    <div className="card-header">
                        <h3 className="card-title">
                            <Archive size={16} />
                            <span>{t('storage.backupsTitle', { count: backups.length })}</span>
                        </h3>
                    </div>
                    <div
                        className="table-wrap"
                        tabIndex={0}
                        role="region"
                        aria-label={t('storage.backupsTitle', { count: backups.length })}
                    >
                        <table data-testid="admin-backups-table">
                            <thead>
                                <tr>
                                    <th>{t('storage.colSnapshotName')}</th>
                                    <th>{t('storage.colBooks')}</th>
                                    <th>{t('storage.colSize')}</th>
                                    <th>{t('storage.colCreated')}</th>
                                    <th>{t('storage.colActions')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {backups.length === 0 ? (
                                    <tr>
                                        <td colSpan={5} className="empty-state">
                                            {t('storage.backupsEmpty')}
                                        </td>
                                    </tr>
                                ) : (
                                    backups.map(b => (
                                        <tr key={b.name} data-testid={`admin-backup-${b.name}`}>
                                            <td>
                                                <div className="mono" style={{ fontWeight: 600 }}>
                                                    {b.name}
                                                </div>
                                                <div
                                                    style={{
                                                        display: 'flex',
                                                        flexWrap: 'wrap',
                                                        gap: 4,
                                                        marginTop: 5,
                                                    }}
                                                >
                                                    {b.manifest_version ? (
                                                        <span className="badge">
                                                            v{b.manifest_version}
                                                        </span>
                                                    ) : null}
                                                    {(b.remote_blob_count ?? 0) > 0 ? (
                                                        <span className="badge">
                                                            {t('storage.remoteBlobsSummary', {
                                                                local: b.local_blob_count ?? 0,
                                                                remote: b.remote_blob_count ?? 0,
                                                            })}
                                                        </span>
                                                    ) : null}
                                                    {b.synced_backend_id ? (
                                                        <span className="badge badge-info">
                                                            {t('storage.syncedBadge', {
                                                                pool: formatPoolName(
                                                                    b.synced_backend_id,
                                                                ),
                                                            })}
                                                        </span>
                                                    ) : null}
                                                </div>
                                            </td>
                                            <td>{b.book_count}</td>
                                            <td className="mono">{formatBytes(b.size_bytes)}</td>
                                            <td>{new Date(b.created_at).toLocaleString(locale)}</td>
                                            <td>
                                                <div className="toolbar">
                                                    <button
                                                        type="button"
                                                        disabled={busy}
                                                        onClick={() => void onDownloadBackup(b.name)}
                                                        data-testid={`admin-download-backup-${b.name}`}
                                                        className="btn btn-sm"
                                                    >
                                                        <Download size={13} />
                                                        <span>{t('storage.actionDownloadTar')}</span>
                                                    </button>
                                                    {canAdminAll && hasBackupTarget ? (
                                                        <button
                                                            type="button"
                                                            disabled={busy}
                                                            onClick={() =>
                                                                void onSyncBackupRemote(b.name)
                                                            }
                                                            data-testid={`admin-sync-backup-${b.name}`}
                                                            className="btn btn-sm"
                                                        >
                                                            <CloudUpload size={13} />
                                                            <span>
                                                                {t('storage.actionSyncRemote')}
                                                            </span>
                                                        </button>
                                                    ) : null}
                                                    {canAdminAll &&
                                                    ((b.remote_blob_count ?? 0) > 0 ||
                                                        b.synced_backend_id) ? (
                                                        <button
                                                            type="button"
                                                            disabled={busy}
                                                            onClick={() =>
                                                                void onVerifyBackupRemote(b.name)
                                                            }
                                                            data-testid={`admin-verify-backup-${b.name}`}
                                                            className="btn btn-sm"
                                                        >
                                                            <ShieldCheck size={13} />
                                                            <span>
                                                                {t('storage.actionVerifyRemote')}
                                                            </span>
                                                        </button>
                                                    ) : null}
                                                    <button
                                                        type="button"
                                                        disabled={busy}
                                                        onClick={() => void onDeleteBackup(b.name)}
                                                        data-testid={`admin-delete-backup-${b.name}`}
                                                        className="btn btn-danger btn-sm"
                                                        aria-label={t('common.delete')}
                                                    >
                                                        <Trash2 size={13} />
                                                    </button>
                                                </div>
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>
                </div>
            ) : null}
        </>
    );
}

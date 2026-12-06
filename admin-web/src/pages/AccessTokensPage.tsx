import { useState, type FormEvent } from 'react';
import { Copy, KeyRound, Plus, RefreshCw, Shield, Smartphone } from 'lucide-react';
import type {
    AdminLibraryRow,
    AdminOverview,
    AdminUserInfo,
    CreatedSessionToken,
    DeviceSessionInfo,
} from '../api.ts';
import { useI18n } from '../i18n.tsx';
import { toggleIdInList } from '../utils/format.ts';

interface AccessTokensPageProps {
    overview: AdminOverview;
    users: AdminUserInfo[];
    libraries: AdminLibraryRow[];
    libraryById: Map<string, AdminLibraryRow>;
    sessions: DeviceSessionInfo[];
    mintedToken: CreatedSessionToken | null;
    busy: boolean;
    formatRoleLabel: (role: string) => string;
    formatScopeBadge: (scope: string) => string;
    onRefresh: () => void;
    onIssueToken: (payload: {
        user_id?: string;
        device_name: string;
        scope: 'catalog' | 'sync' | 'all';
        library_ids: string[];
    }) => Promise<boolean>;
    onRevokeSession: (id: string) => Promise<void>;
    onCopySuccess: () => void;
}

export function AccessTokensPage({
    overview,
    users,
    libraries,
    libraryById,
    sessions,
    mintedToken,
    busy,
    formatRoleLabel,
    formatScopeBadge,
    onRefresh,
    onIssueToken,
    onRevokeSession,
    onCopySuccess,
}: AccessTokensPageProps) {
    const { locale, t } = useI18n();
    const [tokenUserId, setTokenUserId] = useState('');
    const [tokenDeviceName, setTokenDeviceName] = useState('');
    const [tokenScope, setTokenScope] = useState<'catalog' | 'sync' | 'all'>('catalog');
    const [tokenLibIds, setTokenLibIds] = useState<string[]>([]);

    const submitIssue = async (e: FormEvent) => {
        e.preventDefault();
        if (!tokenDeviceName.trim()) return;
        const ok = await onIssueToken({
            user_id: tokenUserId || undefined,
            device_name: tokenDeviceName.trim(),
            scope: tokenScope,
            library_ids: tokenScope === 'sync' ? [] : tokenLibIds,
        });
        if (ok) setTokenDeviceName('');
    };

    return (
        <>
            <div className="header-row">
                <div>
                    <h2 className="page-title">{t('access.title')}</h2>
                    <p className="page-subtitle">{t('access.issueHint')}</p>
                </div>
                <button type="button" onClick={onRefresh} className="btn btn-sm">
                    <RefreshCw size={14} />
                    <span>{t('common.refresh')}</span>
                </button>
            </div>

            <div className="card">
                <div className="card-header">
                    <h3 className="card-title">
                        <KeyRound size={16} />
                        <span>{t('access.issueTitle')}</span>
                    </h3>
                </div>
                <form
                    style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
                    onSubmit={e => void submitIssue(e)}
                    data-testid="admin-issue-token-form"
                >
                    <div className="toolbar">
                        <select
                            value={tokenUserId}
                            onChange={e => setTokenUserId(e.target.value)}
                            data-testid="admin-token-user-select"
                            className="select"
                        >
                            <option value="">
                                {t('access.currentAdminOption', {
                                    account: overview.principal.email || overview.principal.name,
                                })}
                            </option>
                            {users.map(u => (
                                <option key={u.id} value={u.id}>
                                    {u.name || u.id} {u.email ? `(${u.email})` : ''} [
                                    {formatRoleLabel(u.role)}]
                                </option>
                            ))}
                        </select>
                        <input
                            type="text"
                            required
                            placeholder={t('access.devicePlaceholder')}
                            value={tokenDeviceName}
                            onChange={e => setTokenDeviceName(e.target.value)}
                            data-testid="admin-token-device-input"
                            className="input"
                            style={{ flex: 1, minWidth: 200 }}
                        />
                        <select
                            value={tokenScope}
                            onChange={e =>
                                setTokenScope(e.target.value as 'catalog' | 'sync' | 'all')
                            }
                            data-testid="admin-token-scope-select"
                            className="select"
                        >
                            <option value="catalog">{t('access.scopeCatalogOption')}</option>
                            <option value="sync">{t('access.scopeSyncOption')}</option>
                            <option value="all">{t('access.scopeAllOption')}</option>
                        </select>
                        <button
                            type="submit"
                            disabled={busy || !tokenDeviceName.trim()}
                            data-testid="admin-issue-token-submit"
                            className="btn btn-primary btn-sm"
                        >
                            <Plus size={14} />
                            <span>{t('access.generateBtn')}</span>
                        </button>
                    </div>

                    {tokenScope !== 'sync' && libraries.length > 0 ? (
                        <div className="toolbar" style={{ gap: 10 }}>
                            <span className="brand-sub">{t('access.restrictLibsLabel')}</span>
                            {libraries.map(lib => (
                                <label key={lib.id} className="checkbox-row">
                                    <input
                                        type="checkbox"
                                        checked={tokenLibIds.includes(lib.id)}
                                        onChange={() =>
                                            setTokenLibIds(prev => toggleIdInList(prev, lib.id))
                                        }
                                    />
                                    <span>{lib.name}</span>
                                </label>
                            ))}
                        </div>
                    ) : null}
                </form>

                {mintedToken ? (
                    <div
                        className="banner banner-info"
                        style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}
                        data-testid="admin-minted-token-box"
                    >
                        <div style={{ fontWeight: 600 }}>{t('access.mintedNotice')}</div>
                        <div className="toolbar">
                            <code
                                className="mono"
                                data-testid="admin-minted-token-value"
                                style={{ wordBreak: 'break-all', flex: 1 }}
                            >
                                {mintedToken.token}
                            </code>
                            <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => {
                                    void navigator.clipboard
                                        ?.writeText(mintedToken.token)
                                        .then(onCopySuccess);
                                }}
                            >
                                <Copy size={13} />
                                <span>{t('common.copy')}</span>
                            </button>
                        </div>
                    </div>
                ) : null}
            </div>

            {overview.config.citadel.enabled ? (
                <div className="card">
                    <div className="card-header">
                        <div>
                            <h3 className="card-title">
                                <Shield size={16} />
                                <span>{t('access.citadelRolesTitle')}</span>
                            </h3>
                            <div className="brand-sub">{t('access.citadelRolesHint')}</div>
                        </div>
                    </div>
                    <div className="table-wrap" tabIndex={0} role="region" aria-label={t('access.citadelRolesTitle')}>
                        <table>
                            <thead>
                                <tr>
                                    <th>{t('access.colRole')}</th>
                                    <th>{t('access.colPermissions')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr>
                                    <td>
                                        <strong>viewer</strong> ({t('role.viewer')})
                                    </td>
                                    <td className="mono">{t('access.roleViewerPerm')}</td>
                                </tr>
                                <tr>
                                    <td>
                                        <strong>librarian</strong> ({t('role.librarian')})
                                    </td>
                                    <td className="mono">{t('access.roleLibrarianPerm')}</td>
                                </tr>
                                <tr>
                                    <td>
                                        <strong>admin</strong> ({t('role.admin')})
                                    </td>
                                    <td className="mono">{t('access.roleAdminPerm')}</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            ) : null}

            <div className="card">
                <div className="card-header">
                    <h3 className="card-title">
                        <Smartphone size={16} />
                        <span>{t('access.sessionsTitle', { count: sessions.length })}</span>
                    </h3>
                </div>
                <div
                    className="table-wrap"
                    tabIndex={0}
                    role="region"
                    aria-label={t('access.sessionsTitle', { count: sessions.length })}
                >
                    <table data-testid="admin-sessions-table">
                        <thead>
                            <tr>
                                <th>{t('access.colUser')}</th>
                                <th>{t('access.colDevice')}</th>
                                <th>{t('access.colScope')}</th>
                                <th>{t('access.colLibraries')}</th>
                                <th>{t('access.colLastSeen')}</th>
                                <th>{t('access.colActions')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {sessions.length === 0 ? (
                                <tr>
                                    <td colSpan={6} className="empty-state">
                                        {t('access.sessionsEmpty')}
                                    </td>
                                </tr>
                            ) : (
                                sessions.map(s => (
                                    <tr key={s.id} data-testid={`admin-session-${s.id}`}>
                                        <td>
                                            <div style={{ fontWeight: 600 }}>
                                                {s.user_name || s.user_id}
                                            </div>
                                            <div className="mono" style={{ color: 'var(--text-muted)' }}>
                                                {s.user_email || s.id}
                                            </div>
                                        </td>
                                        <td>
                                            <div>{s.device_name}</div>
                                            <div className="mono" style={{ color: 'var(--text-muted)' }}>
                                                {s.platform}
                                            </div>
                                        </td>
                                        <td>
                                            <span
                                                data-testid={`admin-session-scope-${s.id}`}
                                                className={`badge ${
                                                    s.scope === 'catalog'
                                                        ? 'badge-public'
                                                        : 'badge-private'
                                                }`}
                                            >
                                                {formatScopeBadge(s.scope)}
                                            </span>
                                        </td>
                                        <td>
                                            {s.scope === 'sync'
                                                ? '—'
                                                : !s.library_ids || s.library_ids.length === 0
                                                  ? t('access.allAuthorizedLibs')
                                                  : s.library_ids
                                                        .map(id => libraryById.get(id)?.name || id)
                                                        .join(', ')}
                                        </td>
                                        <td>{new Date(s.last_seen_at).toLocaleString(locale)}</td>
                                        <td>
                                            <button
                                                type="button"
                                                disabled={busy}
                                                onClick={() => void onRevokeSession(s.id)}
                                                data-testid={`admin-revoke-session-${s.id}`}
                                                className="btn btn-danger btn-sm"
                                            >
                                                {t('common.revoke')}
                                            </button>
                                        </td>
                                    </tr>
                                ))
                            )}
                        </tbody>
                    </table>
                </div>
            </div>
        </>
    );
}

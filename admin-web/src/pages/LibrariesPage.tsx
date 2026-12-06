import { useState, type FormEvent } from 'react';
import {
    BookOpen,
    Globe,
    Lock,
    Plus,
    RefreshCw,
    Sliders,
    Trash2,
    Upload,
    UserPlus,
    Users,
} from 'lucide-react';
import type {
    AdminLibraryRow,
    AdminUserInfo,
    LibraryGrantInfo,
    LibraryGrantRole,
    StorageBackendRow,
} from '../api.ts';
import { Drawer } from '../components/Drawer.tsx';
import { useI18n } from '../i18n.tsx';
import { formatBytes } from '../utils/format.ts';

interface LibrariesPageProps {
    libraries: AdminLibraryRow[];
    users: AdminUserInfo[];
    storagePools: StorageBackendRow[];
    canAdminAll: boolean;
    busy: boolean;
    defaultMaxBooks: number;
    defaultMaxBytes: number;
    selectedGrantLibId: string;
    grants: LibraryGrantInfo[];
    formatRoleLabel: (role: string) => string;
    formatVisibilityLabel: (vis: string) => string;
    formatGrantRoleBadge: (role: LibraryGrantRole) => string;
    formatPoolName: (id?: string | null) => string;
    onRefresh: () => void;
    onOpenCatalogForLibrary: (libraryId: string) => void;
    onCreateLibrary: (payload: {
        name: string;
        description: string;
        visibility: 'public' | 'private';
        allow_client_upload: boolean;
        max_books: number;
        max_bytes: number;
        storage_backend_id?: string;
    }) => Promise<boolean>;
    onToggleVisibility: (lib: AdminLibraryRow) => Promise<void>;
    onToggleClientUpload: (lib: AdminLibraryRow) => Promise<void>;
    onChangeStoragePool: (lib: AdminLibraryRow, backendId: string) => Promise<void>;
    onSaveQuota: (libId: string, maxBooks: number, maxMb: number) => Promise<boolean>;
    onDeleteLibrary: (lib: AdminLibraryRow) => Promise<void>;
    onSelectGrantLib: (libId: string) => void;
    onAddGrant: (payload: {
        user_id?: string;
        email?: string;
        role: LibraryGrantRole;
    }) => Promise<boolean>;
    onRevokeGrant: (grant: LibraryGrantInfo) => Promise<void>;
}

export function LibrariesPage({
    libraries,
    users,
    storagePools,
    canAdminAll,
    busy,
    defaultMaxBooks,
    defaultMaxBytes,
    selectedGrantLibId,
    grants,
    formatRoleLabel,
    formatVisibilityLabel,
    formatGrantRoleBadge,
    formatPoolName,
    onRefresh,
    onOpenCatalogForLibrary,
    onCreateLibrary,
    onToggleVisibility,
    onToggleClientUpload,
    onChangeStoragePool,
    onSaveQuota,
    onDeleteLibrary,
    onSelectGrantLib,
    onAddGrant,
    onRevokeGrant,
}: LibrariesPageProps) {
    const { t } = useI18n();

    const [createOpen, setCreateOpen] = useState(false);
    const [newName, setNewName] = useState('');
    const [newDesc, setNewDesc] = useState('');
    const [newVis, setNewVis] = useState<'public' | 'private'>('private');
    const [newAllowUpload, setNewAllowUpload] = useState(false);
    const [newMaxBooks, setNewMaxBooks] = useState(String(defaultMaxBooks));
    const [newMaxMb, setNewMaxMb] = useState(String(Math.round(defaultMaxBytes / (1024 * 1024))));
    const [newPool, setNewPool] = useState('');

    const [quotaLib, setQuotaLib] = useState<AdminLibraryRow | null>(null);
    const [quotaBooksDraft, setQuotaBooksDraft] = useState('100');
    const [quotaMbDraft, setQuotaMbDraft] = useState('200');

    const [grantUserId, setGrantUserId] = useState('');
    const [grantEmail, setGrantEmail] = useState('');
    const [grantRole, setGrantRole] = useState<LibraryGrantRole>('reader');

    const activeGrantLib = libraries.find(l => l.id === selectedGrantLibId) || null;

    const openCreateDrawer = () => {
        setNewMaxBooks(String(defaultMaxBooks));
        setNewMaxMb(String(Math.round(defaultMaxBytes / (1024 * 1024))));
        setCreateOpen(true);
    };

    const submitCreate = async (e: FormEvent) => {
        e.preventDefault();
        if (!newName.trim()) return;
        const maxBooks = Math.max(0, Math.floor(Number(newMaxBooks) || 0));
        const maxMb = Math.max(0, Math.floor(Number(newMaxMb) || 0));
        const ok = await onCreateLibrary({
            name: newName.trim(),
            description: newDesc.trim(),
            visibility: newVis,
            allow_client_upload: newAllowUpload,
            max_books: maxBooks,
            max_bytes: maxMb * 1024 * 1024,
            storage_backend_id: newPool || undefined,
        });
        if (ok) {
            setNewName('');
            setNewDesc('');
            setNewAllowUpload(false);
            setNewPool('');
            setCreateOpen(false);
        }
    };

    const submitQuota = async (e: FormEvent) => {
        e.preventDefault();
        if (!quotaLib) return;
        const maxBooks = Math.max(0, Math.floor(Number(quotaBooksDraft) || 0));
        const maxMb = Math.max(0, Math.floor(Number(quotaMbDraft) || 0));
        const ok = await onSaveQuota(quotaLib.id, maxBooks, maxMb);
        if (ok) setQuotaLib(null);
    };

    const submitGrant = async (e: FormEvent) => {
        e.preventDefault();
        if (!grantUserId && !grantEmail.trim()) return;
        const ok = await onAddGrant({
            user_id: grantUserId || undefined,
            email: grantEmail.trim() || undefined,
            role: grantRole,
        });
        if (ok) {
            setGrantUserId('');
            setGrantEmail('');
        }
    };

    return (
        <>
            <div className="header-row">
                <div>
                    <h2 className="page-title">{t('libraries.title')}</h2>
                    <p className="page-subtitle">{t('libraries.subtitle')}</p>
                </div>
                <div className="toolbar">
                    <button type="button" onClick={onRefresh} className="btn btn-sm">
                        <RefreshCw size={14} />
                        <span>{t('common.refresh')}</span>
                    </button>
                    {canAdminAll ? (
                        <button
                            type="button"
                            onClick={openCreateDrawer}
                            data-testid="admin-open-create-lib-btn"
                            className="btn btn-primary btn-sm"
                        >
                            <Plus size={14} />
                            <span>{t('libraries.openCreateBtn')}</span>
                        </button>
                    ) : null}
                </div>
            </div>

            <div className="card">
                <div className="card-header">
                    <h3 className="card-title">
                        {t('libraries.listTitle', { count: libraries.length })}
                    </h3>
                </div>
                <div
                    className="table-wrap"
                    tabIndex={0}
                    role="region"
                    aria-label={t('libraries.title')}
                >
                    <table data-testid="admin-libraries-table">
                        <thead>
                            <tr>
                                <th>{t('libraries.colName')}</th>
                                <th>{t('libraries.colVisibility')}</th>
                                {canAdminAll ? <th>{t('libraries.colStoragePool')}</th> : null}
                                <th>{t('libraries.colUploadQuota')}</th>
                                <th>{t('libraries.colGrants')}</th>
                                <th>{t('libraries.colActions')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {libraries.length === 0 ? (
                                <tr>
                                    <td colSpan={canAdminAll ? 6 : 5} className="empty-state">
                                        {t('libraries.empty')}
                                    </td>
                                </tr>
                            ) : (
                                libraries.map(lib => {
                                    const bytePct =
                                        lib.max_bytes > 0
                                            ? Math.min(100, Math.round((lib.used_bytes / lib.max_bytes) * 100))
                                            : 0;
                                    const barTone = bytePct >= 90 ? 'danger' : bytePct >= 75 ? 'warn' : '';
                                    return (
                                        <tr key={lib.id} data-testid={`admin-lib-row-${lib.id}`}>
                                            <td>
                                                <div style={{ fontWeight: 650 }}>{lib.name}</div>
                                                <div className="mono" style={{ color: 'var(--text-muted)' }}>
                                                    {lib.id} · {lib.description || lib.slug}
                                                </div>
                                            </td>
                                            <td>
                                                <span
                                                    data-testid={`admin-lib-vis-${lib.id}`}
                                                    className={`badge ${
                                                        lib.visibility === 'public'
                                                            ? 'badge-public'
                                                            : 'badge-private'
                                                    }`}
                                                >
                                                    {lib.visibility === 'public' ? (
                                                        <Globe size={11} />
                                                    ) : (
                                                        <Lock size={11} />
                                                    )}
                                                    <span>{formatVisibilityLabel(lib.visibility)}</span>
                                                </span>
                                            </td>
                                            {canAdminAll ? (
                                                <td>
                                                    <select
                                                        value={lib.storage_backend_id || ''}
                                                        disabled={busy}
                                                        onChange={e =>
                                                            void onChangeStoragePool(lib, e.target.value)
                                                        }
                                                        data-testid={`admin-lib-pool-${lib.id}`}
                                                        className="select locale-select"
                                                    >
                                                        <option value="">
                                                            {t('libraries.storagePoolInherit')}
                                                        </option>
                                                        {storagePools
                                                            .filter(p => p.enabled)
                                                            .map(p => (
                                                                <option key={p.id} value={p.id}>
                                                                    {formatPoolName(p.id)}
                                                                </option>
                                                            ))}
                                                    </select>
                                                </td>
                                            ) : null}
                                            <td style={{ minWidth: 190 }}>
                                                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                                                    <span
                                                        data-testid={`admin-lib-upload-state-${lib.id}`}
                                                        className={`badge ${
                                                            lib.allow_client_upload ? 'badge-public' : ''
                                                        }`}
                                                        style={{ width: 'fit-content' }}
                                                    >
                                                        <Upload size={11} />
                                                        <span>
                                                            {lib.allow_client_upload
                                                                ? t('libraries.uploadOnBadge')
                                                                : t('libraries.uploadOffBadge')}
                                                        </span>
                                                    </span>
                                                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                                        {t('libraries.quotaSummary', {
                                                            books: lib.book_count,
                                                            maxBooks:
                                                                lib.max_books === 0
                                                                    ? t('common.unlimited')
                                                                    : String(lib.max_books),
                                                            used: formatBytes(lib.used_bytes),
                                                            maxBytes:
                                                                lib.max_bytes === 0
                                                                    ? t('common.unlimited')
                                                                    : formatBytes(lib.max_bytes),
                                                        })}
                                                    </div>
                                                    {lib.max_bytes > 0 ? (
                                                        <div className="progress-track">
                                                            <div
                                                                className={`progress-fill ${barTone}`}
                                                                style={{ width: `${bytePct}%` }}
                                                            />
                                                        </div>
                                                    ) : null}
                                                </div>
                                            </td>
                                            <td>
                                                <span className="badge">{lib.grant_count}</span>
                                            </td>
                                            <td>
                                                <div className="toolbar">
                                                    <button
                                                        type="button"
                                                        onClick={() => onOpenCatalogForLibrary(lib.id)}
                                                        className="btn btn-sm"
                                                    >
                                                        <BookOpen size={13} />
                                                        <span>{t('libraries.actionBooks')}</span>
                                                    </button>
                                                    {canAdminAll ? (
                                                        <>
                                                            <button
                                                                type="button"
                                                                disabled={busy}
                                                                onClick={() => void onToggleVisibility(lib)}
                                                                data-testid={`admin-toggle-lib-vis-${lib.id}`}
                                                                className="btn btn-sm"
                                                            >
                                                                {lib.visibility === 'public'
                                                                    ? t('libraries.actionMakePrivate')
                                                                    : t('libraries.actionMakePublic')}
                                                            </button>
                                                            <button
                                                                type="button"
                                                                disabled={busy}
                                                                onClick={() => void onToggleClientUpload(lib)}
                                                                data-testid={`admin-toggle-lib-upload-${lib.id}`}
                                                                className="btn btn-sm"
                                                            >
                                                                {lib.allow_client_upload
                                                                    ? t('libraries.actionDisableUpload')
                                                                    : t('libraries.actionEnableUpload')}
                                                            </button>
                                                            <button
                                                                type="button"
                                                                onClick={() => {
                                                                    setQuotaLib(lib);
                                                                    setQuotaBooksDraft(String(lib.max_books));
                                                                    setQuotaMbDraft(
                                                                        String(
                                                                            Math.round(
                                                                                lib.max_bytes / (1024 * 1024),
                                                                            ),
                                                                        ),
                                                                    );
                                                                }}
                                                                data-testid={`admin-edit-lib-quota-${lib.id}`}
                                                                className="btn btn-sm"
                                                            >
                                                                <Sliders size={13} />
                                                                <span>{t('libraries.actionQuota')}</span>
                                                            </button>
                                                            <button
                                                                type="button"
                                                                onClick={() => onSelectGrantLib(lib.id)}
                                                                data-testid={`admin-manage-grants-${lib.id}`}
                                                                className={`btn btn-sm ${
                                                                    selectedGrantLibId === lib.id
                                                                        ? 'btn-primary'
                                                                        : ''
                                                                }`}
                                                            >
                                                                <Users size={13} />
                                                                <span>
                                                                    {t('libraries.actionGrants', {
                                                                        count: lib.grant_count,
                                                                    })}
                                                                </span>
                                                            </button>
                                                            <button
                                                                type="button"
                                                                disabled={busy}
                                                                onClick={() => void onDeleteLibrary(lib)}
                                                                data-testid={`admin-delete-lib-${lib.id}`}
                                                                className="btn btn-danger btn-sm"
                                                                aria-label={t('common.delete')}
                                                            >
                                                                <Trash2 size={13} />
                                                            </button>
                                                        </>
                                                    ) : null}
                                                </div>
                                            </td>
                                        </tr>
                                    );
                                })
                            )}
                        </tbody>
                    </table>
                </div>
            </div>

            {/* Slide-Over Drawer: Create Library */}
            <Drawer
                open={createOpen}
                title={t('libraries.createTitle')}
                subtitle={t('libraries.quotaHint')}
                closeLabel={t('common.close')}
                testId="admin-create-library-drawer"
                onClose={() => setCreateOpen(false)}
            >
                <form
                    id="create-library-form"
                    style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
                    onSubmit={e => void submitCreate(e)}
                    data-testid="admin-create-library-form"
                >
                    <label className="field-label">
                        <span>{t('libraries.colName')}</span>
                        <input
                            type="text"
                            required
                            autoFocus
                            placeholder={t('libraries.namePlaceholder')}
                            value={newName}
                            onChange={e => setNewName(e.target.value)}
                            data-testid="admin-new-lib-name"
                            className="input"
                        />
                    </label>
                    <label className="field-label">
                        <span>{t('libraries.descPlaceholder')}</span>
                        <input
                            type="text"
                            placeholder={t('libraries.descPlaceholder')}
                            value={newDesc}
                            onChange={e => setNewDesc(e.target.value)}
                            data-testid="admin-new-lib-desc"
                            className="input"
                        />
                    </label>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('libraries.colVisibility')}</span>
                            <select
                                value={newVis}
                                onChange={e => setNewVis(e.target.value as 'public' | 'private')}
                                data-testid="admin-new-lib-vis"
                                className="select"
                            >
                                <option value="public">{t('libraries.visPublicOption')}</option>
                                <option value="private">{t('libraries.visPrivateOption')}</option>
                            </select>
                        </label>
                        {storagePools.length > 0 ? (
                            <label className="field-label">
                                <span>{t('libraries.colStoragePool')}</span>
                                <select
                                    value={newPool}
                                    onChange={e => setNewPool(e.target.value)}
                                    data-testid="admin-new-lib-pool"
                                    className="select"
                                >
                                    <option value="">{t('libraries.storagePoolInherit')}</option>
                                    {storagePools
                                        .filter(p => p.enabled)
                                        .map(p => (
                                            <option key={p.id} value={p.id}>
                                                {formatPoolName(p.id)}
                                            </option>
                                        ))}
                                </select>
                            </label>
                        ) : null}
                    </div>
                    <div className="form-grid">
                        <label className="field-label">
                            <span>{t('libraries.quotaBooksLabel')}</span>
                            <input
                                type="number"
                                min={0}
                                value={newMaxBooks}
                                onChange={e => setNewMaxBooks(e.target.value)}
                                data-testid="admin-new-lib-max-books"
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('libraries.quotaMbLabel')}</span>
                            <input
                                type="number"
                                min={0}
                                value={newMaxMb}
                                onChange={e => setNewMaxMb(e.target.value)}
                                data-testid="admin-new-lib-max-mb"
                                className="input"
                            />
                        </label>
                    </div>
                    <label className="checkbox-row">
                        <input
                            type="checkbox"
                            checked={newAllowUpload}
                            onChange={e => setNewAllowUpload(e.target.checked)}
                            data-testid="admin-new-lib-allow-upload"
                        />
                        <span>{t('libraries.allowUploadLabel')}</span>
                    </label>
                    <div className="toolbar" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                        <button
                            type="button"
                            className="btn"
                            onClick={() => setCreateOpen(false)}
                        >
                            {t('common.cancel')}
                        </button>
                        <button
                            type="submit"
                            disabled={busy || !newName.trim()}
                            data-testid="admin-create-lib-btn"
                            className="btn btn-primary"
                        >
                            <Plus size={15} />
                            <span>{t('libraries.createBtn')}</span>
                        </button>
                    </div>
                </form>
            </Drawer>

            {/* Slide-Over Drawer: Edit Library Quota */}
            <Drawer
                open={Boolean(quotaLib)}
                title={t('libraries.editQuotaTitle', { name: quotaLib?.name || '' })}
                subtitle={t('libraries.quotaHint')}
                closeLabel={t('common.close')}
                onClose={() => setQuotaLib(null)}
            >
                <form
                    style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
                    onSubmit={e => void submitQuota(e)}
                >
                    <label className="field-label">
                        <span>{t('libraries.quotaBooksLabel')}</span>
                        <input
                            type="number"
                            min={0}
                            autoFocus
                            value={quotaBooksDraft}
                            onChange={e => setQuotaBooksDraft(e.target.value)}
                            className="input"
                        />
                    </label>
                    <label className="field-label">
                        <span>{t('libraries.quotaMbLabel')}</span>
                        <input
                            type="number"
                            min={0}
                            value={quotaMbDraft}
                            onChange={e => setQuotaMbDraft(e.target.value)}
                            className="input"
                        />
                    </label>
                    <div className="toolbar" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                        <button type="button" className="btn" onClick={() => setQuotaLib(null)}>
                            {t('common.cancel')}
                        </button>
                        <button type="submit" disabled={busy} className="btn btn-primary">
                            {t('common.save')}
                        </button>
                    </div>
                </form>
            </Drawer>

            {/* Slide-Over Drawer: Per-Library Access Grants */}
            <Drawer
                open={Boolean(selectedGrantLibId && canAdminAll)}
                title={t('grants.title', { name: activeGrantLib?.name || selectedGrantLibId })}
                subtitle={t('grants.hint')}
                closeLabel={t('common.close')}
                testId="admin-grants-panel"
                onClose={() => onSelectGrantLib('')}
            >
                <form
                    style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
                    onSubmit={e => void submitGrant(e)}
                >
                    <select
                        value={grantUserId}
                        onChange={e => {
                            setGrantUserId(e.target.value);
                            if (e.target.value) setGrantEmail('');
                        }}
                        data-testid="admin-grant-user-select"
                        className="select"
                    >
                        <option value="">{t('grants.selectUserPlaceholder')}</option>
                        {users.map(u => (
                            <option key={u.id} value={u.id}>
                                {u.name || u.id} {u.email ? `(${u.email})` : ''} [
                                {formatRoleLabel(u.role)}]
                            </option>
                        ))}
                    </select>
                    <input
                        type="email"
                        placeholder={t('grants.emailPlaceholder')}
                        value={grantEmail}
                        onChange={e => {
                            setGrantEmail(e.target.value);
                            if (e.target.value) setGrantUserId('');
                        }}
                        data-testid="admin-grant-email-input"
                        className="input"
                    />
                    <div className="toolbar">
                        <select
                            value={grantRole}
                            onChange={e => setGrantRole(e.target.value as LibraryGrantRole)}
                            data-testid="admin-grant-role-select"
                            className="select"
                            style={{ flex: 1 }}
                        >
                            <option value="reader">{t('grants.roleReaderOption')}</option>
                            <option value="contributor">{t('grants.roleContributorOption')}</option>
                            <option value="manager">{t('grants.roleManagerOption')}</option>
                        </select>
                        <button
                            type="submit"
                            disabled={busy || (!grantUserId && !grantEmail.trim())}
                            data-testid="admin-grant-submit"
                            className="btn btn-primary"
                        >
                            <UserPlus size={14} />
                            <span>{t('grants.submitBtn')}</span>
                        </button>
                    </div>
                </form>

                <div className="table-wrap" tabIndex={0} role="region" aria-label={t('grants.colUser')}>
                    <table data-testid="admin-grants-table">
                        <thead>
                            <tr>
                                <th>{t('grants.colUser')}</th>
                                <th>{t('grants.colRole')}</th>
                                <th>{t('grants.colStatus')}</th>
                                <th>{t('grants.colActions')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {grants.length === 0 ? (
                                <tr>
                                    <td colSpan={4} className="empty-state">
                                        {t('grants.empty')}
                                    </td>
                                </tr>
                            ) : (
                                grants.map(g => (
                                    <tr key={`${g.library_id}-${g.user_id || g.email}`}>
                                        <td>
                                            <div style={{ fontWeight: 600 }}>{g.name || g.email}</div>
                                            <div className="mono" style={{ color: 'var(--text-muted)' }}>
                                                {g.email || g.user_id}
                                            </div>
                                        </td>
                                        <td>
                                            <span
                                                className={`badge ${
                                                    g.role === 'manager'
                                                        ? 'badge-public'
                                                        : g.role === 'contributor'
                                                          ? 'badge-private'
                                                          : ''
                                                }`}
                                            >
                                                {formatGrantRoleBadge(g.role)}
                                            </span>
                                        </td>
                                        <td>
                                            {g.is_pending_email
                                                ? t('grants.statusPending')
                                                : t('grants.statusActive')}
                                        </td>
                                        <td>
                                            <button
                                                type="button"
                                                disabled={busy}
                                                onClick={() => void onRevokeGrant(g)}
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
            </Drawer>
        </>
    );
}

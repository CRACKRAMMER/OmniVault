import { useRef, useState, type DragEvent, type FormEvent } from 'react';
import {
    FolderSync,
    Pencil,
    RefreshCw,
    Search,
    Sparkles,
    Trash2,
    Upload,
    UploadCloud,
} from 'lucide-react';
import type { AdminBookRow, AdminLibraryRow } from '../api.ts';
import { BookCoverThumb } from '../components/BookCoverThumb.tsx';
import { Drawer } from '../components/Drawer.tsx';
import { useI18n } from '../i18n.tsx';
import { formatBytes, toggleIdInList } from '../utils/format.ts';

interface CatalogPageProps {
    books: AdminBookRow[];
    libraries: AdminLibraryRow[];
    libraryById: Map<string, AdminLibraryRow>;
    canCatalog: boolean;
    canScan: boolean;
    canAdminAll: boolean;
    busy: boolean;
    searchQ: string;
    visFilter: 'all' | 'public' | 'private';
    libFilter: string;
    uploadLibIds: string[];
    setSearchQ: (v: string) => void;
    setVisFilter: (v: 'all' | 'public' | 'private') => void;
    setLibFilter: (v: string) => void;
    setUploadLibIds: (updater: (prev: string[]) => string[]) => void;
    formatVisibilityLabel: (vis: string) => string;
    formatPoolName: (id?: string | null) => string;
    onSearch: (q: string, vis: 'all' | 'public' | 'private', lid: string) => void;
    onScan: (deep: boolean) => Promise<void>;
    onUploadFiles: (files: File[]) => Promise<boolean>;
    onSaveBookDetails: (
        book: AdminBookRow,
        title: string,
        author: string,
        libraryIds: string[],
    ) => Promise<boolean>;
    onReextract: (book: AdminBookRow) => Promise<void>;
    onSoftDelete: (book: AdminBookRow) => Promise<void>;
}

export function CatalogPage({
    books,
    libraries,
    libraryById,
    canCatalog,
    canScan,
    canAdminAll,
    busy,
    searchQ,
    visFilter,
    libFilter,
    uploadLibIds,
    setSearchQ,
    setVisFilter,
    setLibFilter,
    setUploadLibIds,
    formatVisibilityLabel,
    formatPoolName,
    onSearch,
    onScan,
    onUploadFiles,
    onSaveBookDetails,
    onReextract,
    onSoftDelete,
}: CatalogPageProps) {
    const { t } = useI18n();
    const fileInputRef = useRef<HTMLInputElement | null>(null);

    const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
    const [dragging, setDragging] = useState(false);

    const [editingBook, setEditingBook] = useState<AdminBookRow | null>(null);
    const [titleDraft, setTitleDraft] = useState('');
    const [authorDraft, setAuthorDraft] = useState('');
    const [libsDraft, setLibsDraft] = useState<string[]>([]);

    const openEditDrawer = (row: AdminBookRow) => {
        setEditingBook(row);
        setTitleDraft(row.title);
        setAuthorDraft(row.author || '');
        setLibsDraft([...(row.library_ids || [])]);
    };

    const handleDrop = (e: DragEvent<HTMLDivElement>) => {
        e.preventDefault();
        setDragging(false);
        const dropped = Array.from(e.dataTransfer.files || []).filter(f =>
            /\.(txt|md|markdown|epub|pdf)$/i.test(f.name),
        );
        if (dropped.length > 0) {
            setSelectedFiles(dropped);
        }
    };

    const submitUpload = async (e: FormEvent) => {
        e.preventDefault();
        if (selectedFiles.length === 0) return;
        const ok = await onUploadFiles(selectedFiles);
        if (ok) {
            setSelectedFiles([]);
            if (fileInputRef.current) fileInputRef.current.value = '';
        }
    };

    const submitEditDetails = async (e: FormEvent) => {
        e.preventDefault();
        if (!editingBook) return;
        const ok = await onSaveBookDetails(editingBook, titleDraft, authorDraft, libsDraft);
        if (ok) setEditingBook(null);
    };

    return (
        <>
            <div className="header-row">
                <div>
                    <h2 className="page-title">{t('catalog.title')}</h2>
                    <p className="page-subtitle">{t('catalog.subtitle')}</p>
                </div>
                {canScan ? (
                    <div className="toolbar">
                        <button
                            type="button"
                            disabled={busy}
                            onClick={() => void onScan(false)}
                            data-testid="admin-scan-btn"
                            className="btn btn-primary btn-sm"
                        >
                            <FolderSync size={14} />
                            <span>{t('catalog.scanBtn')}</span>
                        </button>
                        <button
                            type="button"
                            disabled={busy}
                            onClick={() => void onScan(true)}
                            data-testid="admin-deep-scan-btn"
                            className="btn btn-sm"
                        >
                            <RefreshCw size={14} />
                            <span>{t('catalog.deepScanBtn')}</span>
                        </button>
                    </div>
                ) : null}
            </div>

            {canCatalog ? (
                <>
                    <div className="card">
                        <form
                            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
                            onSubmit={e => void submitUpload(e)}
                            data-testid="admin-upload-form"
                        >
                            <div
                                className={`dropzone ${dragging ? 'dragging' : ''}`}
                                role="button"
                                tabIndex={0}
                                onDragOver={e => {
                                    e.preventDefault();
                                    setDragging(true);
                                }}
                                onDragLeave={() => setDragging(false)}
                                onDrop={handleDrop}
                                onClick={() => fileInputRef.current?.click()}
                                onKeyDown={e => {
                                    if (e.key === 'Enter' || e.key === ' ') {
                                        e.preventDefault();
                                        fileInputRef.current?.click();
                                    }
                                }}
                            >
                                <UploadCloud size={24} style={{ color: 'var(--accent)' }} />
                                <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                                    {t('catalog.dropzoneTitle')}
                                </div>
                                <div className="brand-sub">{t('catalog.dropzoneSub')}</div>
                                <input
                                    ref={fileInputRef}
                                    type="file"
                                    multiple
                                    accept=".txt,.md,.epub,.pdf"
                                    onChange={e =>
                                        setSelectedFiles(Array.from(e.target.files || []))
                                    }
                                    onClick={e => e.stopPropagation()}
                                    data-testid="admin-upload-input"
                                    style={{ position: 'absolute', opacity: 0, pointerEvents: 'none', width: 1, height: 1 }}
                                />
                            </div>

                            {selectedFiles.length > 0 ? (
                                <div className="toolbar" style={{ justifyContent: 'space-between' }}>
                                    <span className="mono" style={{ color: 'var(--accent)' }}>
                                        {t('catalog.selectedFilesCount', {
                                            count: selectedFiles.length,
                                            names: selectedFiles.map(f => f.name).join(', '),
                                        })}
                                    </span>
                                    <button
                                        type="button"
                                        className="btn btn-ghost btn-sm"
                                        onClick={() => {
                                            setSelectedFiles([]);
                                            if (fileInputRef.current) fileInputRef.current.value = '';
                                        }}
                                    >
                                        {t('catalog.clearSelection')}
                                    </button>
                                </div>
                            ) : null}

                            <div className="toolbar" style={{ justifyContent: 'space-between' }}>
                                <div className="toolbar" style={{ gap: 10 }}>
                                    <span className="brand-sub">
                                        {t('catalog.targetLibrariesLabel')}
                                    </span>
                                    {libraries.map(lib => (
                                        <label key={lib.id} className="checkbox-row">
                                            <input
                                                type="checkbox"
                                                checked={uploadLibIds.includes(lib.id)}
                                                onChange={() =>
                                                    setUploadLibIds(prev =>
                                                        toggleIdInList(prev, lib.id),
                                                    )
                                                }
                                            />
                                            <span>
                                                {lib.name} ({formatVisibilityLabel(lib.visibility)})
                                            </span>
                                        </label>
                                    ))}
                                </div>

                                <button
                                    type="submit"
                                    disabled={
                                        busy || selectedFiles.length === 0 || uploadLibIds.length === 0
                                    }
                                    data-testid="admin-upload-btn"
                                    className="btn btn-primary btn-sm"
                                >
                                    <Upload size={14} />
                                    <span>{t('catalog.uploadBtn')}</span>
                                </button>
                            </div>
                        </form>
                    </div>

                    <div className="card">
                        <form
                            className="toolbar"
                            onSubmit={e => {
                                e.preventDefault();
                                onSearch(searchQ, visFilter, libFilter);
                            }}
                        >
                            <div style={{ position: 'relative', flex: '1 1 220px', display: 'flex' }}>
                                <Search
                                    size={15}
                                    style={{
                                        position: 'absolute',
                                        left: 11,
                                        top: '50%',
                                        transform: 'translateY(-50%)',
                                        color: 'var(--text-muted)',
                                        pointerEvents: 'none',
                                    }}
                                />
                                <input
                                    type="search"
                                    placeholder={t('catalog.searchPlaceholder')}
                                    value={searchQ}
                                    onChange={e => setSearchQ(e.target.value)}
                                    data-testid="admin-catalog-search"
                                    className="input"
                                    style={{ width: '100%', paddingLeft: 34 }}
                                />
                            </div>
                            <select
                                value={libFilter}
                                onChange={e => {
                                    const next = e.target.value;
                                    setLibFilter(next);
                                    onSearch(searchQ, visFilter, next);
                                }}
                                data-testid="admin-catalog-lib-filter"
                                className="select"
                            >
                                <option value="all">{t('catalog.allLibraries')}</option>
                                {canAdminAll ? (
                                    <option value="unassigned">{t('catalog.unassignedOnly')}</option>
                                ) : null}
                                {libraries.map(lib => (
                                    <option key={lib.id} value={lib.id}>
                                        {lib.name} ({formatVisibilityLabel(lib.visibility)})
                                    </option>
                                ))}
                            </select>
                            <select
                                value={visFilter}
                                onChange={e => {
                                    const next = e.target.value as 'all' | 'public' | 'private';
                                    setVisFilter(next);
                                    onSearch(searchQ, next, libFilter);
                                }}
                                data-testid="admin-catalog-vis-filter"
                                className="select"
                            >
                                <option value="all">{t('catalog.allVisibility')}</option>
                                <option value="public">{t('libraries.visPublicBadge')}</option>
                                <option value="private">{t('libraries.visPrivateBadge')}</option>
                            </select>
                            <button type="submit" className="btn btn-sm">
                                {t('common.filter')}
                            </button>
                        </form>

                        <div
                            className="table-wrap"
                            tabIndex={0}
                            role="region"
                            aria-label={t('catalog.title')}
                        >
                            <table data-testid="admin-catalog-table">
                                <thead>
                                    <tr>
                                        <th>{t('catalog.colTitle')}</th>
                                        <th>{t('catalog.colFormat')}</th>
                                        <th>{t('catalog.colLibraries')}</th>
                                        <th>{t('catalog.colStoragePool')}</th>
                                        <th>{t('catalog.colSize')}</th>
                                        <th>{t('catalog.colActions')}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {books.length === 0 ? (
                                        <tr>
                                            <td colSpan={6} className="empty-state">
                                                {t('catalog.empty')}
                                            </td>
                                        </tr>
                                    ) : (
                                        books.map(row => (
                                            <tr key={row.id} data-testid={`admin-book-${row.id}`}>
                                                <td>
                                                    <div className="book-cell">
                                                        <BookCoverThumb
                                                            bookId={row.id}
                                                            title={row.title}
                                                            format={row.format}
                                                            hasCover={row.has_cover}
                                                        />
                                                        <div style={{ minWidth: 0 }}>
                                                            <div
                                                                style={{
                                                                    fontWeight: 650,
                                                                    lineHeight: 1.35,
                                                                }}
                                                            >
                                                                {row.title}
                                                            </div>
                                                            <div
                                                                className="mono"
                                                                style={{
                                                                    color: 'var(--text-muted)',
                                                                    fontSize: 11.5,
                                                                }}
                                                            >
                                                                {row.author ? `${row.author} · ` : ''}
                                                                {row.filename}
                                                            </div>
                                                        </div>
                                                    </div>
                                                </td>
                                                <td>
                                                    <span className="badge mono">
                                                        {row.format.toUpperCase()}
                                                    </span>
                                                </td>
                                                <td>
                                                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                                                        {(row.library_ids || []).length === 0 ? (
                                                            <span className="badge">
                                                                {t('catalog.unassignedBadge')}
                                                            </span>
                                                        ) : (
                                                            row.library_ids.map(lid => {
                                                                const info = libraryById.get(lid);
                                                                return (
                                                                    <span
                                                                        key={lid}
                                                                        className={`badge ${
                                                                            info?.visibility ===
                                                                            'public'
                                                                                ? 'badge-public'
                                                                                : 'badge-private'
                                                                        }`}
                                                                    >
                                                                        {info ? info.name : lid}
                                                                    </span>
                                                                );
                                                            })
                                                        )}
                                                    </div>
                                                </td>
                                                <td>
                                                    <span
                                                        className={`badge ${
                                                            row.storage_backend_id &&
                                                            row.storage_backend_id !== 'local'
                                                                ? 'badge-info'
                                                                : ''
                                                        }`}
                                                    >
                                                        {formatPoolName(row.storage_backend_id)}
                                                    </span>
                                                </td>
                                                <td className="mono">{formatBytes(row.size)}</td>
                                                <td>
                                                    <div className="toolbar">
                                                        <button
                                                            type="button"
                                                            disabled={busy}
                                                            onClick={() => openEditDrawer(row)}
                                                            data-testid={`admin-edit-libs-${row.id}`}
                                                            className="btn btn-sm"
                                                        >
                                                            <Pencil size={13} />
                                                            <span>{t('catalog.actionEditMeta')}</span>
                                                        </button>
                                                        {canScan ? (
                                                            <button
                                                                type="button"
                                                                disabled={busy}
                                                                onClick={() => void onReextract(row)}
                                                                data-testid={`admin-reextract-${row.id}`}
                                                                className="btn btn-sm"
                                                                title={t('catalog.actionReextract')}
                                                            >
                                                                <Sparkles size={13} />
                                                                <span>{t('catalog.actionReextract')}</span>
                                                            </button>
                                                        ) : null}
                                                        <button
                                                            type="button"
                                                            disabled={busy}
                                                            onClick={() => void onSoftDelete(row)}
                                                            data-testid={`admin-delete-${row.id}`}
                                                            className="btn btn-danger btn-sm"
                                                            aria-label={t('catalog.actionTrash')}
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
                </>
            ) : null}

            {/* Slide-Over Drawer: Edit Book Metadata & Library Memberships */}
            <Drawer
                open={Boolean(editingBook)}
                title={t('catalog.editMetaTitle')}
                subtitle={editingBook?.filename}
                closeLabel={t('common.close')}
                testId="admin-edit-book-drawer"
                onClose={() => setEditingBook(null)}
            >
                {editingBook ? (
                    <form
                        style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
                        onSubmit={e => void submitEditDetails(e)}
                    >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                            <BookCoverThumb
                                bookId={editingBook.id}
                                title={editingBook.title}
                                format={editingBook.format}
                                hasCover={editingBook.has_cover}
                            />
                            <div className="mono" style={{ color: 'var(--text-muted)' }}>
                                <div>{editingBook.format.toUpperCase()} · {formatBytes(editingBook.size)}</div>
                                <div>{formatPoolName(editingBook.storage_backend_id)}</div>
                            </div>
                        </div>

                        <label className="field-label">
                            <span>{t('catalog.fieldTitle')}</span>
                            <input
                                type="text"
                                required
                                autoFocus
                                value={titleDraft}
                                onChange={e => setTitleDraft(e.target.value)}
                                className="input"
                            />
                        </label>
                        <label className="field-label">
                            <span>{t('catalog.fieldAuthor')}</span>
                            <input
                                type="text"
                                value={authorDraft}
                                onChange={e => setAuthorDraft(e.target.value)}
                                className="input"
                            />
                        </label>

                        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                            <div className="field-label">{t('catalog.colLibraries')}</div>
                            {libraries.map(lib => (
                                <label key={lib.id} className="checkbox-row">
                                    <input
                                        type="checkbox"
                                        checked={libsDraft.includes(lib.id)}
                                        onChange={() =>
                                            setLibsDraft(prev => toggleIdInList(prev, lib.id))
                                        }
                                    />
                                    <span>
                                        {lib.name} ({formatVisibilityLabel(lib.visibility)})
                                    </span>
                                </label>
                            ))}
                        </div>

                        <div className="toolbar" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                            <button
                                type="button"
                                className="btn"
                                onClick={() => setEditingBook(null)}
                            >
                                {t('common.cancel')}
                            </button>
                            <button
                                type="submit"
                                disabled={busy || !titleDraft.trim()}
                                data-testid={`admin-save-libs-${editingBook.id}`}
                                className="btn btn-primary"
                            >
                                {t('common.save')}
                            </button>
                        </div>
                    </form>
                ) : null}
            </Drawer>
        </>
    );
}

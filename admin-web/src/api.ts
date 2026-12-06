// In-memory-only bearer fallback strictly for Citadel PATs (`cit_pat_*` / `cit_at_*`).
// Solo/Split Admin passwords authenticate via `POST /admin/api/login` HttpOnly SameSite=Strict cookie
// so the admin secret is never stored in Web Storage.
let ephemeralCitadelBearer = '';

// Always build API URLs strictly from Vite's BASE_URL (`/admin/` or `/library/`).
// Never use `./api/...` or root `/api/...` so deep SPA subpaths never 404.
const BASE_URL = import.meta.env.BASE_URL.endsWith('/')
    ? import.meta.env.BASE_URL
    : `${import.meta.env.BASE_URL}/`;

export function adminApiUrl(path: string): string {
    return `${BASE_URL}api/${path.replace(/^\/+/, '')}`;
}

export function setEphemeralBearer(token: string): void {
    ephemeralCitadelBearer = token.trim();
}

export function getEphemeralBearer(): string {
    return ephemeralCitadelBearer;
}

export function adminBookCoverUrl(id: string): string {
    return adminApiUrl(`books/${encodeURIComponent(id)}/cover`);
}

export class AdminApiError extends Error {
    readonly status: number;
    readonly code: string;

    constructor(status: number, message: string, code = 'admin_error') {
        super(message);
        this.status = status;
        this.code = code;
    }
}

export interface AdminOverview {
    version: string;
    principal: {
        id: string;
        email: string;
        name: string;
        role: string;
        permissions: string[];
        auth_mode: string;
    };
    stats: {
        public_books: number;
        private_books: number;
        trash_books: number;
        libraries_total?: number;
        public_libraries?: number;
        private_libraries?: number;
        blob_count: number;
        logical_bytes: number;
        physical_bytes: number;
        users: number;
        active_sessions: number;
        public_catalog_seq: number;
        storage_pools_total?: number;
    };
    config: {
        server_name?: string;
        ftp_enabled: boolean;
        backup_retention: number;
        default_library_max_books?: number;
        default_library_max_bytes?: number;
        storage?: {
            default_backend_id: string;
            default_backend_name: string;
            default_backend_kind: string;
            backup_target_id?: string | null;
            backup_target_name?: string | null;
        };
        auth_modes?: {
            public_catalog: boolean;
            private_catalog: boolean;
            sync_enabled: boolean;
            admin_isolated: boolean;
            legacy_fallback: boolean;
        };
        citadel: {
            enabled: boolean;
            public_url?: string;
            app_id?: string;
            apps_url?: string;
            users_url?: string;
            security_url?: string;
        };
    };
}

export interface EffectiveSettings {
    server_name: string;
    public_catalog: boolean;
    backup_retention: number;
    default_library_max_books: number;
    default_library_max_bytes: number;
}

export interface AdminSettingsPayload {
    effective: EffectiveSettings;
    env_defaults: EffectiveSettings;
    overridden_keys: string[];
    runtime: {
        version: string;
        ftp_enabled: boolean;
        secure_cookies: boolean;
        trust_proxy_headers: boolean;
    };
    citadel: {
        enabled: boolean;
        brand_name?: string;
        app_id?: string;
        public_url?: string;
        admin_path?: string;
        apps_url?: string;
        users_url?: string;
        security_url?: string;
        oauth_redirect_uris?: string[];
        managed_policies: string[];
    };
}

export type LibraryGrantRole = 'reader' | 'contributor' | 'manager';

export interface AdminLibraryRow {
    id: string;
    slug: string;
    name: string;
    description: string;
    visibility: 'public' | 'private';
    sort_order: number;
    book_count: number;
    grant_count: number;
    can_manage: boolean;
    allow_client_upload: boolean;
    can_upload: boolean;
    max_books: number;
    max_bytes: number;
    used_bytes: number;
    storage_backend_id?: string;
    created_at: number;
    updated_at: number;
}

export interface LibraryGrantInfo {
    library_id: string;
    user_id: string | null;
    email: string;
    name: string;
    role: LibraryGrantRole;
    is_pending_email: boolean;
    granted_by: string;
    created_at: number;
}

export interface AdminUserInfo {
    id: string;
    email: string;
    name: string;
    role: string;
    last_seen_at: number;
    grants: Array<{
        library_id: string;
        library_name: string;
        library_visibility: string;
        role: LibraryGrantRole;
    }>;
}

export interface AdminBookRow {
    id: string;
    book_key: string;
    content_hash: string;
    format: string;
    filename: string;
    title: string;
    author: string;
    description: string;
    page_count: number | null;
    size: number;
    has_cover: boolean;
    tags: string[];
    metadata_error: string;
    visibility: 'public' | 'private';
    owner_id: string;
    owner_name: string;
    library_ids: string[];
    blob_relpath: string;
    storage_backend_id?: string;
    has_custom_cover: boolean;
    uploaded_at: number;
    updated_at: number;
    deleted_at: number | null;
}

export interface BackupEntry {
    name: string;
    created_at: number;
    size_bytes: number;
    book_count: number;
    manifest_version?: number;
    local_blob_count?: number;
    remote_blob_count?: number;
    synced_backend_id?: string | null;
    synced_at?: number | null;
}

export interface StorageBackendRow {
    id: string;
    name: string;
    kind: 'local' | 's3' | string;
    endpoint: string;
    region: string;
    bucket: string;
    key_prefix: string;
    force_path_style: boolean;
    delivery_mode: 'presign_redirect' | 'proxy_stream' | string;
    presign_ttl_secs: number;
    public_download_host: string;
    access_key_hint: string;
    has_credentials: boolean;
    is_default: boolean;
    is_backup_target: boolean;
    enabled: boolean;
    blob_count: number;
    used_bytes: number;
    created_at: number;
    updated_at: number;
}

export interface ConnectionTestResult {
    ok: boolean;
    backend_id: string;
    kind: string;
    latency_ms: number;
    message: string;
}

export interface StorageTransferJobRow {
    id: string;
    source_backend_id: string;
    target_backend_id: string;
    library_id: string;
    keep_source: boolean;
    status: 'running' | 'completed' | 'completed_with_errors' | 'canceled' | 'failed' | string;
    total_blobs: number;
    completed_blobs: number;
    failed_blobs: number;
    transferred_bytes: number;
    total_bytes: number;
    last_error: string;
    created_by: string;
    created_at: number;
    updated_at: number;
    finished_at: number | null;
}

export interface BackupVerifyResult {
    ok: boolean;
    name: string;
    checked_blobs: number;
    checked_covers: number;
    db_backup_synced: boolean;
    db_backup_present: boolean;
    missing: Array<{
        kind: string;
        backend_id: string;
        remote_key: string;
        reason: string;
    }>;
}

export interface DeviceSessionInfo {
    id: string;
    user_id: string;
    user_name?: string;
    user_email?: string;
    device_name: string;
    platform: string;
    scope: string;
    library_ids?: string[];
    created_at: number;
    last_seen_at: number;
}

export interface CreatedSessionToken {
    session_id: string;
    user_id: string;
    token: string;
    device_name: string;
    platform: string;
    scope: string;
    library_ids: string[];
    created_at: number;
}

export interface ScanReport {
    imported: number;
    refreshed: number;
    skipped: number;
    duplicates?: number;
    errors?: number;
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    if (ephemeralCitadelBearer) {
        headers.set('Authorization', `Bearer ${ephemeralCitadelBearer}`);
    }
    if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
    }

    const res = await fetch(adminApiUrl(path), {
        ...init,
        credentials: 'same-origin',
        headers,
    });

    if (!res.ok) {
        let code = res.status === 401 ? 'unauthorized' : res.status === 403 ? 'forbidden' : 'error';
        let message = `HTTP ${res.status}`;
        try {
            const payload = (await res.json()) as {
                error?: string | { code?: string; message?: string };
            };
            if (typeof payload.error === 'string') {
                message = payload.error;
            } else if (payload.error) {
                code = payload.error.code || code;
                message = payload.error.message || message;
            }
        } catch {
            // Keep HTTP status fallback
        }
        throw new AdminApiError(res.status, message, code);
    }

    if (res.status === 204) return undefined as T;
    return (await res.json()) as T;
}

export const adminApi = {
    login: (token: string) =>
        requestJson<{ ok: boolean }>('login', {
            method: 'POST',
            body: JSON.stringify({ token }),
        }),

    logout: () =>
        requestJson<{ ok: boolean }>('logout', {
            method: 'POST',
        }),

    getOverview: () => requestJson<AdminOverview>('overview', { method: 'GET' }),

    listLibraries: () => requestJson<{ libraries: AdminLibraryRow[] }>('libraries', { method: 'GET' }),

    createLibrary: (payload: {
        name: string;
        description?: string;
        visibility: 'public' | 'private';
        sort_order?: number;
        allow_client_upload?: boolean;
        max_books?: number;
        max_bytes?: number;
        storage_backend_id?: string;
    }) =>
        requestJson<AdminLibraryRow>('libraries', {
            method: 'POST',
            body: JSON.stringify(payload),
        }),

    updateLibrary: (
        id: string,
        patch: {
            name?: string;
            description?: string;
            visibility?: 'public' | 'private';
            sort_order?: number;
            allow_client_upload?: boolean;
            max_books?: number;
            max_bytes?: number;
            storage_backend_id?: string;
        },
    ) =>
        requestJson<AdminLibraryRow>(`libraries/${encodeURIComponent(id)}`, {
            method: 'PATCH',
            body: JSON.stringify(patch),
        }),

    deleteLibrary: (id: string) =>
        requestJson<{ deleted: boolean }>(`libraries/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        }),

    listLibraryGrants: (id: string) =>
        requestJson<{ grants: LibraryGrantInfo[] }>(
            `libraries/${encodeURIComponent(id)}/grants`,
            { method: 'GET' },
        ),

    upsertLibraryGrant: (
        id: string,
        payload: { user_id?: string; email?: string; role: LibraryGrantRole },
    ) =>
        requestJson<{ library_id: string; role: string; pending_email: boolean }>(
            `libraries/${encodeURIComponent(id)}/grants`,
            {
                method: 'POST',
                body: JSON.stringify(payload),
            },
        ),

    deleteLibraryGrant: (id: string, target: { user_id?: string; email?: string }) => {
        const sp = new URLSearchParams();
        if (target.user_id) sp.set('user_id', target.user_id);
        if (target.email) sp.set('email', target.email);
        return requestJson<void>(`libraries/${encodeURIComponent(id)}/grants?${sp.toString()}`, {
            method: 'DELETE',
        });
    },

    listUsers: () =>
        requestJson<{ users: AdminUserInfo[]; pending_email_grants: LibraryGrantInfo[] }>('users', {
            method: 'GET',
        }),

    listBooks: (params: { q?: string; visibility?: string; library_id?: string } = {}) => {
        const sp = new URLSearchParams();
        if (params.q) sp.set('q', params.q);
        if (params.visibility && params.visibility !== 'all') sp.set('visibility', params.visibility);
        if (params.library_id && params.library_id !== 'all') sp.set('library_id', params.library_id);
        const qs = sp.toString();
        return requestJson<{ items: AdminBookRow[] }>(`books${qs ? `?${qs}` : ''}`, {
            method: 'GET',
        });
    },

    updateBook: (id: string, patch: { title?: string; author?: string }) =>
        requestJson<AdminBookRow>(`books/${encodeURIComponent(id)}`, {
            method: 'PATCH',
            body: JSON.stringify(patch),
        }),

    setBookLibraries: (id: string, libraryIds: string[]) =>
        requestJson<{ id: string; library_ids: string[]; visibility: 'public' | 'private' }>(
            `books/${encodeURIComponent(id)}/libraries`,
            {
                method: 'PUT',
                body: JSON.stringify({ library_ids: libraryIds }),
            },
        ),

    deleteBook: (id: string) =>
        requestJson<{ deleted: boolean }>(`books/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        }),

    reextractBook: (id: string) =>
        requestJson<AdminBookRow>(`books/${encodeURIComponent(id)}/reextract`, {
            method: 'POST',
        }),

    uploadBook: (file: File, libraryIds: string[]) => {
        const form = new FormData();
        form.append('file', file);
        if (libraryIds.length > 0) {
            form.append('library_ids', JSON.stringify(libraryIds));
        }
        return requestJson<AdminBookRow>('books/upload', {
            method: 'POST',
            body: form,
        });
    },

    scanDirectory: (deep = false) =>
        requestJson<ScanReport>(`scan${deep ? '?deep=true' : ''}`, {
            method: 'POST',
        }),

    listTrash: () => requestJson<{ items: AdminBookRow[] }>('trash', { method: 'GET' }),

    restoreTrash: (id: string) =>
        requestJson<AdminBookRow>(`trash/${encodeURIComponent(id)}/restore`, {
            method: 'POST',
        }),

    purgeTrash: (id: string) =>
        requestJson<{ purged: boolean; blob_deleted: boolean }>(
            `trash/${encodeURIComponent(id)}`,
            { method: 'DELETE' },
        ),

    listBackups: () => requestJson<{ backups: BackupEntry[] }>('backups', { method: 'GET' }),

    createBackup: () =>
        requestJson<BackupEntry & { remote_sync_error?: string | null }>('backups', {
            method: 'POST',
        }),

    syncBackupRemote: (name: string) =>
        requestJson<{
            ok: boolean;
            name: string;
            backend_id: string;
            synced_at: number;
            db_key: string;
            manifest_key: string;
        }>(`backups/${encodeURIComponent(name)}/sync`, { method: 'POST' }),

    verifyBackupRemote: (name: string) =>
        requestJson<BackupVerifyResult>(`backups/${encodeURIComponent(name)}/verify`, {
            method: 'POST',
        }),

    listStorageBackends: () =>
        requestJson<{ backends: StorageBackendRow[] }>('storage/backends', { method: 'GET' }),

    createStorageBackend: (payload: {
        name: string;
        kind?: string;
        endpoint: string;
        region?: string;
        bucket: string;
        key_prefix?: string;
        force_path_style?: boolean;
        delivery_mode?: 'presign_redirect' | 'proxy_stream';
        presign_ttl_secs?: number;
        public_download_host?: string;
        access_key_id: string;
        secret_access_key: string;
        is_default?: boolean;
        is_backup_target?: boolean;
    }) =>
        requestJson<StorageBackendRow>('storage/backends', {
            method: 'POST',
            body: JSON.stringify(payload),
        }),

    updateStorageBackend: (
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
            enabled?: boolean;
        },
    ) =>
        requestJson<StorageBackendRow>(`storage/backends/${encodeURIComponent(id)}`, {
            method: 'PATCH',
            body: JSON.stringify(patch),
        }),

    deleteStorageBackend: (id: string) =>
        requestJson<{ deleted: boolean; id: string }>(`storage/backends/${encodeURIComponent(id)}`, {
            method: 'DELETE',
        }),

    testStorageBackend: (id: string) =>
        requestJson<ConnectionTestResult>(`storage/backends/${encodeURIComponent(id)}/test`, {
            method: 'POST',
        }),

    listStorageTransfers: () =>
        requestJson<{ jobs: StorageTransferJobRow[] }>('storage/transfers', { method: 'GET' }),

    startStorageTransfer: (payload: {
        source_backend_id: string;
        target_backend_id: string;
        library_id?: string;
        keep_source?: boolean;
    }) =>
        requestJson<StorageTransferJobRow>('storage/transfers', {
            method: 'POST',
            body: JSON.stringify(payload),
        }),

    cancelStorageTransfer: (id: string) =>
        requestJson<{ ok: boolean; signaled: boolean }>(
            `storage/transfers/${encodeURIComponent(id)}/cancel`,
            { method: 'POST' },
        ),

    deleteBackup: (name: string) =>
        requestJson<{ deleted: boolean; name: string }>(
            `backups/${encodeURIComponent(name)}`,
            { method: 'DELETE' },
        ),

    downloadBackup: async (name: string): Promise<Blob> => {
        const headers = new Headers();
        if (ephemeralCitadelBearer) {
            headers.set('Authorization', `Bearer ${ephemeralCitadelBearer}`);
        }
        const res = await fetch(adminApiUrl(`backups/${encodeURIComponent(name)}/download`), {
            method: 'GET',
            credentials: 'same-origin',
            headers,
        });
        if (!res.ok) {
            throw new AdminApiError(res.status, `Download failed (HTTP ${res.status})`);
        }
        return await res.blob();
    },

    listSessions: () =>
        requestJson<{
            current_session_id: string | null;
            is_master: boolean;
            sessions: DeviceSessionInfo[];
        }>('sessions', { method: 'GET' }),

    createSession: (payload: {
        user_id?: string;
        device_name: string;
        platform?: string;
        scope: 'catalog' | 'sync' | 'all';
        library_ids?: string[];
    }) =>
        requestJson<CreatedSessionToken>('sessions', {
            method: 'POST',
            body: JSON.stringify(payload),
        }),

    revokeSession: (id: string) =>
        requestJson<void>(`sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),

    getSettings: () => requestJson<AdminSettingsPayload>('settings', { method: 'GET' }),

    patchSettings: (patch: Partial<EffectiveSettings>) =>
        requestJson<AdminSettingsPayload>('settings', {
            method: 'PATCH',
            body: JSON.stringify(patch),
        }),

    resetSettings: (key?: string) =>
        requestJson<AdminSettingsPayload>('settings/reset', {
            method: 'POST',
            body: JSON.stringify(key ? { key } : {}),
        }),
};

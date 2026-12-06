use crate::{db, error::AppError, AppState};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method},
    middleware::Next,
    response::Response,
};
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_FAILURES_PER_WINDOW: usize = 50;

pub const ADMIN_SESSION_COOKIE: &str = "omnivault_admin_session";
const ADMIN_SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const ADMIN_SESSION_MAX_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_ADMIN_SESSIONS: usize = 64;
const MAX_RATE_LIMIT_KEYS: usize = 8192;
const RATE_LIMIT_PRUNE_INTERVAL: Duration = Duration::from_secs(15);

pub const ADMIN_ALL_PERMISSIONS: &[&str] = &[
    "admin:*",
    "books:read",
    "books:upload_private",
    "books:write_public",
    "sync:rw",
    "vault:scan",
    "vault:backup",
    "vault:trash",
];

pub const CATALOG_PERMISSIONS: &[&str] = &["books:read"];

pub const SYNC_PERMISSIONS: &[&str] = &["sync:rw"];

pub const PUBLIC_GUEST_PERMISSIONS: &[&str] = &["books:read"];

pub const ALL_CLIENT_PERMISSIONS: &[&str] = &["books:read", "sync:rw"];

pub const LEGACY_CLIENT_PERMISSIONS: &[&str] = &["books:read", "sync:rw"];

#[derive(Debug, Clone, Copy)]
struct AdminSessionEntry {
    created_at: Instant,
    idle_expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct AdminSessionStore {
    sessions: Mutex<HashMap<String, AdminSessionEntry>>,
}

impl AdminSessionStore {
    pub fn issue(&self) -> Result<String, AppError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw)
            .map_err(|e| AppError::Internal(format!("OS CSPRNG unavailable: {e}")))?;
        let mut token = String::with_capacity(64);
        for b in raw {
            use std::fmt::Write as _;
            let _ = write!(&mut token, "{b:02x}");
        }

        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, entry| {
            entry.idle_expires_at > now
                && now.saturating_duration_since(entry.created_at) < ADMIN_SESSION_MAX_LIFETIME
        });
        if guard.len() >= MAX_ADMIN_SESSIONS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.idle_expires_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            token.clone(),
            AdminSessionEntry {
                created_at: now,
                idle_expires_at: now + ADMIN_SESSION_TTL,
            },
        );
        Ok(token)
    }

    pub fn verify(&self, token: &str) -> bool {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.get_mut(token) {
            Some(entry)
                if entry.idle_expires_at > now
                    && now.saturating_duration_since(entry.created_at)
                        < ADMIN_SESSION_MAX_LIFETIME =>
            {
                entry.idle_expires_at = now + ADMIN_SESSION_TTL;
                true
            }
            Some(_) => {
                guard.remove(token);
                false
            }
            None => false,
        }
    }

    pub fn revoke(&self, token: &str) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(token);
    }
}

#[derive(Debug)]
struct RateLimitState {
    failures: HashMap<String, VecDeque<Instant>>,
    last_prune: Instant,
}

#[derive(Debug)]
pub struct AuthRateLimiter {
    max_failures: usize,
    window: Duration,
    state: Mutex<RateLimitState>,
}

impl AuthRateLimiter {
    pub fn new(max_failures: usize, window: Duration) -> Self {
        Self {
            max_failures,
            window,
            state: Mutex::new(RateLimitState {
                failures: HashMap::new(),
                last_prune: Instant::now(),
            }),
        }
    }

    pub fn with_max_failures(max_failures: usize) -> Self {
        Self::new(max_failures, AUTH_FAIL_WINDOW)
    }

    pub fn is_limited(&self, key: &str, now: Instant) -> bool {
        if self.max_failures == 0 {
            return false;
        }
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let Some(entries) = guard.failures.get_mut(key) else {
            return false;
        };
        while entries
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) >= self.window)
        {
            entries.pop_front();
        }
        if entries.is_empty() {
            guard.failures.remove(key);
            return false;
        }
        entries.len() >= self.max_failures
    }

    pub fn record_failure(&self, key: &str, now: Instant) -> bool {
        if self.max_failures == 0 {
            return false;
        }
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        if guard.failures.len() >= MAX_RATE_LIMIT_KEYS
            || (guard.failures.len() > 2048
                && now.saturating_duration_since(guard.last_prune) >= RATE_LIMIT_PRUNE_INTERVAL)
        {
            let window = self.window;
            guard.failures.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|ts| now.saturating_duration_since(*ts) >= window)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            guard.last_prune = now;
        }
        // Hard memory cap: if saturated with fresh distinct keys, evict the stalest entry.
        if !guard.failures.contains_key(key) && guard.failures.len() >= MAX_RATE_LIMIT_KEYS {
            if let Some(oldest_key) = guard
                .failures
                .iter()
                .min_by_key(|(_, q)| q.back().copied())
                .map(|(k, _)| k.clone())
            {
                guard.failures.remove(&oldest_key);
            }
        }
        let entries = guard.failures.entry(key.to_owned()).or_default();
        while entries
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) >= self.window)
        {
            entries.pop_front();
        }
        entries.push_back(now);
        entries.len() >= self.max_failures
    }

    pub fn clear(&self, key: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.failures.remove(key);
        }
    }
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub user_id: String,
    pub email: String,
    pub name: String,
    pub avatar_url: String,
    pub role: String,
    pub permissions: Vec<String>,
    pub allow_admin: bool,
    pub is_master: bool,
    pub auth_mode: String,
    pub auth_scope: String,
    pub pairing_scope: Option<String>,
    pub session_id: Option<String>,
    /// Optional library allow-list for scoped `ov2_*` tokens (empty/None = all libraries authorized for `user_id`).
    pub token_library_ids: Option<Vec<String>>,
    /// True when the underlying `user_id` holds vault-admin status (allows reading all libraries via scoped `ov2_*`
    /// tokens without ever granting admin panel / write permissions to those tokens).
    pub user_is_vault_admin: bool,
}

impl Principal {
    pub fn has_perm(&self, perm: &str) -> bool {
        self.is_master || self.permissions.iter().any(|p| p == "admin:*" || p == perm)
    }

    pub fn has_any_admin_perm(&self) -> bool {
        self.is_master
            || self.allow_admin
            || self.has_perm("books:write_public")
            || self.has_perm("vault:scan")
            || self.has_perm("vault:backup")
            || self.has_perm("vault:trash")
            || self.has_perm("admin:*")
    }

    pub fn require_perm(&self, perm: &str) -> Result<(), AppError> {
        if self.has_perm(perm) {
            Ok(())
        } else {
            Err(AppError::Forbidden(format!(
                "Missing required permission '{perm}'"
            )))
        }
    }

    /// True when the caller authenticated with a primary user credential (e.g. Citadel OAuth2 / PAT)
    /// and may mint/revoke scoped `ov2_*` device tokens bound to their own `user_id`.
    pub fn can_issue_self_tokens(&self) -> bool {
        self.session_id.is_none()
            && self.pairing_scope.is_none()
            && self.user_id != db::PUBLIC_GUEST_USER_ID
            && self.user_id != db::SYSTEM_PUBLIC_USER_ID
            && matches!(
                self.auth_mode.as_str(),
                "oauth2_pkce" | "bearer_token" | "forward_auth" | "admin_cookie" | "admin_token"
            )
    }

    pub fn granted_capabilities(&self, _enable_ftp: bool) -> Vec<&'static str> {
        let mut caps = Vec::new();
        if self.has_perm("books:read") {
            caps.push("catalog.read");
            caps.push("catalog.dedup");
        }
        if self.has_perm("sync:rw") {
            caps.push("sync.state");
        }
        caps
    }
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn matches_token(provided: &[u8], expected: &[u8]) -> bool {
    let mut difference = provided.len() ^ expected.len();
    for (i, value) in expected.iter().enumerate() {
        difference |= usize::from(provided.get(i).copied().unwrap_or(0) ^ value);
    }
    difference == 0
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private() || v4.is_link_local())
        }
    }
}

fn parse_single_ip_header(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
}

fn parse_xff_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let raw = headers.get("x-forwarded-for")?.to_str().ok()?;
    let ips: Vec<IpAddr> = raw
        .split(',')
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .collect();
    if ips.is_empty() {
        return None;
    }
    // Walk right-to-left (most recent proxy-appended hop first) and pick the first non-proxy client IP.
    ips.iter()
        .rev()
        .copied()
        .find(|ip| !is_trusted_proxy_ip(*ip))
        .or_else(|| ips.last().copied())
}

pub fn extract_client_key(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trust_proxy_headers: bool,
    trust_cf_connecting_ip: bool,
) -> String {
    let resolved = match peer_ip {
        Some(ip) if trust_proxy_headers && is_trusted_proxy_ip(ip) => {
            let cf_ip = if trust_cf_connecting_ip {
                parse_single_ip_header(headers, "cf-connecting-ip")
            } else {
                None
            };
            cf_ip
                .or_else(|| parse_single_ip_header(headers, "x-real-ip"))
                .or_else(|| parse_xff_client_ip(headers))
                .unwrap_or(ip)
        }
        Some(ip) => ip,
        None => return "unknown".to_owned(),
    };
    resolved.to_string()
}

pub fn is_request_https(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trust_proxy_headers: bool,
    force_secure_cookies: bool,
) -> bool {
    if force_secure_cookies {
        return true;
    }
    if !trust_proxy_headers || !peer_ip.is_some_and(is_trusted_proxy_ip) {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| {
            p.split(',')
                .next_back()
                .is_some_and(|last| last.trim().eq_ignore_ascii_case("https"))
        })
}

fn origin_host_and_port(raw: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    Some((scheme, authority))
}

/// Validates same-origin CSRF defenses on cookie-authenticated Admin API state changes.
/// Rejects cross-site / same-site (`Sec-Fetch-Site != same-origin`) and mismatched or missing
/// `Origin`/`Referer` headers on mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`).
pub fn verify_cookie_csrf(
    headers: &HeaderMap,
    method: &Method,
    peer_ip: Option<IpAddr>,
    trust_proxy_headers: bool,
    force_secure_cookies: bool,
) -> Result<(), AppError> {
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return Ok(());
    }
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let sfs = sfs.trim().to_ascii_lowercase();
        if !sfs.is_empty() && sfs != "same-origin" && sfs != "none" {
            return Err(AppError::Forbidden(
                "Cross-origin or same-site cookie mutation rejected".into(),
            ));
        }
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Forbidden("Missing Host header on admin mutation".into()))?;
    let expected_scheme =
        if is_request_https(peer_ip, headers, trust_proxy_headers, force_secure_cookies) {
            "https"
        } else {
            "http"
        };
    // If an Origin header is present, validate it strictly (never fall back to Referer on `Origin: null`).
    let actual = if let Some(origin_val) = headers.get("origin") {
        origin_val.to_str().ok().and_then(origin_host_and_port)
    } else {
        headers
            .get("referer")
            .and_then(|v| v.to_str().ok())
            .and_then(origin_host_and_port)
    };
    match actual {
        Some((scheme, authority))
            if authority == host
                && (scheme == expected_scheme
                    || (!trust_proxy_headers && !force_secure_cookies)) =>
        {
            Ok(())
        }
        _ => Err(AppError::Forbidden(
            "Missing or mismatched Origin/Referer on cookie-authenticated admin request".into(),
        )),
    }
}

fn client_key(
    request: &Request,
    trust_proxy_headers: bool,
    trust_cf_connecting_ip: bool,
) -> String {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    extract_client_key(
        peer_ip,
        request.headers(),
        trust_proxy_headers,
        trust_cf_connecting_ip,
    )
}

fn extract_bearer(request: &Request) -> String {
    request
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim()
        .to_owned()
}

pub fn extract_admin_session_cookie(headers: &HeaderMap) -> Option<String> {
    for raw in headers.get_all("cookie") {
        let Ok(text) = raw.to_str() else { continue };
        for pair in text.split(';') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k.trim() == ADMIN_SESSION_COOKIE {
                let val = v.trim().trim_matches('"');
                if !val.is_empty() {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

fn record_and_reject(
    limiter: &AuthRateLimiter,
    peer_key: &str,
    now_instant: Instant,
    msg: &str,
) -> AppError {
    if limiter.record_failure(peer_key, now_instant) {
        AppError::TooManyRequests("Too many failed authentication attempts; retry later".into())
    } else {
        AppError::Unauthorized(msg.into())
    }
}

pub fn verify_admin_secret(state: &AppState, provided: &str) -> bool {
    if provided.is_empty() {
        return false;
    }
    if let Some(ref admin_token) = state.admin_token {
        return !admin_token.is_empty()
            && matches_token(provided.as_bytes(), admin_token.as_bytes());
    }
    if let Some(ref legacy) = state.legacy_token {
        return !legacy.is_empty() && matches_token(provided.as_bytes(), legacy.as_bytes());
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn build_scoped_client_principal(
    user_id: String,
    email: String,
    display_name: Option<String>,
    scope: &str,
    auth_mode: &str,
    pairing_scope: Option<String>,
    session_id: Option<String>,
    token_library_ids: Option<Vec<String>>,
    user_is_vault_admin: bool,
) -> Option<Principal> {
    let (default_name, role, perms): (&str, &str, &[&str]) = match scope {
        "catalog" => ("Private Bookstore", "reader", CATALOG_PERMISSIONS),
        "sync" => ("Reading Sync", "sync", SYNC_PERMISSIONS),
        "all" => ("Library Reader", "reader", ALL_CLIENT_PERMISSIONS),
        "legacy" => ("Library Owner", "reader", LEGACY_CLIENT_PERMISSIONS),
        "public_catalog" => ("Public Guest", "guest", PUBLIC_GUEST_PERMISSIONS),
        _ => return None,
    };
    let name = display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_name.to_owned());
    Some(Principal {
        user_id,
        email,
        name,
        avatar_url: String::new(),
        role: role.to_owned(),
        permissions: perms.iter().map(|s| (*s).to_owned()).collect(),
        allow_admin: false,
        is_master: false,
        auth_mode: auth_mode.to_owned(),
        auth_scope: scope.to_owned(),
        pairing_scope,
        session_id,
        token_library_ids,
        user_is_vault_admin,
    })
}

fn build_admin_principal(auth_mode: &str) -> Principal {
    Principal {
        user_id: db::LOCAL_OWNER_USER_ID.to_owned(),
        email: String::new(),
        name: "Library Admin".to_owned(),
        avatar_url: String::new(),
        role: "admin".to_owned(),
        permissions: ADMIN_ALL_PERMISSIONS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        allow_admin: true,
        is_master: true,
        auth_mode: auth_mode.to_owned(),
        auth_scope: "admin".to_owned(),
        pairing_scope: None,
        session_id: None,
        token_library_ids: None,
        user_is_vault_admin: true,
    }
}

async fn resolve_protocol_principal(
    state: &Arc<AppState>,
    provided: &str,
) -> Result<Option<Principal>, AppError> {
    // 0. Anonymous Public Bookstore access (strictly read-only public libraries)
    if provided.is_empty() {
        if state.runtime_settings.public_catalog() {
            return Ok(build_scoped_client_principal(
                db::PUBLIC_GUEST_USER_ID.to_owned(),
                String::new(),
                None,
                "public_catalog",
                "none",
                None,
                None,
                None,
                false,
            ));
        }
        return Ok(None);
    }

    // 1. Citadel OAuth2 Access Token (`cit_at_*`) or Personal Access Token (`cit_pat_*`)
    if let Some(ref citadel) = state.citadel {
        if provided.starts_with("cit_at_") || provided.starts_with("cit_pat_") {
            if let Some(principal) = citadel.introspect_token(provided).await? {
                let p_clone = principal.clone();
                let st = state.clone();
                let stored_role = if p_clone.user_is_vault_admin {
                    "admin".to_owned()
                } else {
                    p_clone.role.clone()
                };
                tokio::task::spawn_blocking(move || {
                    let _ = st.db.write(|conn| {
                        db::upsert_user(
                            conn,
                            &p_clone.user_id,
                            &p_clone.email,
                            &p_clone.name,
                            &stored_role,
                        )
                    });
                })
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
                return Ok(Some(principal));
            }
            return Ok(None);
        }
    }

    // 2. Scoped Private Bookstore Secret (`OMNI_CATALOG_TOKEN`) — read-only catalog, never sync/admin
    if let Some(ref catalog_token) = state.catalog_token {
        if !catalog_token.is_empty() && matches_token(provided.as_bytes(), catalog_token.as_bytes())
        {
            return Ok(build_scoped_client_principal(
                db::LOCAL_OWNER_USER_ID.to_owned(),
                String::new(),
                None,
                "catalog",
                "pairing_token",
                Some("catalog".to_owned()),
                None,
                None,
                true,
            ));
        }
    }

    // 3. Scoped Reading-State Sync Secret (`OMNI_SYNC_TOKEN`) — never grants catalog or admin
    if let Some(ref sync_token) = state.sync_token {
        if !sync_token.is_empty() && matches_token(provided.as_bytes(), sync_token.as_bytes()) {
            return Ok(build_scoped_client_principal(
                db::LOCAL_OWNER_USER_ID.to_owned(),
                String::new(),
                None,
                "sync",
                "pairing_token",
                Some("sync".to_owned()),
                None,
                None,
                false,
            ));
        }
    }

    // 4. Legacy single-token fallback (`OMNI_TOKEN`, only when split tokens are not configured)
    if let Some(ref legacy_token) = state.legacy_token {
        if !legacy_token.is_empty() && matches_token(provided.as_bytes(), legacy_token.as_bytes()) {
            return Ok(build_scoped_client_principal(
                db::LOCAL_OWNER_USER_ID.to_owned(),
                String::new(),
                None,
                "legacy",
                "pairing_token",
                Some("legacy".to_owned()),
                None,
                None,
                true,
            ));
        }
    }

    // NOTE: `state.admin_token` is intentionally NEVER accepted on `/protocol/v1/*`.

    // 5. Per-device / per-user scoped token (`ov2_*` / `ov1_*`) stored in SQLite
    let token_hash = hash_token(provided);
    let state_read = state.clone();
    #[allow(clippy::type_complexity)]
    let session: Option<(String, String, String, String, i64, String, String, String)> =
        tokio::task::spawn_blocking(move || {
            let conn = state_read.db.read()?;
            conn.query_row(
                "SELECT ds.id, ds.user_id, ds.scope, ds.library_ids_json, ds.last_seen_at,
                        COALESCE(u.email, ''), COALESCE(u.name, ''), COALESCE(u.role, 'viewer')
                 FROM device_sessions ds
                 LEFT JOIN users u ON u.id = ds.user_id
                 WHERE ds.token_hash = ?1 AND ds.revoked_at IS NULL",
                [&token_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::from)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    let Some((
        session_id,
        user_id,
        scope,
        library_ids_json,
        last_seen_at,
        user_email,
        user_name,
        user_role,
    )) = session
    else {
        return Ok(None);
    };

    let now = db::now_ms();
    if now - last_seen_at > 60_000 {
        let sid = session_id.clone();
        let st = state.clone();
        tokio::task::spawn_blocking(move || {
            let _ = st.db.write(|conn| {
                conn.execute(
                    "UPDATE device_sessions SET last_seen_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                    rusqlite::params![now, sid],
                )?;
                Ok(())
            });
        });
    }

    let parsed_libs: Vec<String> = serde_json::from_str(&library_ids_json).unwrap_or_default();
    let token_library_ids = if parsed_libs.is_empty() {
        None
    } else {
        Some(parsed_libs)
    };
    // Scoped `ov2_*` device tokens NEVER inherit stale Citadel `users.role == "admin"` privileges;
    // in Citadel mode they strictly honor live `library_grants`. Only Solo `local_owner` retains
    // full read-only library visibility.
    let _ = user_role;
    let user_is_vault_admin = user_id == db::LOCAL_OWNER_USER_ID;

    Ok(build_scoped_client_principal(
        user_id,
        user_email,
        Some(user_name),
        scope.trim(),
        "pairing_token",
        None,
        Some(session_id),
        token_library_ids,
        user_is_vault_admin,
    ))
}

/// Auth middleware for OBLP v1 reader/sync endpoints (`/protocol/v1/*`).
/// Strictly rejects `OMNI_ADMIN_TOKEN`.
pub async fn require_protocol_auth(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let peer_key = client_key(
        &request,
        state.trust_proxy_headers,
        state.trust_cf_connecting_ip,
    );
    let now_instant = Instant::now();
    if state.auth_limiter.is_limited(&peer_key, now_instant) {
        return Err(AppError::TooManyRequests(
            "Too many failed authentication attempts; retry later".into(),
        ));
    }

    let provided = extract_bearer(&request);
    let principal = resolve_protocol_principal(&state, &provided).await?;

    let Some(principal) = principal else {
        return Err(record_and_reject(
            &state.auth_limiter,
            &peer_key,
            now_instant,
            "Missing, invalid, or revoked credentials",
        ));
    };

    if !provided.is_empty() {
        state.auth_limiter.clear(&peer_key);
    }
    request.extensions_mut().insert(principal);
    Ok(next.run(request).await)
}

/// Auth middleware for Web Admin Console APIs (`/admin/api/*`).
/// Accepts Citadel ForwardAuth, HttpOnly `omnivault_admin_session` cookie, `OMNI_ADMIN_TOKEN`
/// (or legacy `OMNI_TOKEN`), and Citadel admin PAT/OAuth.
/// Strictly rejects `OMNI_CATALOG_TOKEN`, `OMNI_SYNC_TOKEN`, and all `ov2_*` device tokens.
pub async fn require_admin_auth(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let peer_key = extract_client_key(
        peer_ip,
        request.headers(),
        state.trust_proxy_headers,
        state.trust_cf_connecting_ip,
    );
    let now_instant = Instant::now();
    if state.admin_auth_limiter.is_limited(&peer_key, now_instant) {
        return Err(AppError::TooManyRequests(
            "Too many failed authentication attempts; retry later".into(),
        ));
    }

    // 1. Try Citadel ForwardAuth signed headers first when Citadel is enabled.
    if let Some(ref citadel) = state.citadel {
        match citadel.verify_forward_auth(request.headers(), request.method()) {
            Ok(Some(principal)) => {
                state.admin_auth_limiter.clear(&peer_key);
                let p_clone = principal.clone();
                let st = state.clone();
                let stored_role = if p_clone.user_is_vault_admin {
                    "admin".to_owned()
                } else {
                    p_clone.role.clone()
                };
                tokio::task::spawn_blocking(move || {
                    let _ = st.db.write(|conn| {
                        db::upsert_user(
                            conn,
                            &p_clone.user_id,
                            &p_clone.email,
                            &p_clone.name,
                            &stored_role,
                        )
                    });
                })
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
                request.extensions_mut().insert(principal);
                return Ok(next.run(request).await);
            }
            Ok(None) => {}
            Err(err) => {
                let _ = state
                    .admin_auth_limiter
                    .record_failure(&peer_key, now_instant);
                return Err(err);
            }
        }
    }

    // 2. Web Admin HttpOnly session cookie (`POST /admin/api/login`)
    if let Some(cookie_token) = extract_admin_session_cookie(request.headers()) {
        if state.admin_sessions.verify(&cookie_token) {
            verify_cookie_csrf(
                request.headers(),
                request.method(),
                peer_ip,
                state.trust_proxy_headers,
                state.secure_cookies,
            )?;
            state.admin_auth_limiter.clear(&peer_key);
            request
                .extensions_mut()
                .insert(build_admin_principal("admin_cookie"));
            return Ok(next.run(request).await);
        }
    }

    // 3. Bearer token (`OMNI_ADMIN_TOKEN` / legacy `OMNI_TOKEN` / Citadel admin token only)
    let provided = extract_bearer(&request);
    if !provided.is_empty() {
        if let Some(ref citadel) = state.citadel {
            if provided.starts_with("cit_at_") || provided.starts_with("cit_pat_") {
                if let Some(principal) = citadel.introspect_token(&provided).await? {
                    if principal.has_any_admin_perm() {
                        state.admin_auth_limiter.clear(&peer_key);
                        let p_clone = principal.clone();
                        let st = state.clone();
                        let stored_role = if p_clone.user_is_vault_admin {
                            "admin".to_owned()
                        } else {
                            p_clone.role.clone()
                        };
                        tokio::task::spawn_blocking(move || {
                            let _ = st.db.write(|conn| {
                                db::upsert_user(
                                    conn,
                                    &p_clone.user_id,
                                    &p_clone.email,
                                    &p_clone.name,
                                    &stored_role,
                                )
                            });
                        })
                        .await
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                        request.extensions_mut().insert(principal);
                        return Ok(next.run(request).await);
                    }
                    return Err(AppError::Forbidden(
                        "Admin console access denied for this account".into(),
                    ));
                }
            }
        }

        if verify_admin_secret(&state, &provided) {
            state.admin_auth_limiter.clear(&peer_key);
            request
                .extensions_mut()
                .insert(build_admin_principal("admin_token"));
            return Ok(next.run(request).await);
        }
    }

    Err(record_and_reject(
        &state.admin_auth_limiter,
        &peer_key,
        now_instant,
        "Admin authentication required",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_wrong_and_truncated_tokens() {
        assert!(matches_token(b"secret", b"secret"));
        for token in [b"".as_slice(), b"secre", b"secret-extra", b"Secret"] {
            assert!(!matches_token(token, b"secret"));
        }
    }

    #[test]
    fn token_hashing_is_deterministic_hex() {
        let a = hash_token("ov2_sample_token");
        let b = hash_token("ov2_sample_token");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn rate_limiter_blocks_after_threshold_and_recovers_after_window() {
        let limiter = AuthRateLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(!limiter.record_failure("1.2.3.4", t0));
        assert!(!limiter.record_failure("1.2.3.4", t0 + Duration::from_secs(1)));
        assert!(limiter.record_failure("1.2.3.4", t0 + Duration::from_secs(2)));
        assert!(limiter.is_limited("1.2.3.4", t0 + Duration::from_secs(10)));
        assert!(!limiter.is_limited("5.6.7.8", t0 + Duration::from_secs(10)));
        assert!(!limiter.is_limited("1.2.3.4", t0 + Duration::from_secs(65)));
    }

    #[test]
    fn admin_session_store_issues_verifies_and_revokes() {
        let store = AdminSessionStore::default();
        let tok = store.issue().unwrap();
        assert_eq!(tok.len(), 64);
        assert!(store.verify(&tok));
        assert!(!store.verify("not-a-valid-session"));
        store.revoke(&tok);
        assert!(!store.verify(&tok));
    }

    #[test]
    fn extracts_admin_cookie_safely() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            "other=1; omnivault_admin_session=abcdef1234; foo=bar"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            extract_admin_session_cookie(&headers).as_deref(),
            Some("abcdef1234")
        );
    }

    #[test]
    fn scoped_principals_strictly_separate_catalog_sync_guest_and_admin() {
        let guest = build_scoped_client_principal(
            db::PUBLIC_GUEST_USER_ID.into(),
            String::new(),
            None,
            "public_catalog",
            "none",
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(guest.has_perm("books:read"));
        assert!(!guest.has_perm("books:upload_private"));
        assert!(!guest.has_perm("sync:rw"));
        assert!(!guest.has_any_admin_perm());

        let catalog = build_scoped_client_principal(
            db::LOCAL_OWNER_USER_ID.into(),
            String::new(),
            None,
            "catalog",
            "pairing_token",
            Some("catalog".into()),
            None,
            None,
            true,
        )
        .unwrap();
        assert!(catalog.has_perm("books:read"));
        assert!(!catalog.has_perm("books:upload_private"));
        assert!(!catalog.has_perm("books:write_public"));
        assert!(!catalog.has_perm("sync:rw"));
        assert!(!catalog.has_any_admin_perm());

        let sync = build_scoped_client_principal(
            db::LOCAL_OWNER_USER_ID.into(),
            String::new(),
            None,
            "sync",
            "pairing_token",
            Some("sync".into()),
            None,
            None,
            false,
        )
        .unwrap();
        assert!(sync.has_perm("sync:rw"));
        assert!(!sync.has_perm("books:read"));
        assert!(!sync.has_perm("books:upload_private"));
        assert!(!sync.has_any_admin_perm());

        let admin = build_admin_principal("admin_cookie");
        assert!(admin.has_perm("admin:*"));
        assert!(admin.has_any_admin_perm());
    }

    #[test]
    fn proxy_headers_are_only_trusted_from_private_proxies_when_enabled() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "198.51.100.7, 10.0.0.2".parse().unwrap());
        headers.insert("cf-connecting-ip", "198.51.100.99".parse().unwrap());
        let lan_proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let public_client: IpAddr = "203.0.113.9".parse().unwrap();

        assert_eq!(
            extract_client_key(Some(lan_proxy), &headers, false, false),
            "127.0.0.1"
        );
        // Without explicit CF trust, CF-Connecting-IP is ignored and rightmost non-private XFF is used.
        assert_eq!(
            extract_client_key(Some(lan_proxy), &headers, true, false),
            "198.51.100.7"
        );
        // With CF trust enabled behind local tunnel/proxy, CF-Connecting-IP is honored.
        assert_eq!(
            extract_client_key(Some(lan_proxy), &headers, true, true),
            "198.51.100.99"
        );
        // Direct public clients can never spoof proxy headers.
        assert_eq!(
            extract_client_key(Some(public_client), &headers, true, true),
            "203.0.113.9"
        );
    }

    #[test]
    fn cookie_csrf_enforces_origin_and_sec_fetch_site_on_mutations() {
        let lan_proxy: IpAddr = "127.0.0.1".parse().unwrap();

        // Safe methods (GET) do not require Origin.
        let empty = HeaderMap::new();
        assert!(verify_cookie_csrf(
            &empty,
            &axum::http::Method::GET,
            Some(lan_proxy),
            false,
            false
        )
        .is_ok());

        // Missing Origin on POST is rejected.
        let mut h = HeaderMap::new();
        h.insert("host", "vault.example.com".parse().unwrap());
        assert!(
            verify_cookie_csrf(&h, &axum::http::Method::POST, Some(lan_proxy), false, true)
                .is_err()
        );

        // Matching Origin + https succeeds.
        h.insert("origin", "https://vault.example.com".parse().unwrap());
        h.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(
            verify_cookie_csrf(&h, &axum::http::Method::POST, Some(lan_proxy), false, true).is_ok()
        );

        // Cross-origin is rejected.
        let mut bad = h.clone();
        bad.insert("origin", "https://evil.example.com".parse().unwrap());
        assert!(verify_cookie_csrf(
            &bad,
            &axum::http::Method::POST,
            Some(lan_proxy),
            false,
            true
        )
        .is_err());

        // Same-site subdomain is rejected by Sec-Fetch-Site.
        let mut sfs = h.clone();
        sfs.insert("sec-fetch-site", "same-site".parse().unwrap());
        assert!(verify_cookie_csrf(
            &sfs,
            &axum::http::Method::POST,
            Some(lan_proxy),
            false,
            true
        )
        .is_err());
    }

    #[test]
    fn https_detection_ignores_untrusted_client_xfp_and_uses_rightmost() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "https, http".parse().unwrap());
        let lan_proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let public_client: IpAddr = "203.0.113.9".parse().unwrap();

        assert!(!is_request_https(Some(public_client), &h, true, false));
        assert!(!is_request_https(Some(lan_proxy), &h, true, false));
        assert!(is_request_https(Some(public_client), &h, false, true));

        let mut h2 = HeaderMap::new();
        h2.insert("x-forwarded-proto", "http, https".parse().unwrap());
        assert!(is_request_https(Some(lan_proxy), &h2, true, false));
    }

    #[test]
    fn rate_limiter_caps_distinct_entries_against_memory_exhaustion() {
        let limiter = AuthRateLimiter::new(5, Duration::from_secs(60));
        let t0 = Instant::now();
        for i in 0..(MAX_RATE_LIMIT_KEYS + 64) {
            limiter.record_failure(&format!("ip-{i}"), t0);
        }
        let guard = limiter.state.lock().unwrap();
        assert!(guard.failures.len() <= MAX_RATE_LIMIT_KEYS);
    }

    #[test]
    fn pairing_and_guest_principals_are_blocked_from_client_uploads() {
        let catalog = build_scoped_client_principal(
            db::LOCAL_OWNER_USER_ID.into(),
            String::new(),
            None,
            "catalog",
            "pairing_token",
            Some("catalog".into()),
            None,
            None,
            true,
        )
        .unwrap();
        assert!(db::is_client_upload_token_blocked(&catalog));

        let guest = build_scoped_client_principal(
            db::PUBLIC_GUEST_USER_ID.into(),
            String::new(),
            None,
            "public_catalog",
            "none",
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(db::is_client_upload_token_blocked(&guest));

        let admin = build_admin_principal("admin_token");
        assert!(!db::is_client_upload_token_blocked(&admin));
    }
}

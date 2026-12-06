use crate::{
    auth::{
        extract_admin_session_cookie, extract_client_key, hash_token, is_request_https,
        verify_admin_secret, Principal, ADMIN_SESSION_COOKIE,
    },
    db,
    error::AppError,
    models::DeviceSessionInfo,
    AppState,
};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Instant};

#[derive(Deserialize)]
pub struct CreateSessionRequest {
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
}

#[derive(Deserialize)]
pub struct CreateScopedTokenRequest {
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default = "default_token_scope")]
    pub scope: String,
    #[serde(default)]
    pub library_ids: Vec<String>,
}

#[derive(Deserialize)]
pub struct AdminCreateSessionRequest {
    #[serde(default)]
    pub user_id: Option<String>,
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default = "default_token_scope")]
    pub scope: String,
    #[serde(default)]
    pub library_ids: Vec<String>,
}

fn default_token_scope() -> String {
    "catalog".to_owned()
}

#[derive(Deserialize)]
pub struct AdminLoginRequest {
    pub token: String,
}

fn random_bytes_32() -> Result<[u8; 32], AppError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf)
        .map_err(|e| AppError::Internal(format!("OS CSPRNG unavailable: {e}")))?;
    Ok(buf)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn normalize_token_scope(raw: &str) -> Result<&'static str, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "catalog" => Ok("catalog"),
        "sync" => Ok("sync"),
        "all" => Ok("all"),
        _ => Err(AppError::BadRequest(
            "scope must be 'catalog', 'sync', or 'all'".into(),
        )),
    }
}

fn clean_device_fields(device_name: &str, platform: &str) -> Result<(String, String), AppError> {
    let dname = device_name.trim().to_owned();
    let plat = if platform.trim().is_empty() {
        "unknown".to_owned()
    } else {
        platform.trim().to_owned()
    };
    if dname.is_empty() || dname.len() > 120 || plat.len() > 64 {
        return Err(AppError::BadRequest(
            "Invalid device_name or platform".into(),
        ));
    }
    Ok((dname, plat))
}

fn dedup_library_ids(ids: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// `POST /admin/api/login` — verifies `OMNI_ADMIN_TOKEN` (or legacy `OMNI_TOKEN`) and sets an
/// `HttpOnly; SameSite=Strict; Path=/admin/` session cookie.
pub async fn admin_login(
    State(state): State<Arc<AppState>>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<AdminLoginRequest>,
) -> Result<Response, AppError> {
    let peer_ip = connect.map(|c| c.0.ip());
    let peer_key = extract_client_key(
        peer_ip,
        &headers,
        state.trust_proxy_headers,
        state.trust_cf_connecting_ip,
    );
    let now = Instant::now();
    if state.admin_auth_limiter.is_limited(&peer_key, now) {
        return Err(AppError::TooManyRequests(
            "Too many failed authentication attempts; retry later".into(),
        ));
    }

    let provided = req.token.trim();
    if !verify_admin_secret(&state, provided) {
        if state.admin_auth_limiter.record_failure(&peer_key, now) {
            return Err(AppError::TooManyRequests(
                "Too many failed authentication attempts; retry later".into(),
            ));
        }
        return Err(AppError::Unauthorized("Invalid admin password".into()));
    }

    state.admin_auth_limiter.clear(&peer_key);
    let session_id = state.admin_sessions.issue()?;
    let secure_attr = if is_request_https(
        peer_ip,
        &headers,
        state.trust_proxy_headers,
        state.secure_cookies,
    ) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{ADMIN_SESSION_COOKIE}={session_id}; HttpOnly; SameSite=Strict; Path=/admin/; Max-Age=86400{secure_attr}"
    );

    Ok((
        StatusCode::OK,
        [
            (header::SET_COOKIE, cookie),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        Json(json!({ "ok": true })),
    )
        .into_response())
}

/// `POST /admin/api/logout` — revokes active admin session cookie and expires it in the browser.
pub async fn admin_logout(
    State(state): State<Arc<AppState>>,
    connect: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let peer_ip = connect.map(|c| c.0.ip());
    if let Some(token) = extract_admin_session_cookie(&headers) {
        crate::auth::verify_cookie_csrf(
            &headers,
            &axum::http::Method::POST,
            peer_ip,
            state.trust_proxy_headers,
            state.secure_cookies,
        )?;
        state.admin_sessions.revoke(&token);
    }
    let secure_attr = if is_request_https(
        peer_ip,
        &headers,
        state.trust_proxy_headers,
        state.secure_cookies,
    ) {
        "; Secure"
    } else {
        ""
    };
    let clear_cookie = format!(
        "{ADMIN_SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/admin/; Max-Age=0{secure_attr}"
    );
    Ok((
        StatusCode::OK,
        [
            (header::SET_COOKIE, clear_cookie),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        Json(json!({ "ok": true })),
    )
        .into_response())
}

/// `POST /protocol/v1/auth/sessions` — requires a solo pairing secret (`OMNI_CATALOG_TOKEN`,
/// `OMNI_SYNC_TOKEN`, or legacy `OMNI_TOKEN`) and mints a device token locked to that exact scope.
pub async fn create(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<CreateSessionRequest>,
) -> Result<Response, AppError> {
    let Some(scope) = principal.pairing_scope.clone() else {
        return Err(AppError::Forbidden(
            "Creating a new device session requires a bookstore or sync pairing password".into(),
        ));
    };

    let (device_name, platform) = clean_device_fields(&req.device_name, &req.platform)?;
    let rand_bytes = random_bytes_32()?;
    let session_id = format!("sess_{}", bytes_to_hex(&rand_bytes[..8]));
    let raw_token = format!("ov2_{}", bytes_to_hex(&rand_bytes));
    let token_hash = hash_token(&raw_token);
    let now = db::now_ms();
    let user_id = principal.user_id.clone();

    let sid = session_id.clone();
    let dname = device_name.clone();
    let plat = platform.clone();
    let scope_db = scope.clone();

    tokio::task::spawn_blocking(move || {
        state.db.write(|conn| {
            conn.execute(
                "INSERT INTO device_sessions(id, user_id, device_name, platform, scope, library_ids_json, token_hash, created_at, last_seen_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, '[]', ?6, ?7, ?8)",
                params![sid, user_id, dname, plat, scope_db, token_hash, now, now],
            )?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "session_id": session_id,
            "session_token": raw_token,
            "device_name": device_name,
            "platform": platform,
            "scope": scope,
            "library_ids": [],
            "created_at": now,
        })),
    )
        .into_response())
}

/// `GET /protocol/v1/auth/tokens` — lists active scoped `ov2_*` tokens owned by the authenticated Citadel user.
pub async fn list_my_tokens(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    if !principal.can_issue_self_tokens() {
        return Err(AppError::Forbidden(
            "Viewing personal device tokens requires signing in with a primary account".into(),
        ));
    }

    let uid = principal.user_id.clone();
    let tokens =
        tokio::task::spawn_blocking(move || -> Result<Vec<DeviceSessionInfo>, AppError> {
            let conn = state.db.read()?;
            let mut stmt = conn.prepare(
                "SELECT ds.id, ds.user_id, COALESCE(u.name, ''), COALESCE(u.email, ''),
                        ds.device_name, ds.platform, ds.scope, ds.library_ids_json,
                        ds.created_at, ds.last_seen_at
                 FROM device_sessions ds
                 LEFT JOIN users u ON u.id = ds.user_id
                 WHERE ds.user_id = ?1 AND ds.revoked_at IS NULL
                 ORDER BY ds.last_seen_at DESC, ds.created_at DESC",
            )?;
            let rows = stmt
                .query_map([&uid], |r| {
                    let lib_json: String = r.get(7)?;
                    Ok(DeviceSessionInfo {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        user_name: r.get(2)?,
                        user_email: r.get(3)?,
                        device_name: r.get(4)?,
                        platform: r.get(5)?,
                        scope: r.get(6)?,
                        library_ids: serde_json::from_str(&lib_json).unwrap_or_default(),
                        created_at: r.get(8)?,
                        last_seen_at: r.get(9)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({ "tokens": tokens })))
}

/// `POST /protocol/v1/auth/tokens` — allows a Citadel-logged-in user to mint a scoped `ov2_*`
/// token bound to their own `user_id` (optionally restricted to specific authorized libraries).
pub async fn create_my_token(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<CreateScopedTokenRequest>,
) -> Result<Response, AppError> {
    if !principal.can_issue_self_tokens() {
        return Err(AppError::Forbidden(
            "Issuing personal scoped tokens requires signing in with a primary account".into(),
        ));
    }

    let scope = normalize_token_scope(&req.scope)?.to_owned();
    if matches!(scope.as_str(), "catalog" | "all") && !principal.has_perm("books:read") {
        return Err(AppError::Forbidden(
            "Your account does not have bookstore read permission".into(),
        ));
    }
    if matches!(scope.as_str(), "sync" | "all") && !principal.has_perm("sync:rw") {
        return Err(AppError::Forbidden(
            "Your account does not have reading sync permission".into(),
        ));
    }

    let (device_name, platform) = clean_device_fields(&req.device_name, &req.platform)?;
    let requested_libs = if scope == "sync" {
        Vec::new()
    } else {
        dedup_library_ids(req.library_ids)
    };

    let rand_bytes = random_bytes_32()?;
    let session_id = format!("sess_{}", bytes_to_hex(&rand_bytes[..8]));
    let raw_token = format!("ov2_{}", bytes_to_hex(&rand_bytes));
    let token_hash = hash_token(&raw_token);
    let now = db::now_ms();

    let p = principal.clone();
    let sid = session_id.clone();
    let dname = device_name.clone();
    let plat = platform.clone();
    let scope_db = scope.clone();
    let libs_clone = requested_libs.clone();

    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        state.db.write(|conn| {
            let active_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM device_sessions WHERE user_id = ?1 AND revoked_at IS NULL",
                [&p.user_id],
                |r| r.get(0),
            )?;
            if active_count >= 50 {
                return Err(AppError::BadRequest(
                    "Maximum active personal tokens reached (50); revoke unused tokens first"
                        .into(),
                ));
            }
            if !libs_clone.is_empty() {
                let accessible: HashSet<String> =
                    db::accessible_library_ids(conn, &p)?.into_iter().collect();
                for lid in &libs_clone {
                    if !accessible.contains(lid) {
                        return Err(AppError::Forbidden(format!(
                            "You do not have access to library '{lid}'"
                        )));
                    }
                }
            }
            let lib_json = serde_json::to_string(&libs_clone).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO device_sessions(id, user_id, device_name, platform, scope, library_ids_json, token_hash, created_at, last_seen_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![sid, p.user_id, dname, plat, scope_db, lib_json, token_hash, now, now],
            )?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "session_id": session_id,
            "token": raw_token,
            "device_name": device_name,
            "platform": platform,
            "scope": scope,
            "library_ids": requested_libs,
            "created_at": now,
        })),
    )
        .into_response())
}

/// `DELETE /protocol/v1/auth/tokens/:id` — revokes one of the caller's own scoped tokens.
pub async fn revoke_my_token(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    if !principal.can_issue_self_tokens() {
        return Err(AppError::Forbidden(
            "Revoking personal tokens requires signing in with a primary account".into(),
        ));
    }
    if id.trim().is_empty() || id.len() > 128 {
        return Err(AppError::BadRequest("Invalid token session id".into()));
    }
    let now = db::now_ms();
    let uid = principal.user_id.clone();
    let updated = tokio::task::spawn_blocking(move || {
        state.db.write(|conn| {
            let n = conn.execute(
                "UPDATE device_sessions SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![now, id, uid],
            )?;
            Ok(n)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    if updated == 0 {
        return Err(AppError::NotFound(
            "Token not found or already revoked".into(),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /protocol/v1/auth/sessions/current` — revokes caller's own pairing session.
pub async fn revoke_current(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<StatusCode, AppError> {
    let Some(sid) = principal.session_id else {
        return Err(AppError::BadRequest(
            "Current credentials are not a revocable pairing session".into(),
        ));
    };
    let now = db::now_ms();
    tokio::task::spawn_blocking(move || {
        state.db.write(|conn| {
            conn.execute(
                "UPDATE device_sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                params![now, sid],
            )?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /admin/api/sessions` — requires `admin:*`.
pub async fn admin_list(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;

    let is_master = principal.is_master;
    let current_sid = principal.session_id.clone();
    let sessions =
        tokio::task::spawn_blocking(move || -> Result<Vec<DeviceSessionInfo>, AppError> {
            let conn = state.db.read()?;
            let mut stmt = conn.prepare(
                "SELECT ds.id, ds.user_id, COALESCE(u.name, ''), COALESCE(u.email, ''),
                        ds.device_name, ds.platform, ds.scope, ds.library_ids_json,
                        ds.created_at, ds.last_seen_at
                 FROM device_sessions ds
                 LEFT JOIN users u ON u.id = ds.user_id
                 WHERE ds.revoked_at IS NULL
                 ORDER BY ds.last_seen_at DESC, ds.created_at DESC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    let lib_json: String = r.get(7)?;
                    Ok(DeviceSessionInfo {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        user_name: r.get(2)?,
                        user_email: r.get(3)?,
                        device_name: r.get(4)?,
                        platform: r.get(5)?,
                        scope: r.get(6)?,
                        library_ids: serde_json::from_str(&lib_json).unwrap_or_default(),
                        created_at: r.get(8)?,
                        last_seen_at: r.get(9)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(json!({
        "current_session_id": current_sid,
        "is_master": is_master,
        "sessions": sessions,
    })))
}

/// `POST /admin/api/sessions` — requires `admin:*`.
/// Mints a scoped `ov2_*` token bound to any user (defaults to current admin) and optional `library_ids`.
pub async fn admin_create(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<AdminCreateSessionRequest>,
) -> Result<Response, AppError> {
    principal.require_perm("admin:*")?;

    let scope = normalize_token_scope(&req.scope)?.to_owned();
    let (device_name, platform) = clean_device_fields(&req.device_name, &req.platform)?;
    let target_uid = req
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| principal.user_id.clone());

    if matches!(
        target_uid.as_str(),
        db::SYSTEM_PUBLIC_USER_ID | db::PUBLIC_GUEST_USER_ID
    ) {
        return Err(AppError::BadRequest(
            "Cannot mint token for system guest principal".into(),
        ));
    }

    let requested_libs = if scope == "sync" {
        Vec::new()
    } else {
        dedup_library_ids(req.library_ids)
    };

    let rand_bytes = random_bytes_32()?;
    let session_id = format!("sess_{}", bytes_to_hex(&rand_bytes[..8]));
    let raw_token = format!("ov2_{}", bytes_to_hex(&rand_bytes));
    let token_hash = hash_token(&raw_token);
    let now = db::now_ms();

    let sid = session_id.clone();
    let uid_db = target_uid.clone();
    let dname = device_name.clone();
    let plat = platform.clone();
    let scope_db = scope.clone();
    let libs_db = requested_libs.clone();

    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        state.db.write(|conn| {
            let user_exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1)",
                [&uid_db],
                |r| r.get(0),
            )?;
            if !user_exists {
                return Err(AppError::NotFound("Target user not found".into()));
            }
            for lid in &libs_db {
                let lib_exists: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM libraries WHERE id = ?1)",
                    [lid],
                    |r| r.get(0),
                )?;
                if !lib_exists {
                    return Err(AppError::BadRequest(format!("Unknown library id '{lid}'")));
                }
            }
            let lib_json = serde_json::to_string(&libs_db).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO device_sessions(id, user_id, device_name, platform, scope, library_ids_json, token_hash, created_at, last_seen_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![sid, uid_db, dname, plat, scope_db, lib_json, token_hash, now, now],
            )?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "session_id": session_id,
            "user_id": target_uid,
            "token": raw_token,
            "device_name": device_name,
            "platform": platform,
            "scope": scope,
            "library_ids": requested_libs,
            "created_at": now,
        })),
    )
        .into_response())
}

/// `DELETE /admin/api/sessions/:id` — requires `admin:*`.
pub async fn admin_revoke(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    principal.require_perm("admin:*")?;
    if id.trim().is_empty() || id.len() > 128 {
        return Err(AppError::BadRequest("Invalid session id".into()));
    }
    let now = db::now_ms();
    let updated = tokio::task::spawn_blocking(move || {
        state.db.write(|conn| {
            let n = conn.execute(
                "UPDATE device_sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                params![now, id],
            )?;
            Ok(n)
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    if updated == 0 {
        return Err(AppError::NotFound(
            "Session not found or already revoked".into(),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_high_entropy_bytes() {
        let a = random_bytes_32().unwrap();
        let b = random_bytes_32().unwrap();
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn admin_cookie_name_is_stable() {
        assert_eq!(ADMIN_SESSION_COOKIE, "omnivault_admin_session");
    }
}

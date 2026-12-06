use crate::{auth::Principal, db, AppState};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde_json::{json, Value};
use std::sync::Arc;

fn server_capabilities(state: &AppState) -> Vec<&'static str> {
    let mut capabilities = Vec::new();
    let has_catalog = state.runtime_settings.public_catalog()
        || state.catalog_token.is_some()
        || state.legacy_token.is_some()
        || state.admin_token.is_some()
        || state.citadel.is_some();
    let has_sync = state.sync_token.is_some()
        || state.legacy_token.is_some()
        || state.admin_token.is_some()
        || state.citadel.is_some();

    if has_catalog {
        capabilities.push("catalog.read");
        capabilities.push("catalog.dedup");
        capabilities.push("catalog.libraries");
        capabilities.push("catalog.upload.library");
    }
    if has_sync {
        capabilities.push("sync.state");
    }
    capabilities
}

fn resolved_server_name(state: &AppState) -> String {
    state.runtime_settings.server_name()
}

/// Unauthenticated lightweight health & latency probe: `GET /protocol/v1/health`.
pub async fn protocol_health(State(state): State<Arc<AppState>>) -> Response {
    let body = json!({
        "ok": true,
        "protocol": "omnireader-library",
        "protocol_version": 1,
        "server_name": resolved_server_name(&state),
        "software": "omnivault",
        "version": env!("CARGO_PKG_VERSION"),
        "server_time": db::now_ms(),
        "capabilities": server_capabilities(&state),
    });
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response()
}

/// Unauthenticated OBLP v1 Discovery endpoint: `GET /.well-known/omnireader`.
/// Never advertises `admin_console_url`, `OMNI_ADMIN_TOKEN`, or client-side book upload capabilities.
pub async fn well_known(State(state): State<Arc<AppState>>) -> Response {
    let capabilities = server_capabilities(&state);

    let mut auth_methods: Vec<Value> = Vec::new();
    let server_name = resolved_server_name(&state);

    if let Some(ref citadel) = state.citadel {
        let public = citadel.config.public_url.trim_end_matches('/');
        auth_methods.push(json!({
            "type": "oauth2_pkce",
            "scope": "all",
            "label": format!("{} 账号登录", citadel.config.brand_name),
            "authorize_url": format!("{public}/oauth/authorize"),
            "token_url": format!("{public}/oauth/token"),
            "revoke_url": format!("{public}/oauth/revoke"),
            "logout_url": format!("{public}/oauth/logout"),
            "client_id": citadel.config.oauth_client_id(),
            "scopes": [
                "profile",
                "email",
                "books:read",
                "sync:rw"
            ],
            "supports_signup": false
        }));
        auth_methods.push(json!({
            "type": "bearer_token",
            "scope": "all",
            "label": "访问令牌 (ov2_* / cit_pat_*)"
        }));
    }

    if state.runtime_settings.public_catalog() {
        auth_methods.push(json!({
            "type": "none",
            "scope": "public_catalog",
            "label": "Public Bookstore (Read-Only)"
        }));
    }

    if state
        .catalog_token
        .as_deref()
        .is_some_and(|t| !t.is_empty())
    {
        auth_methods.push(json!({
            "type": "pairing_token",
            "scope": "catalog",
            "label": "Private Bookstore",
            "pair_url": "/protocol/v1/auth/sessions"
        }));
    }

    if state.sync_token.as_deref().is_some_and(|t| !t.is_empty()) {
        auth_methods.push(json!({
            "type": "pairing_token",
            "scope": "sync",
            "label": "Reading State Sync",
            "pair_url": "/protocol/v1/auth/sessions"
        }));
    }

    if state.legacy_token.as_deref().is_some_and(|t| !t.is_empty()) {
        auth_methods.push(json!({
            "type": "pairing_token",
            "scope": "legacy",
            "label": "Master Pairing Secret",
            "pair_url": "/protocol/v1/auth/sessions"
        }));
    }

    // In standalone mode, allow pasting scoped `ov2_*` tokens issued from the Web Admin Console.
    if state.citadel.is_none()
        && (state.admin_token.is_some()
            || state.catalog_token.is_some()
            || state.sync_token.is_some()
            || state.legacy_token.is_some())
    {
        auth_methods.push(json!({
            "type": "bearer_token",
            "scope": "all",
            "label": "访问令牌 (ov2_*)"
        }));
    }

    let body = json!({
        "protocol": "omnireader-library",
        "protocol_version": 1,
        "server": {
            "name": server_name,
            "software": "omnivault",
            "version": env!("CARGO_PKG_VERSION"),
            "admin_console_url": Value::Null,
        },
        "api_base": "/protocol/v1",
        "limits": {
            "max_upload_bytes": 100 * 1024 * 1024,
            "supported_formats": ["txt", "md", "epub", "pdf"]
        },
        "capabilities": capabilities,
        "auth": auth_methods,
    });

    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-cache")],
        Json(body),
    )
        .into_response()
}

/// Authenticated (or anonymous public-guest) principal & granted capabilities: `GET /protocol/v1/auth/me`.
pub async fn auth_me(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Json<Value> {
    let granted = principal.granted_capabilities(state.enable_ftp);
    let can_issue_tokens = principal.can_issue_self_tokens();
    let token_library_ids = principal.token_library_ids.clone().unwrap_or_default();

    let accessible_libs: Vec<String> = if principal.has_perm("books:read") {
        let st = state.clone();
        let p = principal.clone();
        tokio::task::spawn_blocking(move || {
            st.db
                .read()
                .ok()
                .and_then(|conn| db::accessible_library_ids(&conn, &p).ok())
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    Json(json!({
        "user": {
            "id": principal.user_id,
            "email": principal.email,
            "name": principal.name,
            "avatar_url": principal.avatar_url,
        },
        "role": principal.role,
        "permissions": principal.permissions,
        "granted_capabilities": granted,
        "auth_mode": principal.auth_mode,
        "auth_scope": principal.auth_scope,
        "session_id": principal.session_id,
        "can_issue_tokens": can_issue_tokens,
        "token_library_ids": token_library_ids,
        "accessible_library_ids": accessible_libs,
    }))
}

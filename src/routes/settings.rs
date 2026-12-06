use crate::{
    auth::Principal,
    error::AppError,
    runtime_config::{
        RuntimeSettings, ALL_SETTING_KEYS, KEY_BACKUP_RETENTION, KEY_DEFAULT_LIBRARY_MAX_BOOKS,
        KEY_DEFAULT_LIBRARY_MAX_BYTES, KEY_PUBLIC_CATALOG, KEY_SERVER_NAME,
    },
    AppState,
};
use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

const MAX_DEFAULT_LIB_BOOKS: i64 = 100_000;
const MAX_DEFAULT_LIB_BYTES: i64 = 100 * 1024 * 1024 * 1024; // 100 GiB

fn build_settings_response(state: &AppState) -> Value {
    let base = state.runtime_settings.to_json();
    let citadel = match state.citadel.as_ref() {
        Some(c) => {
            let public = c.config.public_url.trim_end_matches('/');
            json!({
                "enabled": true,
                "brand_name": c.config.brand_name,
                "app_id": c.config.app_id,
                "public_url": c.config.public_url,
                "admin_path": c.config.admin_path,
                "apps_url": format!("{public}/apps"),
                "users_url": format!("{public}/users"),
                "security_url": format!("{public}/security"),
                "oauth_redirect_uris": c.config.oauth_redirect_uris,
                "managed_policies": [
                    "login_policy",
                    "registration_policy",
                    "user_accounts_mfa",
                    "app_roles",
                    "portal_display"
                ]
            })
        }
        None => json!({
            "enabled": false,
            "managed_policies": []
        }),
    };

    json!({
        "effective": base["effective"],
        "env_defaults": base["env_defaults"],
        "overridden_keys": base["overridden_keys"],
        "runtime": {
            "version": env!("CARGO_PKG_VERSION"),
            "ftp_enabled": state.enable_ftp,
            "secure_cookies": state.secure_cookies,
            "trust_proxy_headers": state.trust_proxy_headers,
        },
        "citadel": citadel,
    })
}

/// `GET /admin/api/settings` — requires `admin:*`.
pub async fn get_settings(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;
    Ok(Json(build_settings_response(&state)))
}

#[derive(Deserialize)]
pub struct PatchSettingsRequest {
    pub server_name: Option<String>,
    pub public_catalog: Option<bool>,
    pub backup_retention: Option<usize>,
    pub default_library_max_books: Option<i64>,
    pub default_library_max_bytes: Option<i64>,
}

/// `PATCH /admin/api/settings` — hot-updates instance-level OmniVault settings (`admin:*`).
pub async fn patch_settings(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<PatchSettingsRequest>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;

    let mut updates: Vec<(&'static str, String)> = Vec::new();
    if let Some(name) = req.server_name {
        let trimmed = name.trim().to_owned();
        if trimmed.is_empty()
            || trimmed.chars().count() > 80
            || trimmed.chars().any(char::is_control)
        {
            return Err(AppError::BadRequest(
                "Server name must be 1–80 printable characters".into(),
            ));
        }
        updates.push((KEY_SERVER_NAME, trimmed));
    }
    if let Some(pub_cat) = req.public_catalog {
        updates.push((
            KEY_PUBLIC_CATALOG,
            if pub_cat { "true" } else { "false" }.to_owned(),
        ));
    }
    if let Some(ret) = req.backup_retention {
        if !(1..=100).contains(&ret) {
            return Err(AppError::BadRequest(
                "Backup retention must be between 1 and 100 snapshots".into(),
            ));
        }
        updates.push((KEY_BACKUP_RETENTION, ret.to_string()));
    }
    if let Some(max_books) = req.default_library_max_books {
        if !(0..=MAX_DEFAULT_LIB_BOOKS).contains(&max_books) {
            return Err(AppError::BadRequest(format!(
                "default_library_max_books must be between 0 and {MAX_DEFAULT_LIB_BOOKS}"
            )));
        }
        updates.push((KEY_DEFAULT_LIBRARY_MAX_BOOKS, max_books.to_string()));
    }
    if let Some(max_bytes) = req.default_library_max_bytes {
        if !(0..=MAX_DEFAULT_LIB_BYTES).contains(&max_bytes) {
            return Err(AppError::BadRequest(
                "default_library_max_bytes must be between 0 and 100 GiB".into(),
            ));
        }
        updates.push((KEY_DEFAULT_LIBRARY_MAX_BYTES, max_bytes.to_string()));
    }

    if updates.is_empty() {
        return Ok(Json(build_settings_response(&state)));
    }

    let actor = if !principal.email.is_empty() {
        principal.email.clone()
    } else {
        principal.user_id.clone()
    };
    let st = state.clone();
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        st.db.write(|conn| {
            let tx = conn.transaction()?;
            for (k, v) in &updates {
                RuntimeSettings::persist_override(&tx, k, v, &actor)?;
            }
            tx.commit()?;
            st.runtime_settings.reload(conn)?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(build_settings_response(&state)))
}

#[derive(Deserialize, Default)]
pub struct ResetSettingsRequest {
    pub key: Option<String>,
}

/// `POST /admin/api/settings/reset` — resets one or all runtime setting overrides back to env defaults.
pub async fn reset_settings(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    req: Option<Json<ResetSettingsRequest>>,
) -> Result<Json<Value>, AppError> {
    principal.require_perm("admin:*")?;

    let target_key = req
        .and_then(|Json(body)| body.key)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if let Some(ref key) = target_key {
        if !ALL_SETTING_KEYS.contains(&key.as_str()) {
            return Err(AppError::BadRequest(format!(
                "Unknown runtime setting key '{key}'"
            )));
        }
    }

    let st = state.clone();
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        st.db.write(|conn| {
            RuntimeSettings::delete_override(conn, target_key.as_deref())?;
            st.runtime_settings.reload(conn)?;
            Ok(())
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(build_settings_response(&state)))
}

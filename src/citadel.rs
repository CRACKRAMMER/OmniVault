use crate::{auth::Principal, error::AppError};
use axum::http::{HeaderMap, Method};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;
use url::Url;

const MAX_INTROSPECT_CACHE_TTL_SECS: u64 = 30;
const MAX_INTROSPECT_CACHE_ENTRIES: usize = 4096;
const FORWARD_AUTH_REPLAY_WINDOW_SECS: i64 = 60;

#[derive(Debug, Clone)]
pub struct CitadelConfig {
    pub internal_url: String,
    pub public_url: String,
    pub internal_secret: String,
    pub header_hmac_secret: String,
    pub app_id: String,
    pub app_name: String,
    pub brand_name: String,
    pub app_public_url: String,
    pub vault_public_url: String,
    pub admin_path: String,
    pub upstream_url: String,
    pub icon_url: String,
    pub oauth_redirect_uris: Vec<String>,
}

impl CitadelConfig {
    pub fn oauth_client_id(&self) -> String {
        format!("cit_app_{}", self.app_id)
    }

    pub fn admin_console_public_url(&self) -> String {
        let base = self.public_url.trim_end_matches('/');
        let path = self.admin_path.trim();
        let normalized = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        if normalized.ends_with('/') {
            format!("{base}{normalized}")
        } else {
            format!("{base}{normalized}/")
        }
    }
}

#[derive(Debug, Clone)]
struct CachedIntrospect {
    principal: Principal,
    expires_at: Instant,
}

#[derive(Debug)]
pub struct CitadelClient {
    pub config: CitadelConfig,
    cache: Mutex<HashMap<String, CachedIntrospect>>,
}

#[derive(Debug, Deserialize)]
struct IntrospectUser {
    id: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    avatar_url: String,
    #[serde(default)]
    global_role: String,
}

#[derive(Debug, Deserialize)]
struct IntrospectResponse {
    #[serde(default)]
    active: bool,
    #[serde(default)]
    token_kind: String,
    user: Option<IntrospectUser>,
    #[serde(default)]
    allow_login: bool,
    #[serde(default)]
    allow_admin: bool,
    #[serde(default)]
    app_role: String,
    #[serde(default)]
    scopes: Vec<String>,
    expires_at: Option<String>,
}

impl CitadelClient {
    pub fn new(config: CitadelConfig) -> Self {
        Self {
            config,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Introspect a Citadel `cit_at_*` or `cit_pat_*` token.
    /// Cache key is `app_id:SHA-256(token)`.
    /// Cache TTL is strictly `min(30s, remaining_token_ttl)`.
    /// `active: false` is NEVER cached.
    pub async fn introspect_token(&self, token: &str) -> Result<Option<Principal>, AppError> {
        let cache_key = format!("{}:{}", self.config.app_id, crate::auth::hash_token(token));
        let now_instant = Instant::now();

        if let Ok(guard) = self.cache.lock() {
            if let Some(entry) = guard.get(&cache_key) {
                if now_instant < entry.expires_at {
                    return Ok(Some(entry.principal.clone()));
                }
            }
        }

        let endpoint = format!(
            "{}/internal/v1/auth/introspect",
            self.config.internal_url.trim_end_matches('/')
        );
        let body = json!({
            "token": token,
            "app_id": self.config.app_id,
        });
        let (status, raw) =
            http_post_json(&endpoint, Some(&self.config.internal_secret), &body).await?;
        if status != 200 {
            tracing::warn!("Citadel introspect returned HTTP {status}");
            return Ok(None);
        }

        let parsed: IntrospectResponse = serde_json::from_slice(&raw)
            .map_err(|e| AppError::Internal(format!("Invalid Citadel introspect JSON: {e}")))?;

        if !parsed.active || (!parsed.allow_login && !parsed.allow_admin) {
            // Never cache inactive tokens so revocations/grants take effect immediately.
            if let Ok(mut guard) = self.cache.lock() {
                guard.remove(&cache_key);
            }
            return Ok(None);
        }

        let Some(user) = parsed.user else {
            return Ok(None);
        };

        let now_unix = unix_now_secs();
        let cache_ttl_secs = if let Some(ref exp_str) = parsed.expires_at {
            let Some(exp_unix) = parse_rfc3339_utc_secs(exp_str) else {
                return Ok(None);
            };
            let remaining = exp_unix - now_unix;
            if remaining <= 0 {
                return Ok(None);
            }
            (remaining as u64).min(MAX_INTROSPECT_CACHE_TTL_SECS)
        } else {
            MAX_INTROSPECT_CACHE_TTL_SECS
        };

        let mut permissions = parsed.scopes;
        if !parsed.allow_admin {
            permissions.retain(|p| {
                !matches!(
                    p.as_str(),
                    "admin:*"
                        | "books:write_public"
                        | "vault:scan"
                        | "vault:backup"
                        | "vault:trash"
                )
            });
        }
        let is_vault_admin =
            parsed.allow_admin && (user.global_role == "super_admin" || parsed.app_role == "admin");
        if is_vault_admin && !permissions.iter().any(|p| p == "admin:*") {
            permissions.push("admin:*".to_owned());
        }

        let auth_mode = if parsed.token_kind == "pat" {
            "bearer_token".to_owned()
        } else {
            "oauth2_pkce".to_owned()
        };

        let principal = Principal {
            user_id: user.id,
            email: user.email,
            name: if user.name.trim().is_empty() {
                "Reader".to_owned()
            } else {
                user.name
            },
            avatar_url: user.avatar_url,
            role: if parsed.app_role.is_empty() {
                if is_vault_admin {
                    "admin".to_owned()
                } else {
                    "viewer".to_owned()
                }
            } else {
                parsed.app_role
            },
            permissions,
            allow_admin: parsed.allow_admin,
            is_master: false,
            auth_mode,
            auth_scope: "citadel".to_owned(),
            pairing_scope: None,
            session_id: None,
            token_library_ids: None,
            user_is_vault_admin: is_vault_admin,
        };

        if cache_ttl_secs > 0 {
            if let Ok(mut guard) = self.cache.lock() {
                if guard.len() >= MAX_INTROSPECT_CACHE_ENTRIES {
                    guard.retain(|_, v| now_instant < v.expires_at);
                }
                if guard.len() < MAX_INTROSPECT_CACHE_ENTRIES {
                    guard.insert(
                        cache_key,
                        CachedIntrospect {
                            principal: principal.clone(),
                            expires_at: Instant::now() + Duration::from_secs(cache_ttl_secs),
                        },
                    );
                }
            }
        }

        Ok(Some(principal))
    }

    /// Idempotent app self-registration against Citadel's internal manifest endpoint.
    pub async fn register_app_once(&self) -> Result<(), String> {
        let endpoint = format!(
            "{}/internal/v1/apps/register",
            self.config.internal_url.trim_end_matches('/')
        );
        let upstream = self.config.upstream_url.trim_end_matches('/');
        let icon_url = if self.config.icon_url.trim().is_empty() {
            format!(
                "{}/brand/icon.svg",
                self.config.vault_public_url.trim_end_matches('/')
            )
        } else {
            self.config.icon_url.trim().to_owned()
        };
        let payload = json!({
            "app_id": self.config.app_id,
            "name": self.config.app_name,
            "description": "OBLP v1 Personal & Multi-User Book Library and Reading-State Sync Server",
            "icon_url": icon_url,
            "public_url": self.config.app_public_url,
            "api_origin": self.config.vault_public_url,
            "admin_path": self.config.admin_path,
            "upstream_url": upstream,
            "health_url": format!("{upstream}/healthz"),
            "login_policy": "open",
            "registration_policy": "disabled",
            "legacy_token_passthrough": false,
            "preserve_policy": true,
            "oauth_redirect_uris": self.config.oauth_redirect_uris,
            "defined_roles": [
                {
                    "role": "viewer",
                    "label": "读者",
                    "permissions": ["books:read", "sync:rw"]
                },
                {
                    "role": "librarian",
                    "label": "授权书库管理员",
                    "permissions": [
                        "books:read",
                        "books:write_public",
                        "sync:rw",
                        "vault:scan"
                    ]
                },
                {
                    "role": "admin",
                    "label": "超级管理员",
                    "permissions": [
                        "admin:*",
                        "books:read",
                        "books:write_public",
                        "sync:rw",
                        "vault:scan",
                        "vault:backup",
                        "vault:trash"
                    ]
                }
            ]
        });

        let (status, body) =
            http_post_json(&endpoint, Some(&self.config.internal_secret), &payload)
                .await
                .map_err(|e| e.to_string())?;
        if (200..300).contains(&status) {
            tracing::info!(
                "Registered OmniVault app '{}' with Citadel ({endpoint})",
                self.config.app_id
            );
            Ok(())
        } else {
            Err(format!(
                "Citadel register failed (HTTP {status}): {}",
                String::from_utf8_lossy(&body)
            ))
        }
    }

    pub fn verify_forward_auth(
        &self,
        headers: &HeaderMap,
        method: &Method,
    ) -> Result<Option<Principal>, AppError> {
        verify_forward_auth_at(headers, method, &self.config, unix_now_secs())
    }
}

pub fn verify_forward_auth_at(
    headers: &HeaderMap,
    method: &Method,
    cfg: &CitadelConfig,
    now_unix: i64,
) -> Result<Option<Principal>, AppError> {
    let get = |name: &str| -> String {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_owned()
    };

    let sig = get("x-citadel-signature");
    let uid = get("x-citadel-user-id");
    let ts_str = get("x-citadel-timestamp");
    if sig.is_empty() && uid.is_empty() && ts_str.is_empty() {
        return Ok(None);
    }

    if cfg.header_hmac_secret.is_empty() {
        return Err(AppError::Unauthorized(
            "Citadel ForwardAuth HMAC secret is not configured".into(),
        ));
    }

    let email = get("x-citadel-email");
    let name = get("x-citadel-name");
    let global_role = get("x-citadel-global-role");
    let app_id = get("x-citadel-app-id");
    let app_role = get("x-citadel-app-role");
    let allow_admin_raw = get("x-citadel-allow-admin");
    let perms_raw = get("x-citadel-permissions");

    if uid.is_empty()
        || ts_str.is_empty()
        || sig.is_empty()
        || cfg.app_id.is_empty()
        || app_id != cfg.app_id
        || (allow_admin_raw != "true" && allow_admin_raw != "false")
    {
        return Err(AppError::Unauthorized(
            "Invalid or mismatched Citadel ForwardAuth headers".into(),
        ));
    }

    let ts: i64 = ts_str
        .parse()
        .map_err(|_| AppError::Unauthorized("Invalid Citadel ForwardAuth timestamp".into()))?;
    if now_unix.abs_diff(ts) > FORWARD_AUTH_REPLAY_WINDOW_SECS as u64 {
        return Err(AppError::Unauthorized(
            "Expired Citadel ForwardAuth signature".into(),
        ));
    }

    let canonical = format!(
        "v2\n{ts_str}\n{app_id}\n{uid}\n{email}\n{name}\n{global_role}\n{app_role}\n{allow_admin_raw}\n{perms_raw}"
    );
    let expected = format!(
        "v2={}",
        hmac_sha256_hex(cfg.header_hmac_secret.as_bytes(), canonical.as_bytes())
    );
    if !crate::auth::matches_token(sig.as_bytes(), expected.as_bytes()) {
        return Err(AppError::Unauthorized(
            "Invalid Citadel ForwardAuth HMAC signature".into(),
        ));
    }
    if allow_admin_raw != "true" {
        return Err(AppError::Forbidden(
            "Citadel ForwardAuth admin access not granted".into(),
        ));
    }

    // CSRF protection for browser-session ForwardAuth state changes
    if matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let expected_origin = origin_of_url(&cfg.public_url);
        let actual_origin = if let Some(origin_val) = headers.get("origin") {
            origin_val.to_str().ok().and_then(origin_of_url)
        } else {
            headers
                .get("referer")
                .and_then(|v| v.to_str().ok())
                .and_then(origin_of_url)
        };
        if expected_origin.is_none() || actual_origin != expected_origin {
            return Err(AppError::Forbidden(
                "Cross-origin state-changing ForwardAuth request rejected".into(),
            ));
        }
    }

    let mut permissions: Vec<String> = perms_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let is_vault_admin = global_role == "super_admin"
        || app_role == "admin"
        || permissions.iter().any(|p| p == "admin:*");
    let allow_admin = is_vault_admin || app_role == "librarian";
    if global_role == "super_admin" && !permissions.iter().any(|p| p == "admin:*") {
        permissions.push("admin:*".to_owned());
    }

    Ok(Some(Principal {
        user_id: uid,
        email,
        name: if name.is_empty() {
            "Admin".to_owned()
        } else {
            name
        },
        avatar_url: String::new(),
        role: if app_role.is_empty() {
            if is_vault_admin {
                "admin".to_owned()
            } else {
                "librarian".to_owned()
            }
        } else {
            app_role
        },
        permissions,
        allow_admin,
        is_master: false,
        auth_mode: "forward_auth".to_owned(),
        auth_scope: "admin".to_owned(),
        pairing_scope: None,
        session_id: None,
        token_library_ids: None,
        user_is_vault_admin: is_vault_admin,
    }))
}

fn origin_of_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let host = parsed.host_str()?;
    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    Some(format!(
        "{}://{}{}",
        parsed.scheme().to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        port_part
    ))
}

/// RFC 2104 HMAC-SHA256 returning lowercase 64-character hex.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut normalized_key = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        normalized_key[..32].copy_from_slice(&digest);
    } else {
        normalized_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= normalized_key[i];
        opad[i] ^= normalized_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    format!("{:x}", outer.finalize())
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse an ISO-8601 / RFC-3339 timestamp (e.g. `2027-01-01T00:00:00Z` or with `+HH:MM`/`-HH:MM` offset) into Unix seconds.
pub fn parse_rfc3339_utc_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 20 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    if s.as_bytes().get(4).copied()? != b'-' {
        return None;
    }
    let month: i64 = s.get(5..7)?.parse().ok()?;
    if s.as_bytes().get(7).copied()? != b'-' {
        return None;
    }
    let day: i64 = s.get(8..10)?.parse().ok()?;
    if !matches!(s.as_bytes().get(10).copied()?, b'T' | b't' | b' ') {
        return None;
    }
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    if s.as_bytes().get(13).copied()? != b':' {
        return None;
    }
    let min: i64 = s.get(14..16)?.parse().ok()?;
    if s.as_bytes().get(16).copied()? != b':' {
        return None;
    }
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        rest = &after_dot[digits..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("z") {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let sign = if rest.starts_with('+') { 1 } else { -1 };
        let tzh: i64 = rest.get(1..3)?.parse().ok()?;
        if rest.as_bytes().get(3).copied()? != b':' {
            return None;
        }
        let tzm: i64 = rest.get(4..6)?.parse().ok()?;
        sign * (tzh * 3600 + tzm * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec - tz_offset_secs)
}

/// Howard Hinnant's civil-from-days inverse algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Minimal async HTTP/1.1 JSON POST over Tokio + Hyper (internal loopback / Docker bridge).
async fn http_post_json(
    endpoint: &str,
    bearer_secret: Option<&str>,
    payload: &Value,
) -> Result<(u16, Vec<u8>), AppError> {
    let parsed = Url::parse(endpoint)
        .map_err(|e| AppError::Internal(format!("Invalid Citadel URL '{endpoint}': {e}")))?;
    if parsed.scheme() != "http" {
        return Err(AppError::Internal(
            "Citadel internal URL must use http:// loopback or bridge address".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::Internal("Citadel internal URL missing host".into()))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let authority = format!("{host}:{port}");
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_owned(),
    };

    let body_bytes = serde_json::to_vec(payload).map_err(|e| AppError::Internal(e.to_string()))?;

    let fut = async {
        let stream = TcpStream::connect(&authority).await.map_err(|e| {
            AppError::Internal(format!("Citadel connect failed ({authority}): {e}"))
        })?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| AppError::Internal(format!("Citadel HTTP handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(path_and_query)
            .header("host", &authority)
            .header("content-type", "application/json");
        if let Some(secret) = bearer_secret {
            req_builder = req_builder.header("authorization", format!("Bearer {secret}"));
        }
        let req = req_builder
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| AppError::Internal(e.to_string()))?;

        let res = sender
            .send_request(req)
            .await
            .map_err(|e| AppError::Internal(format!("Citadel HTTP request failed: {e}")))?;
        let status = res.status().as_u16();
        let collected = res
            .into_body()
            .collect()
            .await
            .map_err(|e| AppError::Internal(format!("Citadel HTTP body read failed: {e}")))?;
        Ok::<_, AppError>((status, collected.to_bytes().to_vec()))
    };

    tokio::time::timeout(Duration::from_secs(3), fut)
        .await
        .map_err(|_| AppError::Internal("Citadel internal request timed out".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_case_2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let sig = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            sig,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn parses_rfc3339_utc_and_offset_timestamps() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_secs("2026-11-22T12:00:00Z"),
            Some(1_795_348_800)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2026-11-22T20:00:00+08:00"),
            Some(1_795_348_800)
        );
        assert_eq!(parse_rfc3339_utc_secs("invalid"), None);
    }

    #[test]
    fn forward_auth_verifies_hmac_replay_and_csrf() {
        let cfg = CitadelConfig {
            internal_url: "http://127.0.0.1:8082".into(),
            public_url: "https://admin.example.com".into(),
            internal_secret: "internal".into(),
            header_hmac_secret: "super-hmac-secret".into(),
            app_id: "omnivault".into(),
            app_name: "OmniVault".into(),
            brand_name: "Citadel".into(),
            app_public_url: "https://read.example.com".into(),
            vault_public_url: "https://library.example.com".into(),
            admin_path: "/library/".into(),
            upstream_url: "http://127.0.0.1:8091".into(),
            icon_url: "https://library.example.com/brand/icon.svg".into(),
            oauth_redirect_uris: vec![],
        };
        let now = 1_795_000_000i64;
        let payload = format!(
            "v2\n{now}\nomnivault\nuid-1\nadmin@example.com\nLibrarian\nadmin\nlibrarian\ntrue\nbooks:write_public,vault:scan"
        );
        let sig = format!(
            "v2={}",
            hmac_sha256_hex(cfg.header_hmac_secret.as_bytes(), payload.as_bytes())
        );

        let mut headers = HeaderMap::new();
        headers.insert("x-citadel-user-id", HeaderValue::from_static("uid-1"));
        headers.insert(
            "x-citadel-email",
            HeaderValue::from_static("admin@example.com"),
        );
        headers.insert("x-citadel-name", HeaderValue::from_static("Librarian"));
        headers.insert("x-citadel-global-role", HeaderValue::from_static("admin"));
        headers.insert("x-citadel-app-id", HeaderValue::from_static("omnivault"));
        headers.insert("x-citadel-app-role", HeaderValue::from_static("librarian"));
        headers.insert("x-citadel-allow-admin", HeaderValue::from_static("true"));
        headers.insert(
            "x-citadel-permissions",
            HeaderValue::from_static("books:write_public,vault:scan"),
        );
        headers.insert(
            "x-citadel-timestamp",
            HeaderValue::from_str(&now.to_string()).unwrap(),
        );
        headers.insert("x-citadel-signature", HeaderValue::from_str(&sig).unwrap());

        // Valid GET
        let principal = verify_forward_auth_at(&headers, &Method::GET, &cfg, now + 5)
            .unwrap()
            .unwrap();
        assert_eq!(principal.user_id, "uid-1");
        assert!(principal.has_perm("vault:scan"));
        assert!(!principal.has_perm("vault:backup"));

        // Tampered X-Citadel-Name rejected under v2
        let mut tampered = headers.clone();
        tampered.insert("x-citadel-name", HeaderValue::from_static("Spoofed"));
        assert!(verify_forward_auth_at(&tampered, &Method::GET, &cfg, now + 5).is_err());

        // Valid v2 signature with allow_admin=false rejected
        let no_admin_payload = format!(
            "v2\n{now}\nomnivault\nuid-1\nadmin@example.com\nLibrarian\nuser\nviewer\nfalse\nbooks:read"
        );
        let no_admin_sig = format!(
            "v2={}",
            hmac_sha256_hex(
                cfg.header_hmac_secret.as_bytes(),
                no_admin_payload.as_bytes()
            )
        );
        let mut no_admin = headers.clone();
        no_admin.insert("x-citadel-global-role", HeaderValue::from_static("user"));
        no_admin.insert("x-citadel-app-role", HeaderValue::from_static("viewer"));
        no_admin.insert("x-citadel-allow-admin", HeaderValue::from_static("false"));
        no_admin.insert(
            "x-citadel-permissions",
            HeaderValue::from_static("books:read"),
        );
        no_admin.insert(
            "x-citadel-signature",
            HeaderValue::from_str(&no_admin_sig).unwrap(),
        );
        assert!(verify_forward_auth_at(&no_admin, &Method::GET, &cfg, now + 5).is_err());

        // Replay rejected (> 60s)
        assert!(verify_forward_auth_at(&headers, &Method::GET, &cfg, now + 61).is_err());

        // Mutating request without matching Origin rejected (CSRF)
        headers.insert("origin", HeaderValue::from_static("https://evil.example"));
        assert!(verify_forward_auth_at(&headers, &Method::POST, &cfg, now + 5).is_err());

        // Matching Origin accepted
        headers.insert(
            "origin",
            HeaderValue::from_static("https://admin.example.com"),
        );
        assert!(verify_forward_auth_at(&headers, &Method::POST, &cfg, now + 5).is_ok());
    }
}

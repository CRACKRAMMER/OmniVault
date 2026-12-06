mod auth;
mod blob_store;
mod citadel;
mod crypto;
mod db;
mod error;
mod file_ops;
mod metadata;
mod models;
mod routes;
mod runtime_config;
mod storage;

use citadel::{CitadelClient, CitadelConfig};
use db::VaultDb;
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    extract::DefaultBodyLimit,
    http::{header, HeaderName, HeaderValue, Method},
    response::Redirect,
    routing::{delete, get, patch, post, put},
    Router,
};
use clap::Parser;
use tower_http::cors::CorsLayer;

#[derive(Debug)]
pub struct AppState {
    pub storage_dir: PathBuf,
    pub web_dir: Option<PathBuf>,
    pub admin_dir: Option<PathBuf>,
    pub db: VaultDb,
    pub runtime_settings: Arc<runtime_config::RuntimeSettings>,
    pub storage_registry: Arc<blob_store::StorageRegistry>,
    pub transfer_controller: Arc<routes::storage_admin::TransferController>,
    pub admin_token: Option<String>,
    pub catalog_token: Option<String>,
    pub sync_token: Option<String>,
    pub legacy_token: Option<String>,
    pub admin_sessions: auth::AdminSessionStore,
    pub citadel: Option<Arc<CitadelClient>>,
    pub enable_ftp: bool,
    pub allow_private_ftp: bool,
    pub trust_proxy_headers: bool,
    pub trust_cf_connecting_ip: bool,
    pub secure_cookies: bool,
    pub auth_limiter: auth::AuthRateLimiter,
    pub admin_auth_limiter: auth::AuthRateLimiter,
    pub upload_limiter: auth::AuthRateLimiter,
    pub _storage_lock: std::fs::File,
}

#[derive(Parser, Debug)]
#[command(name = "OmniVault", version, about)]
struct Cli {
    #[arg(long, default_value = "127.0.0.1", env = "OMNI_HOST")]
    host: String,

    #[arg(long, default_value_t = 1430, env = "OMNI_PORT")]
    port: u16,

    #[arg(long, default_value = "OmniVault", env = "OMNI_SERVER_NAME")]
    server_name: String,

    /// Admin Web Console password (`/admin/` & `/admin/api/*` only; never accepted on `/protocol/v1/*`)
    #[arg(long, env = "OMNI_ADMIN_TOKEN")]
    admin_token: Option<String>,

    /// Private Bookstore access password (`catalog.read` + `catalog.write.private`)
    #[arg(long, env = "OMNI_CATALOG_TOKEN")]
    catalog_token: Option<String>,

    /// Reading-State Sync password (`sync.state` only; never accesses catalog or admin)
    #[arg(long, env = "OMNI_SYNC_TOKEN")]
    sync_token: Option<String>,

    /// Allow anonymous read-only access to public books (`visibility = 'public'`)
    #[arg(long, env = "OMNI_PUBLIC_CATALOG", default_value_t = false)]
    public_catalog: bool,

    /// Legacy unified solo token fallback (used only when split tokens are unset)
    #[arg(long, env = "OMNI_TOKEN")]
    token: Option<String>,

    #[arg(long, env = "OMNI_ENABLE_FTP", default_value_t = false)]
    enable_ftp: bool,

    #[arg(long, env = "OMNI_ALLOW_PRIVATE_FTP", default_value_t = false)]
    allow_private_ftp: bool,

    #[arg(long, env = "OMNI_TRUST_PROXY_HEADERS", default_value_t = false)]
    trust_proxy_headers: bool,

    #[arg(long, env = "OMNI_TRUST_CF_CONNECTING_IP", default_value_t = false)]
    trust_cf_connecting_ip: bool,

    #[arg(long, env = "OMNI_SECURE_COOKIES", default_value_t = false)]
    secure_cookies: bool,

    #[arg(long, env = "OMNI_BACKUP_RETENTION", default_value_t = 10)]
    backup_retention: usize,

    #[arg(
        long,
        env = "OMNI_AUTH_MAX_FAILURES",
        default_value_t = auth::DEFAULT_MAX_FAILURES_PER_WINDOW
    )]
    auth_max_failures: usize,

    #[arg(
        long,
        env = "OMNI_ALLOWED_ORIGINS",
        value_delimiter = ',',
        default_value = "http://localhost:1420,http://127.0.0.1:1420,tauri://localhost,http://tauri.localhost,https://tauri.localhost"
    )]
    allowed_origins: Vec<String>,

    #[arg(long, default_value = "storage/books", env = "OMNI_STORAGE")]
    storage: PathBuf,

    /// 32-byte encryption key (64 hex chars or base64) for encrypting S3/R2 credentials at rest
    #[arg(long, env = "OMNI_STORAGE_MASTER_KEY")]
    storage_master_key: Option<String>,

    #[arg(long, env = "OMNI_WEB_DIR")]
    web_dir: Option<PathBuf>,

    #[arg(long, env = "OMNI_ADMIN_DIR")]
    admin_dir: Option<PathBuf>,

    // Optional Citadel Identity Provider integration
    #[arg(long, env = "CITADEL_INTERNAL_URL")]
    citadel_internal_url: Option<String>,

    #[arg(long, env = "CITADEL_PUBLIC_URL")]
    citadel_public_url: Option<String>,

    #[arg(long, env = "CITADEL_INTERNAL_SECRET")]
    citadel_internal_secret: Option<String>,

    #[arg(long, env = "CITADEL_HEADER_HMAC_SECRET")]
    citadel_header_hmac_secret: Option<String>,

    #[arg(long, default_value = "omnivault", env = "CITADEL_APP_ID")]
    citadel_app_id: String,

    #[arg(long, default_value = "/library/", env = "CITADEL_ADMIN_PATH")]
    citadel_admin_path: String,

    #[arg(long, default_value = "Citadel", env = "CITADEL_BRAND_NAME")]
    citadel_brand_name: String,

    #[arg(long, env = "CITADEL_APP_PUBLIC_URL")]
    citadel_app_public_url: Option<String>,

    #[arg(long, env = "VAULT_PUBLIC_URL")]
    vault_public_url: Option<String>,

    #[arg(long, env = "CITADEL_ICON_URL")]
    citadel_icon_url: Option<String>,

    #[arg(
        long,
        env = "VAULT_OAUTH_REDIRECT_URIS",
        value_delimiter = ',',
        default_value = "http://localhost:1420/auth/callback,omnireader://auth/callback,http://127.0.0.1:14290/auth/callback"
    )]
    oauth_redirect_uris: Vec<String>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "omni_vault=info,tower_http=info".parse().unwrap()),
        )
        .init();

    let cli = Cli::parse();
    let clean_opt = |v: Option<String>| v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let admin_token = clean_opt(cli.admin_token);
    let catalog_token = clean_opt(cli.catalog_token).or_else(|| {
        std::env::var("OMNI_BOOKSTORE_TOKEN")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    });
    let sync_token = clean_opt(cli.sync_token);
    let public_catalog = cli.public_catalog;
    let has_split_config =
        admin_token.is_some() || catalog_token.is_some() || sync_token.is_some() || public_catalog;
    let legacy_token = if has_split_config {
        if clean_opt(cli.token).is_some() {
            tracing::warn!(
                "Ignoring legacy OMNI_TOKEN because split credentials (OMNI_ADMIN_TOKEN / OMNI_CATALOG_TOKEN / OMNI_SYNC_TOKEN / OMNI_PUBLIC_CATALOG) are configured"
            );
        }
        None
    } else {
        let legacy = clean_opt(cli.token);
        if legacy.is_some() {
            tracing::warn!(
                "Running in legacy single-token mode (OMNI_TOKEN). Migrate to separate OMNI_ADMIN_TOKEN, OMNI_CATALOG_TOKEN, OMNI_SYNC_TOKEN, and OMNI_PUBLIC_CATALOG for full privilege separation."
            );
        }
        legacy
    };

    let citadel_client = match (
        cli.citadel_internal_url.filter(|s| !s.trim().is_empty()),
        cli.citadel_internal_secret.filter(|s| !s.trim().is_empty()),
    ) {
        (Some(internal_url), Some(internal_secret)) => {
            let public_url = cli
                .citadel_public_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| internal_url.clone());
            if !public_url.starts_with("http://") && !public_url.starts_with("https://") {
                tracing::error!("CITADEL_PUBLIC_URL must start with http:// or https://");
                std::process::exit(1);
            }
            let upstream_url = format!("http://{}:{}", cli.host, cli.port);
            let vault_public_url = cli
                .vault_public_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| upstream_url.clone());
            let app_public_url = cli
                .citadel_app_public_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| vault_public_url.clone());
            let brand_name = {
                let trimmed = cli.citadel_brand_name.trim();
                if trimmed.is_empty() {
                    "Citadel".to_owned()
                } else {
                    trimmed.to_owned()
                }
            };
            let icon_url = cli
                .citadel_icon_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    format!("{}/brand/icon.svg", vault_public_url.trim_end_matches('/'))
                });
            let cfg = CitadelConfig {
                internal_url,
                public_url,
                internal_secret,
                header_hmac_secret: cli.citadel_header_hmac_secret.unwrap_or_default(),
                app_id: cli.citadel_app_id.clone(),
                app_name: cli.server_name.clone(),
                brand_name,
                app_public_url,
                vault_public_url,
                admin_path: cli.citadel_admin_path.clone(),
                upstream_url,
                icon_url,
                oauth_redirect_uris: cli
                    .oauth_redirect_uris
                    .into_iter()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect(),
            };
            Some(Arc::new(CitadelClient::new(cfg)))
        }
        _ => None,
    };

    if admin_token.is_none()
        && catalog_token.is_none()
        && sync_token.is_none()
        && !public_catalog
        && legacy_token.is_none()
        && citadel_client.is_none()
    {
        panic!(
            "Configure OMNI_ADMIN_TOKEN / OMNI_CATALOG_TOKEN / OMNI_SYNC_TOKEN / OMNI_PUBLIC_CATALOG (or legacy OMNI_TOKEN, or CITADEL_INTERNAL_URL + CITADEL_INTERNAL_SECRET)"
        );
    }

    let origins = cli
        .allowed_origins
        .iter()
        .map(|origin| {
            origin
                .trim()
                .parse::<HeaderValue>()
                .expect("Invalid allowed origin")
        })
        .collect::<Vec<_>>();

    // OBLP v1 CORS baseline: allow Authorization/Range/If-None-Match/If-Range and expose ETag/Content-Range/Accept-Ranges/Retry-After.
    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PATCH,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .expose_headers([
            header::ETAG,
            header::CONTENT_RANGE,
            header::ACCEPT_RANGES,
            header::RETRY_AFTER,
            header::CONTENT_DISPOSITION,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::RANGE,
            header::IF_NONE_MATCH,
            header::IF_RANGE,
            HeaderName::from_static("x-requested-with"),
        ]);

    tokio::fs::create_dir_all(&cli.storage)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "Failed to create storage directory '{}': {e}",
                cli.storage.display()
            )
        });

    let storage_dir = cli.storage.canonicalize().unwrap_or_else(|e| {
        panic!(
            "Cannot canonicalize storage path '{}': {e}",
            cli.storage.display()
        )
    });

    let lock_path = file_ops::checked_path(&storage_dir, std::path::Path::new(db::LOCK_FILENAME))
        .expect("Invalid library lock file");
    let storage_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .expect("Cannot open library lock");
    storage_lock
        .try_lock()
        .expect("Library is already open by another process");

    let web_dir = cli.web_dir.map(|dir| {
        dir.canonicalize().unwrap_or_else(|e| {
            panic!(
                "Configured --web-dir '{}' does not exist or cannot be resolved: {e}",
                dir.display()
            )
        })
    });
    let admin_dir = cli.admin_dir.map(|dir| {
        dir.canonicalize().unwrap_or_else(|e| {
            panic!(
                "Configured --admin-dir '{}' does not exist or cannot be resolved: {e}",
                dir.display()
            )
        })
    });

    let vault_db = storage::initialize(&storage_dir).expect("Cannot initialize book database");
    let runtime_settings = {
        let conn = vault_db
            .read()
            .expect("Cannot read book database to load runtime settings");
        Arc::new(
            runtime_config::RuntimeSettings::new(
                runtime_config::EffectiveSettings {
                    server_name: cli.server_name.clone(),
                    public_catalog,
                    backup_retention: cli.backup_retention.clamp(1, 100),
                    default_library_max_books: db::DEFAULT_LIBRARY_MAX_BOOKS,
                    default_library_max_bytes: db::DEFAULT_LIBRARY_MAX_BYTES,
                },
                &conn,
            )
            .expect("Cannot initialize runtime settings"),
        )
    };
    let master_key =
        crypto::load_or_create_master_key(&storage_dir, cli.storage_master_key.as_deref())
            .expect("Cannot load or initialize storage encryption master key");
    let storage_registry = {
        let conn = vault_db
            .read()
            .expect("Cannot read book database to load storage backends");
        Arc::new(
            blob_store::StorageRegistry::new(storage_dir.clone(), master_key, &conn)
                .expect("Cannot initialize storage backend registry"),
        )
    };
    let transfer_controller = Arc::new(routes::storage_admin::TransferController::default());

    if let Some(ref citadel) = citadel_client {
        let reg = citadel.clone();
        tokio::spawn(async move {
            let mut backoff_secs = 1u64;
            loop {
                match reg.register_app_once().await {
                    Ok(()) => break,
                    Err(err) => {
                        tracing::warn!(
                            "Citadel app self-registration failed (retrying in {backoff_secs}s): {err}"
                        );
                        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                        backoff_secs = (backoff_secs * 2).min(60);
                    }
                }
            }
        });
    }

    let secure_cookies = cli.secure_cookies
        || citadel_client
            .as_ref()
            .is_some_and(|c| c.config.vault_public_url.starts_with("https://"));

    let state = Arc::new(AppState {
        storage_dir,
        web_dir,
        admin_dir,
        db: vault_db,
        runtime_settings,
        storage_registry: storage_registry.clone(),
        transfer_controller,
        admin_token,
        catalog_token,
        sync_token,
        legacy_token,
        admin_sessions: auth::AdminSessionStore::default(),
        citadel: citadel_client,
        enable_ftp: cli.enable_ftp,
        allow_private_ftp: cli.allow_private_ftp,
        trust_proxy_headers: cli.trust_proxy_headers,
        trust_cf_connecting_ip: cli.trust_cf_connecting_ip,
        secure_cookies,
        auth_limiter: auth::AuthRateLimiter::with_max_failures(cli.auth_max_failures),
        admin_auth_limiter: auth::AuthRateLimiter::with_max_failures(cli.auth_max_failures),
        upload_limiter: auth::AuthRateLimiter::new(20, Duration::from_secs(600)),
        _storage_lock: storage_lock,
    });

    // Periodically drain any queued remote S3/R2 deletions that transiently failed
    {
        let bg_state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            let mut interval = tokio::time::interval(Duration::from_secs(600));
            loop {
                interval.tick().await;
                blob_store::drain_pending_deletes(&bg_state.db, &bg_state.storage_registry).await;
            }
        });
    }

    // OBLP v1 Protocol routes (`/protocol/v1/*`)
    let upload_router = Router::new()
        .route(
            "/protocol/v1/books/upload",
            post(routes::upload::protocol_handler),
        )
        .layer(DefaultBodyLimit::max(105 * 1024 * 1024));

    let protocol_router = Router::new()
        .route("/protocol/v1/auth/me", get(routes::discovery::auth_me))
        .route(
            "/protocol/v1/auth/sessions",
            post(routes::auth_sessions::create),
        )
        .route(
            "/protocol/v1/auth/sessions/current",
            delete(routes::auth_sessions::revoke_current),
        )
        .route(
            "/protocol/v1/auth/tokens",
            get(routes::auth_sessions::list_my_tokens).post(routes::auth_sessions::create_my_token),
        )
        .route(
            "/protocol/v1/auth/tokens/:id",
            delete(routes::auth_sessions::revoke_my_token),
        )
        .route(
            "/protocol/v1/libraries",
            get(routes::libraries::list_protocol),
        )
        .route("/protocol/v1/books", get(routes::books::list))
        .route("/protocol/v1/books/exists", post(routes::books::exists))
        .route(
            "/protocol/v1/books/:id",
            get(routes::books::get_one)
                .patch(routes::books::update)
                .delete(routes::books::delete),
        )
        .route(
            "/protocol/v1/books/:id/content",
            get(routes::content::by_id),
        )
        .route(
            "/protocol/v1/books/:id/cover",
            get(routes::books::get_cover).put(routes::books::put_cover),
        )
        .route("/protocol/v1/sync", post(routes::sync::handler))
        .route("/protocol/v1/fetch", post(routes::fetch::handler))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .merge(upload_router)
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_protocol_auth,
        ));

    // Fine-grained Admin Console API (`/admin/api/*`)
    let admin_upload_router = Router::new()
        .route("/admin/api/books/upload", post(routes::upload::handler))
        .layer(DefaultBodyLimit::max(105 * 1024 * 1024));

    let admin_api_router = Router::new()
        .route("/admin/api/overview", get(routes::books::admin_overview))
        .route(
            "/admin/api/libraries",
            get(routes::libraries::admin_list).post(routes::libraries::admin_create),
        )
        .route(
            "/admin/api/libraries/:id",
            patch(routes::libraries::admin_update).delete(routes::libraries::admin_delete),
        )
        .route(
            "/admin/api/libraries/:id/grants",
            get(routes::libraries::admin_list_grants)
                .post(routes::libraries::admin_upsert_grant)
                .delete(routes::libraries::admin_delete_grant),
        )
        .route(
            "/admin/api/libraries/:lib_id/books/:book_id",
            post(routes::libraries::admin_add_book_to_library)
                .delete(routes::libraries::admin_remove_book_from_library),
        )
        .route("/admin/api/users", get(routes::libraries::admin_list_users))
        .route("/admin/api/books", get(routes::books::admin_list_books))
        .route(
            "/admin/api/books/:id",
            patch(routes::books::admin_update_book).delete(routes::books::admin_delete_book),
        )
        .route(
            "/admin/api/books/:id/libraries",
            put(routes::libraries::admin_set_book_libraries),
        )
        .route(
            "/admin/api/books/:id/reextract",
            post(routes::books::admin_reextract),
        )
        .route(
            "/admin/api/books/:id/cover",
            get(routes::books::admin_get_cover),
        )
        .route(
            "/admin/api/settings",
            get(routes::settings::get_settings).patch(routes::settings::patch_settings),
        )
        .route(
            "/admin/api/settings/reset",
            post(routes::settings::reset_settings),
        )
        .route("/admin/api/scan", post(routes::catalog::admin_scan))
        .route("/admin/api/fetch", post(routes::fetch::handler))
        .route("/admin/api/trash", get(routes::books::admin_list_trash))
        .route(
            "/admin/api/trash/:id/restore",
            post(routes::books::admin_restore_trash),
        )
        .route(
            "/admin/api/trash/:id",
            delete(routes::books::admin_purge_trash),
        )
        .route(
            "/admin/api/backups",
            get(routes::backup::list).post(routes::backup::create),
        )
        .route("/admin/api/backups/:name", delete(routes::backup::delete))
        .route(
            "/admin/api/backups/:name/download",
            get(routes::backup::download),
        )
        .route(
            "/admin/api/backups/:name/sync",
            post(routes::backup::sync_remote),
        )
        .route(
            "/admin/api/backups/:name/verify",
            post(routes::backup::verify_remote),
        )
        .route(
            "/admin/api/storage/backends",
            get(routes::storage_admin::list_backends).post(routes::storage_admin::create_backend),
        )
        .route(
            "/admin/api/storage/backends/:id",
            patch(routes::storage_admin::update_backend)
                .delete(routes::storage_admin::delete_backend),
        )
        .route(
            "/admin/api/storage/backends/:id/test",
            post(routes::storage_admin::test_backend),
        )
        .route(
            "/admin/api/storage/transfers",
            get(routes::storage_admin::list_transfers).post(routes::storage_admin::start_transfer),
        )
        .route(
            "/admin/api/storage/transfers/:id/cancel",
            post(routes::storage_admin::cancel_transfer),
        )
        .route(
            "/admin/api/sessions",
            get(routes::auth_sessions::admin_list).post(routes::auth_sessions::admin_create),
        )
        .route(
            "/admin/api/sessions/:id",
            delete(routes::auth_sessions::admin_revoke),
        )
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .merge(admin_upload_router)
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_admin_auth,
        ));

    let cors_public_router = Router::new()
        .route("/healthz", get(routes::web::healthz))
        .route("/brand/icon.svg", get(routes::web::brand_icon))
        .route(
            "/.well-known/omnireader",
            get(routes::discovery::well_known),
        )
        .route(
            "/protocol/v1/health",
            get(routes::discovery::protocol_health),
        )
        .merge(protocol_router)
        .layer(cors);

    let app = Router::new()
        .route("/admin/api/login", post(routes::auth_sessions::admin_login))
        .route(
            "/admin/api/logout",
            post(routes::auth_sessions::admin_logout),
        )
        .route("/admin", get(|| async { Redirect::temporary("/admin/") }))
        .route("/admin/", get(routes::web::serve_admin))
        .route("/admin/*path", get(routes::web::serve_admin))
        .merge(cors_public_router)
        .merge(admin_api_router)
        .fallback(routes::web::serve_static)
        .layer(axum::middleware::from_fn(default_security_headers))
        .with_state(state);

    let addr = format!("{}:{}", cli.host, cli.port);
    tracing::info!(
        "OmniVault {} (OBLP v1) listening on http://{addr}",
        env!("CARGO_PKG_VERSION")
    );
    tracing::info!("  GET  /.well-known/omnireader — protocol discovery");
    tracing::info!("  GET  /protocol/v1/books      — multi-user book catalog");
    tracing::info!("  POST /protocol/v1/sync       — per-user paginated delta sync");
    tracing::info!("  GET  /admin/                 — standalone admin console");

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind to {addr}: {e}"));

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("Server encountered a fatal error");
}

async fn default_security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers
        .entry(HeaderName::from_static("x-content-type-options"))
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(HeaderName::from_static("x-frame-options"))
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    headers
        .entry(HeaderName::from_static("referrer-policy"))
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    response
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("Shutdown signal received; draining active requests...");
}

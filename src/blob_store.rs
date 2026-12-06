use crate::{crypto, db, error::AppError, file_ops};
use bytes::Bytes;
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::AsyncReadExt;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

pub const LOCAL_BACKEND_ID: &str = "local";
const MULTIPART_THRESHOLD_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
const MULTIPART_PART_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_S3_GET_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap for covers / manifests
const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Debug, Default)]
struct MetadataBlockedDnsResolver;

impl Resolve for MetadataBlockedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let host_lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
            if is_blocked_s3_hostname(&host_lower) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "S3 endpoint host is blocked for security reasons",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "DNS lookup returned no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if addrs.iter().any(|addr| is_blocked_s3_ip(addr.ip())) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "S3 endpoint resolved to a blocked metadata or link-local IP",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

pub type ByteStream =
    Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageBackendRow {
    pub id: String,
    pub name: String,
    pub kind: String, // "local" | "s3"
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub key_prefix: String,
    pub force_path_style: bool,
    pub delivery_mode: String, // "presign_redirect" | "proxy_stream"
    pub presign_ttl_secs: u64,
    pub public_download_host: String,
    pub access_key_hint: String,
    pub has_credentials: bool,
    pub is_default: bool,
    pub is_backup_target: bool,
    pub enabled: bool,
    pub blob_count: i64,
    pub used_bytes: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct S3BackendConfig {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub key_prefix: String,
    pub force_path_style: bool,
    pub delivery_mode: String,
    pub presign_ttl_secs: u64,
    pub public_download_host: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub enum ResolvedBackend {
    Local {
        id: String,
        name: String,
        storage_dir: PathBuf,
    },
    S3(S3BackendConfig),
}

impl ResolvedBackend {
    pub fn id(&self) -> &str {
        match self {
            Self::Local { id, .. } => id,
            Self::S3(cfg) => &cfg.id,
        }
    }

    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local { .. })
    }

    pub fn remote_key_for_blob(&self, hash: &str, format: &str) -> String {
        let prefix = &hash[..2.min(hash.len())];
        let base = format!("blobs/{prefix}/{hash}.{format}");
        self.apply_prefix(&base)
    }

    pub fn remote_key_for_cover(&self, cover_filename: &str) -> String {
        let base = format!("covers/{cover_filename}");
        self.apply_prefix(&base)
    }

    pub fn remote_key_for_backup(&self, filename: &str) -> String {
        let base = format!("backups/db/{filename}");
        self.apply_prefix(&base)
    }

    fn apply_prefix(&self, key: &str) -> String {
        match self {
            Self::Local { .. } => key.to_owned(),
            Self::S3(cfg) => {
                let p = cfg.key_prefix.trim().trim_matches('/');
                if p.is_empty() {
                    key.to_owned()
                } else {
                    format!("{p}/{key}")
                }
            }
        }
    }
}

pub struct S3StreamResponse {
    pub status: u16,
    pub content_length: Option<u64>,
    pub content_range: Option<String>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub stream: ByteStream,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionTestResult {
    pub ok: bool,
    pub backend_id: String,
    pub kind: String,
    pub latency_ms: u64,
    pub message: String,
}

#[derive(Debug)]
pub struct StorageRegistry {
    pub storage_dir: PathBuf,
    master_key: [u8; 32],
    http: reqwest::Client,
    cache: RwLock<HashMap<String, Arc<ResolvedBackend>>>,
}

impl StorageRegistry {
    pub fn new(
        storage_dir: PathBuf,
        master_key: [u8; 32],
        conn: &Connection,
    ) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(MetadataBlockedDnsResolver))
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to initialize S3 HTTP client: {e}")))?;

        let registry = Self {
            storage_dir,
            master_key,
            http,
            cache: RwLock::new(HashMap::new()),
        };
        registry.reload(conn)?;
        Ok(registry)
    }

    pub fn master_key(&self) -> &[u8; 32] {
        &self.master_key
    }

    pub fn reload(&self, conn: &Connection) -> Result<(), AppError> {
        let mut stmt = conn.prepare(
            "SELECT id, name, kind, endpoint, region, bucket, key_prefix, force_path_style,
                    delivery_mode, presign_ttl_secs, public_download_host,
                    access_key_id_enc, secret_access_key_enc, enabled
             FROM storage_backends",
        )?;

        let mut next = HashMap::new();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)? != 0,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, i64>(13)? != 0,
            ))
        })?;

        for row in rows {
            let (
                id,
                name,
                kind,
                endpoint,
                region,
                bucket,
                key_prefix,
                force_path_style,
                delivery_mode,
                presign_ttl_secs,
                public_download_host,
                ak_enc,
                sk_enc,
                enabled,
            ) = row?;

            let entry = if kind == "local" {
                ResolvedBackend::Local {
                    id: id.clone(),
                    name,
                    storage_dir: self.storage_dir.clone(),
                }
            } else {
                let ak = if ak_enc.is_empty() {
                    String::new()
                } else {
                    crypto::decrypt_secret(&self.master_key, &ak_enc)?
                };
                let sk = if sk_enc.is_empty() {
                    String::new()
                } else {
                    crypto::decrypt_secret(&self.master_key, &sk_enc)?
                };
                ResolvedBackend::S3(S3BackendConfig {
                    id: id.clone(),
                    name,
                    endpoint,
                    region: if region.trim().is_empty() {
                        "auto".to_owned()
                    } else {
                        region
                    },
                    bucket,
                    key_prefix,
                    force_path_style,
                    delivery_mode: if delivery_mode == "proxy_stream" {
                        "proxy_stream".to_owned()
                    } else {
                        "presign_redirect".to_owned()
                    },
                    presign_ttl_secs: presign_ttl_secs.clamp(30, 3600) as u64,
                    public_download_host,
                    access_key_id: ak,
                    secret_access_key: sk,
                    enabled,
                })
            };
            next.insert(id, Arc::new(entry));
        }

        next.entry(LOCAL_BACKEND_ID.to_owned()).or_insert_with(|| {
            Arc::new(ResolvedBackend::Local {
                id: LOCAL_BACKEND_ID.to_owned(),
                name: "Local Disk".to_owned(),
                storage_dir: self.storage_dir.clone(),
            })
        });

        let mut guard = self
            .cache
            .write()
            .map_err(|_| AppError::Internal("StorageRegistry lock poisoned".into()))?;
        *guard = next;
        Ok(())
    }

    pub fn get(&self, backend_id: &str) -> Result<Arc<ResolvedBackend>, AppError> {
        let key = if backend_id.trim().is_empty() {
            LOCAL_BACKEND_ID
        } else {
            backend_id.trim()
        };
        let guard = self
            .cache
            .read()
            .map_err(|_| AppError::Internal("StorageRegistry lock poisoned".into()))?;
        guard
            .get(key)
            .cloned()
            .ok_or_else(|| AppError::NotFound(format!("Storage backend '{key}' not found")))
    }

    /// Resolve which backend a newly uploaded non-duplicate blob should be stored into:
    /// 1. First target library with an explicit, enabled `storage_backend_id`
    /// 2. Global default backend (`is_default = 1 AND enabled = 1`)
    /// 3. Built-in `local` backend
    pub fn resolve_write_backend(
        &self,
        conn: &Connection,
        target_library_ids: &[String],
    ) -> Result<Arc<ResolvedBackend>, AppError> {
        for lid in target_library_ids {
            let bound: Option<String> = conn
                .query_row(
                    "SELECT l.storage_backend_id
                     FROM libraries l
                     INNER JOIN storage_backends sb ON sb.id = l.storage_backend_id
                     WHERE l.id = ?1 AND l.storage_backend_id <> '' AND sb.enabled = 1",
                    [lid],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(bid) = bound {
                if let Ok(found) = self.get(&bid) {
                    return Ok(found);
                }
            }
        }

        let default_id: Option<String> = conn
            .query_row(
                "SELECT id FROM storage_backends WHERE is_default = 1 AND enabled = 1 LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(bid) = default_id {
            if let Ok(found) = self.get(&bid) {
                return Ok(found);
            }
        }
        self.get(LOCAL_BACKEND_ID)
    }

    pub fn resolve_backup_target(
        &self,
        conn: &Connection,
    ) -> Result<Option<Arc<ResolvedBackend>>, AppError> {
        let id: Option<String> = conn
            .query_row(
                "SELECT id FROM storage_backends WHERE is_backup_target = 1 AND enabled = 1 AND kind = 's3' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match id {
            Some(bid) => Ok(Some(self.get(&bid)?)),
            None => Ok(None),
        }
    }

    pub async fn put_file(
        &self,
        backend: &ResolvedBackend,
        key: &str,
        src_path: &Path,
        content_type: &str,
        expected_size: u64,
        content_sha256: Option<&str>,
    ) -> Result<(), AppError> {
        match backend {
            ResolvedBackend::Local { .. } => Err(AppError::Internal(
                "Local backend writes use atomic file_ops directly".into(),
            )),
            ResolvedBackend::S3(cfg) => {
                if expected_size >= MULTIPART_THRESHOLD_BYTES {
                    s3_put_file_multipart(&self.http, cfg, key, src_path, content_type).await
                } else {
                    let bytes = tokio::fs::read(src_path).await?;
                    s3_put_bytes(&self.http, cfg, key, bytes, content_type, content_sha256).await
                }
            }
        }
    }

    pub async fn put_bytes(
        &self,
        backend: &ResolvedBackend,
        key: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<(), AppError> {
        match backend {
            ResolvedBackend::Local { .. } => Err(AppError::Internal(
                "Local backend byte writes use storage::write_cover_file".into(),
            )),
            ResolvedBackend::S3(cfg) => {
                s3_put_bytes(&self.http, cfg, key, bytes, content_type, None).await
            }
        }
    }

    pub async fn get_bytes(
        &self,
        backend: &ResolvedBackend,
        key: &str,
    ) -> Result<Option<(Vec<u8>, Option<String>)>, AppError> {
        match backend {
            ResolvedBackend::Local { storage_dir, .. } => {
                let path = file_ops::checked_path(storage_dir, Path::new(key))?;
                match tokio::fs::read(&path).await {
                    Ok(bytes) => Ok(Some((bytes, None))),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e.into()),
                }
            }
            ResolvedBackend::S3(cfg) => s3_get_bytes(&self.http, cfg, key).await,
        }
    }

    pub async fn get_stream(
        &self,
        backend: &ResolvedBackend,
        key: &str,
        range_header: Option<&str>,
    ) -> Result<Option<S3StreamResponse>, AppError> {
        match backend {
            ResolvedBackend::Local { .. } => Err(AppError::Internal(
                "Local stream reads are handled directly by content route".into(),
            )),
            ResolvedBackend::S3(cfg) => s3_get_stream(&self.http, cfg, key, range_header).await,
        }
    }

    pub async fn head(
        &self,
        backend: &ResolvedBackend,
        key: &str,
    ) -> Result<Option<u64>, AppError> {
        match backend {
            ResolvedBackend::Local { storage_dir, .. } => {
                let path = file_ops::checked_path(storage_dir, Path::new(key))?;
                match tokio::fs::metadata(&path).await {
                    Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
                    Ok(_) => Ok(None),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e.into()),
                }
            }
            ResolvedBackend::S3(cfg) => s3_head_object(&self.http, cfg, key).await,
        }
    }

    pub async fn delete(&self, backend: &ResolvedBackend, key: &str) -> Result<(), AppError> {
        if key.trim().is_empty() {
            return Ok(());
        }
        match backend {
            ResolvedBackend::Local { storage_dir, .. } => {
                if let Ok(path) = file_ops::checked_path(storage_dir, Path::new(key)) {
                    let _ = tokio::fs::remove_file(path).await;
                }
                Ok(())
            }
            ResolvedBackend::S3(cfg) => s3_delete_object(&self.http, cfg, key).await,
        }
    }

    pub fn presign_get(
        &self,
        backend: &ResolvedBackend,
        key: &str,
        content_disposition: Option<&str>,
        content_type: Option<&str>,
    ) -> Result<(String, u64), AppError> {
        match backend {
            ResolvedBackend::Local { .. } => Err(AppError::BadRequest(
                "Presigned URLs are only available on S3/R2 storage backends".into(),
            )),
            ResolvedBackend::S3(cfg) => {
                let url = s3_presign_get(cfg, key, content_disposition, content_type)?;
                Ok((url, cfg.presign_ttl_secs))
            }
        }
    }

    pub async fn test_connection(
        &self,
        backend: &ResolvedBackend,
    ) -> Result<ConnectionTestResult, AppError> {
        let start = Instant::now();
        match backend {
            ResolvedBackend::Local {
                id, storage_dir, ..
            } => {
                let writable = storage_dir.exists() && storage_dir.is_dir();
                let latency_ms = start.elapsed().as_millis() as u64;
                Ok(ConnectionTestResult {
                    ok: writable,
                    backend_id: id.clone(),
                    kind: "local".to_owned(),
                    latency_ms,
                    message: if writable {
                        format!("Local directory accessible ({})", storage_dir.display())
                    } else {
                        "Local storage directory missing".to_owned()
                    },
                })
            }
            ResolvedBackend::S3(cfg) => {
                let probe_key = backend.apply_prefix(&format!(
                    ".omnivault-probe-{}-{}.txt",
                    std::process::id(),
                    db::now_ms()
                ));
                let probe_body = b"omnivault-probe-ok".to_vec();
                let probe_res = tokio::time::timeout(Duration::from_secs(20), async {
                    s3_put_bytes(&self.http, cfg, &probe_key, probe_body, "text/plain", None)
                        .await?;
                    let head_size = s3_head_object(&self.http, cfg, &probe_key).await?;
                    let _ = s3_delete_object(&self.http, cfg, &probe_key).await;
                    if head_size != Some(18) {
                        return Err(AppError::Internal(
                            "S3 probe object size verification failed".into(),
                        ));
                    }
                    Ok::<(), AppError>(())
                })
                .await;
                let latency_ms = start.elapsed().as_millis() as u64;
                match probe_res {
                    Ok(Ok(())) => Ok(ConnectionTestResult {
                        ok: true,
                        backend_id: cfg.id.clone(),
                        kind: "s3".to_owned(),
                        latency_ms,
                        message: format!("PUT/HEAD/DELETE verified on bucket '{}'", cfg.bucket),
                    }),
                    Ok(Err(err)) => {
                        let raw = err.to_string();
                        let redacted = raw
                            .replace(&cfg.secret_access_key, "***")
                            .replace(&cfg.access_key_id, "***");
                        let msg: String = redacted.chars().take(240).collect();
                        Ok(ConnectionTestResult {
                            ok: false,
                            backend_id: cfg.id.clone(),
                            kind: "s3".to_owned(),
                            latency_ms,
                            message: msg,
                        })
                    }
                    Err(_) => Ok(ConnectionTestResult {
                        ok: false,
                        backend_id: cfg.id.clone(),
                        kind: "s3".to_owned(),
                        latency_ms,
                        message: "S3 connection probe timed out after 20s".to_owned(),
                    }),
                }
            }
        }
    }
}

/// Queue a failed remote delete for background retry so unreferenced objects never leak permanently.
pub fn enqueue_pending_delete(
    conn: &Connection,
    backend_id: &str,
    remote_key: &str,
    err_msg: &str,
) {
    if backend_id.is_empty() || backend_id == LOCAL_BACKEND_ID || remote_key.is_empty() {
        return;
    }
    let _ = conn.execute(
        "INSERT INTO pending_blob_deletes(backend_id, remote_key, attempts, last_error, created_at)
         VALUES(?1, ?2, 1, ?3, ?4)",
        params![backend_id, remote_key, err_msg, db::now_ms()],
    );
}

/// Process queued remote deletions (called periodically in a background task).
pub async fn drain_pending_deletes(db: &db::VaultDb, registry: &StorageRegistry) {
    let rows: Vec<(i64, String, String, i64)> = match db.read().and_then(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, backend_id, remote_key, attempts
             FROM pending_blob_deletes
             WHERE attempts < 20
             ORDER BY id ASC
             LIMIT 50",
        )?;
        let list = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(list)
    }) {
        Ok(list) => list,
        Err(_) => return,
    };

    for (row_id, backend_id, remote_key, attempts) in rows {
        let Ok(backend) = registry.get(&backend_id) else {
            let _ = db.write(|conn| {
                conn.execute("DELETE FROM pending_blob_deletes WHERE id = ?1", [row_id])?;
                Ok(())
            });
            continue;
        };
        match registry.delete(&backend, &remote_key).await {
            Ok(()) => {
                let _ = db.write(|conn| {
                    conn.execute("DELETE FROM pending_blob_deletes WHERE id = ?1", [row_id])?;
                    Ok(())
                });
            }
            Err(err) => {
                let msg = err.to_string();
                let _ = db.write(|conn| {
                    conn.execute(
                        "UPDATE pending_blob_deletes SET attempts = ?1, last_error = ?2 WHERE id = ?3",
                        params![attempts + 1, msg, row_id],
                    )?;
                    Ok(())
                });
            }
        }
    }
}

fn is_blocked_s3_hostname(host: &str) -> bool {
    host == "metadata.google.internal"
        || host == "metadata.goog"
        || host.ends_with(".metadata.google.internal")
        || host == "0.0.0.0"
        || host == "::"
}

fn is_blocked_s3_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o == [100, 100, 100, 200]
}

fn is_blocked_s3_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_s3_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                is_blocked_s3_ipv4(v4)
            } else {
                let s = v6.segments();
                v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                    || (s[0] & 0xffc0) == 0xfe80
                    || v6.is_unspecified()
                    || v6.is_multicast()
            }
        }
    }
}

/// Validate S3/R2 endpoint URLs: allow https:// and http:// (for self-hosted MinIO/NAS),
/// while strictly blocking cloud metadata endpoints (AWS/GCP/Alibaba IMDS) and embedded credentials.
pub fn validate_s3_endpoint(raw: &str) -> Result<Url, AppError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed =
        Url::parse(trimmed).map_err(|_| AppError::BadRequest("Invalid S3 endpoint URL".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::BadRequest(
            "S3 endpoint must use https:// or http://".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::BadRequest(
            "S3 endpoint URL must not contain embedded credentials".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::BadRequest("S3 endpoint is missing host".into()))?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if is_blocked_s3_hostname(&host) {
        return Err(AppError::BadRequest(
            "S3 endpoint host is blocked for security reasons".into(),
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_s3_ip(ip) {
            return Err(AppError::BadRequest(
                "S3 endpoint IP is blocked (metadata / link-local)".into(),
            ));
        }
    }
    Ok(parsed)
}

pub fn validate_region(raw: &str) -> Result<String, AppError> {
    let r = raw.trim();
    if r.is_empty() {
        return Ok("auto".to_owned());
    }
    if r.len() > 64 || !r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(AppError::BadRequest(
            "Invalid S3 region (expected 1-64 ASCII letters, digits, or hyphens)".into(),
        ));
    }
    Ok(r.to_owned())
}

pub fn validate_bucket_name(bucket: &str) -> Result<String, AppError> {
    let b = bucket.trim();
    if b.len() < 3
        || b.len() > 63
        || !b
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
        || b.starts_with('-')
        || b.ends_with('-')
        || b.contains("..")
    {
        return Err(AppError::BadRequest(
            "Bucket name must be 3–63 lowercase alphanumeric characters, hyphens, or dots".into(),
        ));
    }
    Ok(b.to_owned())
}

// =============================================================================
// AWS Signature Version 4 (SigV4) S3 / Cloudflare R2 Implementation
// =============================================================================

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sigv4_signing_key(secret: &str, date_stamp: &str, region: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

/// Percent-encode per AWS SigV4 URI encoding rules (RFC 3986 unreserved: A-Z a-z 0-9 - _ . ~).
fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for byte in input.as_bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && *byte == b'/');
        if keep {
            out.push(*byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

/// Convert UNIX timestamp seconds into UTC `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` without chrono dependency.
fn utc_amz_timestamps(unix_secs: i64) -> (String, String) {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil_from_days algorithm (valid for all proleptic Gregorian dates)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

fn now_utc_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    utc_amz_timestamps(secs)
}

fn build_s3_target(
    cfg: &S3BackendConfig,
    key: &str,
    override_host: Option<&str>,
) -> Result<(String, String, String), AppError> {
    let base = validate_s3_endpoint(&cfg.endpoint)?;
    let clean_key = key.trim_start_matches('/');
    let encoded_key = aws_uri_encode(clean_key, false);

    if let Some(custom) = override_host.map(str::trim).filter(|s| !s.is_empty()) {
        let host_url = if custom.starts_with("http://") || custom.starts_with("https://") {
            validate_s3_endpoint(custom)?
        } else {
            validate_s3_endpoint(&format!("https://{custom}"))?
        };
        let host_header = host_header_for_url(&host_url)?;
        let canonical_uri = if cfg.force_path_style {
            format!("/{}/{}", aws_uri_encode(&cfg.bucket, true), encoded_key)
        } else {
            format!("/{encoded_key}")
        };
        let full_url = format!("{}://{}{}", host_url.scheme(), host_header, canonical_uri);
        return Ok((full_url, host_header, canonical_uri));
    }

    let base_host = host_header_for_url(&base)?;
    if cfg.force_path_style {
        let canonical_uri = format!("/{}/{}", aws_uri_encode(&cfg.bucket, true), encoded_key);
        let full_url = format!("{}://{}{}", base.scheme(), base_host, canonical_uri);
        Ok((full_url, base_host, canonical_uri))
    } else {
        let vhost = format!("{}.{}", cfg.bucket, base_host);
        let canonical_uri = format!("/{encoded_key}");
        let full_url = format!("{}://{}{}", base.scheme(), vhost, canonical_uri);
        Ok((full_url, vhost, canonical_uri))
    }
}

fn host_header_for_url(url: &Url) -> Result<String, AppError> {
    let host = url
        .host_str()
        .ok_or_else(|| AppError::BadRequest("Endpoint missing host".into()))?;
    match url.port() {
        Some(port) => Ok(format!("{host}:{port}")),
        None => Ok(host.to_owned()),
    }
}

fn canonical_query_string(params: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn sign_s3_headers(
    cfg: &S3BackendConfig,
    method: &str,
    host: &str,
    canonical_uri: &str,
    query: &[(String, String)],
    payload_hash: &str,
    extra_headers: &[(&str, &str)],
) -> Result<HeaderMap, AppError> {
    let (date_stamp, amz_date) = now_utc_timestamps();
    let region = if cfg.region.trim().is_empty() {
        "auto"
    } else {
        cfg.region.trim()
    };

    let normalized_extra: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| {
            let norm_v = v.split_whitespace().collect::<Vec<_>>().join(" ");
            (k.trim().to_ascii_lowercase(), norm_v)
        })
        .collect();

    let mut headers_lower: Vec<(String, String)> = vec![
        ("host".to_owned(), host.to_owned()),
        ("x-amz-content-sha256".to_owned(), payload_hash.to_owned()),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    for (k, v) in &normalized_extra {
        headers_lower.push((k.clone(), v.clone()));
    }
    headers_lower.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers: String = headers_lower
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect();
    let signed_headers: String = headers_lower
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_qs = canonical_query_string(query);

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signing_key = sigv4_signing_key(&cfg.secret_access_key, &date_stamp, region);
    let signature = hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key_id
    );

    let mut map = HeaderMap::new();
    map.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date)
            .map_err(|_| AppError::Internal("Invalid date header".into()))?,
    );
    map.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(payload_hash)
            .map_err(|_| AppError::Internal("Invalid sha256 header".into()))?,
    );
    map.insert(
        reqwest::header::AUTHORIZATION,
        HeaderValue::from_str(&authorization)
            .map_err(|_| AppError::Internal("Invalid authorization header".into()))?,
    );
    for (k, v) in &normalized_extra {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| AppError::Internal("Invalid S3 header name".into()))?;
        let val = HeaderValue::from_str(v)
            .map_err(|_| AppError::Internal("Invalid S3 header value".into()))?;
        map.insert(name, val);
    }
    Ok(map)
}

pub fn s3_presign_get(
    cfg: &S3BackendConfig,
    key: &str,
    content_disposition: Option<&str>,
    content_type: Option<&str>,
) -> Result<String, AppError> {
    let (date_stamp, amz_date) = now_utc_timestamps();
    s3_presign_get_at(
        cfg,
        key,
        content_disposition,
        content_type,
        &date_stamp,
        &amz_date,
    )
}

fn s3_presign_get_at(
    cfg: &S3BackendConfig,
    key: &str,
    content_disposition: Option<&str>,
    content_type: Option<&str>,
    date_stamp: &str,
    amz_date: &str,
) -> Result<String, AppError> {
    let override_host = if cfg.public_download_host.trim().is_empty() {
        None
    } else {
        Some(cfg.public_download_host.as_str())
    };
    let (base_url, host, canonical_uri) = build_s3_target(cfg, key, override_host)?;
    let region = if cfg.region.trim().is_empty() {
        "auto"
    } else {
        cfg.region.trim()
    };
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let expires = cfg.presign_ttl_secs.clamp(30, 3600);

    let mut query = vec![
        ("X-Amz-Algorithm".to_owned(), "AWS4-HMAC-SHA256".to_owned()),
        (
            "X-Amz-Credential".to_owned(),
            format!("{}/{credential_scope}", cfg.access_key_id),
        ),
        ("X-Amz-Date".to_owned(), amz_date.to_owned()),
        ("X-Amz-Expires".to_owned(), expires.to_string()),
        ("X-Amz-SignedHeaders".to_owned(), "host".to_owned()),
    ];
    if let Some(disp) = content_disposition {
        query.push(("response-content-disposition".to_owned(), disp.to_owned()));
    }
    if let Some(ct) = content_type {
        query.push(("response-content-type".to_owned(), ct.to_owned()));
    }

    let canonical_qs = canonical_query_string(&query);
    let canonical_request =
        format!("GET\n{canonical_uri}\n{canonical_qs}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signing_key = sigv4_signing_key(&cfg.secret_access_key, date_stamp, region);
    let signature = hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    Ok(format!(
        "{base_url}?{canonical_qs}&X-Amz-Signature={signature}"
    ))
}

async fn s3_put_bytes(
    http: &reqwest::Client,
    cfg: &S3BackendConfig,
    key: &str,
    bytes: Vec<u8>,
    content_type: &str,
    precomputed_sha256: Option<&str>,
) -> Result<(), AppError> {
    let (url, host, canonical_uri) = build_s3_target(cfg, key, None)?;
    let hash = match precomputed_sha256 {
        Some(h) if !h.is_empty() => h.to_owned(),
        _ => sha256_hex(&bytes),
    };
    let headers = sign_s3_headers(
        cfg,
        "PUT",
        &host,
        &canonical_uri,
        &[],
        &hash,
        &[("content-type", content_type)],
    )?;
    let resp = http
        .put(&url)
        .headers(headers)
        .body(bytes)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("S3 PUT request failed: {e}")))?;
    if !resp.status().is_success() {
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "S3 PUT '{}' failed ({st}): {}",
            key,
            body.chars().take(300).collect::<String>()
        )));
    }
    Ok(())
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_owned())
}

async fn s3_put_file_multipart(
    http: &reqwest::Client,
    cfg: &S3BackendConfig,
    key: &str,
    src_path: &Path,
    content_type: &str,
) -> Result<(), AppError> {
    let (base_url, host, canonical_uri) = build_s3_target(cfg, key, None)?;
    let init_query = vec![("uploads".to_owned(), String::new())];
    let init_headers = sign_s3_headers(
        cfg,
        "POST",
        &host,
        &canonical_uri,
        &init_query,
        EMPTY_PAYLOAD_SHA256,
        &[("content-type", content_type)],
    )?;
    let init_resp = http
        .post(format!("{base_url}?uploads="))
        .headers(init_headers)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("S3 multipart initiate failed: {e}")))?;
    if !init_resp.status().is_success() {
        let st = init_resp.status();
        let body = init_resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "S3 multipart initiate failed ({st}): {}",
            body.chars().take(300).collect::<String>()
        )));
    }
    let init_xml = init_resp
        .text()
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let upload_id = extract_xml_tag(&init_xml, "UploadId")
        .ok_or_else(|| AppError::Internal("S3 multipart response missing UploadId".into()))?;

    let upload_result: Result<Vec<(u32, String)>, AppError> = async {
        let mut file = tokio::fs::File::open(src_path).await?;
        let mut parts = Vec::new();
        let mut part_num: u32 = 1;
        let mut buf = vec![0u8; MULTIPART_PART_BYTES];

        loop {
            let mut filled = 0;
            while filled < buf.len() {
                let n = file.read(&mut buf[filled..]).await?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let chunk = buf[..filled].to_vec();
            let part_hash = sha256_hex(&chunk);
            let q = vec![
                ("partNumber".to_owned(), part_num.to_string()),
                ("uploadId".to_owned(), upload_id.clone()),
            ];
            let qs = canonical_query_string(&q);
            let headers = sign_s3_headers(cfg, "PUT", &host, &canonical_uri, &q, &part_hash, &[])?;
            let resp = http
                .put(format!("{base_url}?{qs}"))
                .headers(headers)
                .body(chunk)
                .send()
                .await
                .map_err(|e| {
                    AppError::Internal(format!("S3 upload part {part_num} failed: {e}"))
                })?;
            if !resp.status().is_success() {
                let st = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(AppError::Internal(format!(
                    "S3 upload part {part_num} failed ({st}): {}",
                    body.chars().take(300).collect::<String>()
                )));
            }
            let etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .trim()
                .to_owned();
            parts.push((part_num, etag));
            part_num += 1;
        }
        Ok(parts)
    }
    .await;

    let parts = match upload_result {
        Ok(p) => p,
        Err(err) => {
            let abort_q = vec![("uploadId".to_owned(), upload_id.clone())];
            let qs = canonical_query_string(&abort_q);
            if let Ok(hdrs) = sign_s3_headers(
                cfg,
                "DELETE",
                &host,
                &canonical_uri,
                &abort_q,
                EMPTY_PAYLOAD_SHA256,
                &[],
            ) {
                let _ = http
                    .delete(format!("{base_url}?{qs}"))
                    .headers(hdrs)
                    .send()
                    .await;
            }
            return Err(err);
        }
    };

    let mut xml = String::from("<CompleteMultipartUpload>");
    for (num, etag) in parts {
        xml.push_str(&format!(
            "<Part><PartNumber>{num}</PartNumber><ETag>{etag}</ETag></Part>"
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    let complete_hash = sha256_hex(xml.as_bytes());
    let complete_q = vec![("uploadId".to_owned(), upload_id.clone())];
    let complete_qs = canonical_query_string(&complete_q);
    let complete_hdrs = sign_s3_headers(
        cfg,
        "POST",
        &host,
        &canonical_uri,
        &complete_q,
        &complete_hash,
        &[("content-type", "application/xml")],
    )?;
    let complete_resp = match http
        .post(format!("{base_url}?{complete_qs}"))
        .headers(complete_hdrs)
        .body(xml)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            abort_s3_multipart(http, cfg, &base_url, &host, &canonical_uri, &upload_id).await;
            return Err(AppError::Internal(format!(
                "S3 multipart complete failed: {e}"
            )));
        }
    };
    if !complete_resp.status().is_success() {
        let st = complete_resp.status();
        let body = complete_resp.text().await.unwrap_or_default();
        abort_s3_multipart(http, cfg, &base_url, &host, &canonical_uri, &upload_id).await;
        return Err(AppError::Internal(format!(
            "S3 multipart complete failed ({st}): {}",
            body.chars().take(300).collect::<String>()
        )));
    }
    Ok(())
}

async fn abort_s3_multipart(
    http: &reqwest::Client,
    cfg: &S3BackendConfig,
    base_url: &str,
    host: &str,
    canonical_uri: &str,
    upload_id: &str,
) {
    let abort_q = vec![("uploadId".to_owned(), upload_id.to_owned())];
    let qs = canonical_query_string(&abort_q);
    if let Ok(hdrs) = sign_s3_headers(
        cfg,
        "DELETE",
        host,
        canonical_uri,
        &abort_q,
        EMPTY_PAYLOAD_SHA256,
        &[],
    ) {
        let _ = http
            .delete(format!("{base_url}?{qs}"))
            .timeout(Duration::from_secs(20))
            .headers(hdrs)
            .send()
            .await;
    }
}

fn normalize_single_range_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("bytes=")
        .or_else(|| trimmed.strip_prefix("BYTES="))?;
    if rest.contains(',') {
        return None;
    }
    let (start_s, end_s) = rest.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() && end_s.is_empty() {
        return None;
    }
    if !start_s.is_empty() && start_s.parse::<u64>().is_err() {
        return None;
    }
    if !end_s.is_empty() && end_s.parse::<u64>().is_err() {
        return None;
    }
    Some(format!("bytes={start_s}-{end_s}"))
}

async fn s3_head_object(
    http: &reqwest::Client,
    cfg: &S3BackendConfig,
    key: &str,
) -> Result<Option<u64>, AppError> {
    let (url, host, canonical_uri) = build_s3_target(cfg, key, None)?;
    let headers = sign_s3_headers(
        cfg,
        "HEAD",
        &host,
        &canonical_uri,
        &[],
        EMPTY_PAYLOAD_SHA256,
        &[],
    )?;
    let resp = http
        .head(&url)
        .timeout(Duration::from_secs(20))
        .headers(headers)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("S3 HEAD request failed: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(AppError::Internal(format!(
            "S3 HEAD '{}' failed ({})",
            key,
            resp.status()
        )));
    }
    let len = resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    Ok(Some(len))
}

async fn s3_get_bytes(
    http: &reqwest::Client,
    cfg: &S3BackendConfig,
    key: &str,
) -> Result<Option<(Vec<u8>, Option<String>)>, AppError> {
    let (url, host, canonical_uri) = build_s3_target(cfg, key, None)?;
    let headers = sign_s3_headers(
        cfg,
        "GET",
        &host,
        &canonical_uri,
        &[],
        EMPTY_PAYLOAD_SHA256,
        &[],
    )?;
    let resp = http
        .get(&url)
        .headers(headers)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("S3 GET request failed: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(AppError::Internal(format!(
            "S3 GET '{}' failed ({})",
            key,
            resp.status()
        )));
    }
    if let Some(cl) = resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
    {
        if cl > MAX_S3_GET_BYTES as u64 {
            return Err(AppError::PayloadTooLarge(format!(
                "S3 object '{}' exceeds {} byte inline read limit",
                key, MAX_S3_GET_BYTES
            )));
        }
    }
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let mut data = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| AppError::Internal(format!("S3 GET body failed: {e}")))?;
        if data.len().saturating_add(chunk.len()) > MAX_S3_GET_BYTES {
            return Err(AppError::PayloadTooLarge(format!(
                "S3 object '{}' exceeds {} byte inline read limit",
                key, MAX_S3_GET_BYTES
            )));
        }
        data.extend_from_slice(&chunk);
    }
    Ok(Some((data, ct)))
}

async fn s3_get_stream(
    http: &reqwest::Client,
    cfg: &S3BackendConfig,
    key: &str,
    range_header: Option<&str>,
) -> Result<Option<S3StreamResponse>, AppError> {
    let (url, host, canonical_uri) = build_s3_target(cfg, key, None)?;
    let normalized_range = range_header.and_then(normalize_single_range_header);
    let extra: Vec<(&str, &str)> = normalized_range
        .as_deref()
        .map(|r| vec![("range", r)])
        .unwrap_or_default();
    let headers = sign_s3_headers(
        cfg,
        "GET",
        &host,
        &canonical_uri,
        &[],
        EMPTY_PAYLOAD_SHA256,
        &extra,
    )?;
    let resp = http
        .get(&url)
        .headers(headers)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("S3 GET stream failed: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let status = resp.status().as_u16();
    if status == 416 {
        let content_range = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let empty: ByteStream = Box::pin(futures_util::stream::empty());
        return Ok(Some(S3StreamResponse {
            status: 416,
            content_length: Some(0),
            content_range,
            content_type: None,
            etag: None,
            stream: empty,
        }));
    }
    if status != 200 && status != 206 {
        return Err(AppError::Internal(format!(
            "S3 GET stream '{}' failed ({status})",
            key
        )));
    }
    let content_length = resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let content_range = resp
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let etag = resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let stream: ByteStream = Box::pin(
        resp.bytes_stream()
            .map(|res| res.map_err(|e| std::io::Error::other(e.to_string()))),
    );
    Ok(Some(S3StreamResponse {
        status,
        content_length,
        content_range,
        content_type,
        etag,
        stream,
    }))
}

async fn s3_delete_object(
    http: &reqwest::Client,
    cfg: &S3BackendConfig,
    key: &str,
) -> Result<(), AppError> {
    let (url, host, canonical_uri) = build_s3_target(cfg, key, None)?;
    let headers = sign_s3_headers(
        cfg,
        "DELETE",
        &host,
        &canonical_uri,
        &[],
        EMPTY_PAYLOAD_SHA256,
        &[],
    )?;
    let resp = http
        .delete(&url)
        .timeout(Duration::from_secs(20))
        .headers(headers)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("S3 DELETE request failed: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
        return Ok(());
    }
    let st = resp.status();
    let body = resp.text().await.unwrap_or_default();
    Err(AppError::Internal(format!(
        "S3 DELETE '{}' failed ({st}): {}",
        key,
        body.chars().take(300).collect::<String>()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamps_match_known_epoch_dates() {
        assert_eq!(
            utc_amz_timestamps(0),
            ("19700101".to_owned(), "19700101T000000Z".to_owned())
        );
        // 2013-05-24T00:00:00Z (AWS SigV4 reference vector date)
        assert_eq!(
            utc_amz_timestamps(1_369_353_600),
            ("20130524".to_owned(), "20130524T000000Z".to_owned())
        );
    }

    #[test]
    fn sigv4_presign_produces_deterministic_rfc_compliant_url() {
        let cfg = S3BackendConfig {
            id: "r2-prod".to_owned(),
            name: "Cloudflare R2".to_owned(),
            endpoint: "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com"
                .to_owned(),
            region: "auto".to_owned(),
            bucket: "omnivault-books".to_owned(),
            key_prefix: "".to_owned(),
            force_path_style: true,
            delivery_mode: "presign_redirect".to_owned(),
            presign_ttl_secs: 120,
            public_download_host: "".to_owned(),
            access_key_id: "AKIAEXAMPLE".to_owned(),
            secret_access_key: "secret-example-key".to_owned(),
            enabled: true,
        };
        let url = s3_presign_get_at(
            &cfg,
            "blobs/ab/abcdef1234.epub",
            Some("attachment; filename=\"book.epub\""),
            Some("application/epub+zip"),
            "20261206",
            "20261206T020000Z",
        )
        .unwrap();
        assert!(url.starts_with(
            "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/omnivault-books/blobs/ab/abcdef1234.epub?"
        ));
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url.contains("X-Amz-Expires=120"));
        assert!(url.contains("response-content-disposition="));
        assert!(url.contains("X-Amz-Signature="));
    }

    #[test]
    fn endpoint_validator_blocks_metadata_and_allows_r2_and_local_minio() {
        assert!(validate_s3_endpoint("https://acct.r2.cloudflarestorage.com").is_ok());
        assert!(validate_s3_endpoint("http://127.0.0.1:9000").is_ok());
        assert!(validate_s3_endpoint("http://169.254.169.254").is_err());
        assert!(validate_s3_endpoint("http://100.100.100.200").is_err());
        assert!(validate_s3_endpoint("http://[::ffff:100.100.100.200]").is_err());
        assert!(validate_s3_endpoint("http://[::ffff:169.254.169.254]").is_err());
        assert!(validate_s3_endpoint("http://[fd00:ec2::254]").is_err());
        assert!(validate_s3_endpoint("http://metadata.google.internal").is_err());
        assert!(validate_s3_endpoint("http://user:pass@127.0.0.1:9000").is_err());
        assert!(validate_s3_endpoint("file:///etc/passwd").is_err());
        assert_eq!(validate_region("us-east-1").unwrap(), "us-east-1");
        assert_eq!(validate_region("").unwrap(), "auto");
        assert!(validate_region("us-east-1/evil").is_err());
        assert_eq!(
            normalize_single_range_header("bytes=0-1023").as_deref(),
            Some("bytes=0-1023")
        );
        assert_eq!(normalize_single_range_header("bytes=0-10, 20-30"), None);
    }
}

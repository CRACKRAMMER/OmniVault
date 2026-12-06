use crate::{error::AppError, file_ops};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};
use std::{io::Write, path::Path};

pub const MASTER_KEY_FILENAME: &str = ".storage-master.key";
const ENC_PREFIX: &str = "enc:v1:";

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn parse_key_material(raw: &str) -> Result<[u8; 32], AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Storage master key must not be empty".into(),
        ));
    }
    if let Some(hex_bytes) = decode_hex_32(trimmed) {
        return Ok(hex_bytes);
    }
    if let Ok(decoded) = B64.decode(trimmed) {
        if decoded.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return Ok(out);
        }
    }
    if trimmed.len() < 16 {
        return Err(AppError::BadRequest(
            "OMNI_STORAGE_MASTER_KEY must be a 64-char hex key, 32-byte base64 key, or passphrase >= 16 chars"
                .into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"omnivault:storage-master-key:v1:");
    hasher.update(trimmed.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Resolve the 256-bit master key for encrypting S3/R2 storage pool credentials at rest.
/// Priority:
/// 1. `OMNI_STORAGE_MASTER_KEY` environment variable (recommended in production so backups never touch the key)
/// 2. `<storage_dir>/.storage-master.key` (auto-created with 0600 permissions for zero-config self-hosting)
pub fn load_or_create_master_key(
    storage_dir: &Path,
    env_override: Option<&str>,
) -> Result<[u8; 32], AppError> {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_key_material(raw);
    }

    let key_path = file_ops::checked_path(storage_dir, Path::new(MASTER_KEY_FILENAME))?;
    if key_path.exists() {
        let content = std::fs::read_to_string(&key_path)?;
        return parse_key_material(&content);
    }

    let mut key = [0u8; 32];
    getrandom::fill(&mut key)
        .map_err(|e| AppError::Internal(format!("OS RNG failure generating master key: {e}")))?;
    let hex = encode_hex(&key);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&key_path) {
        Ok(mut f) => {
            f.write_all(hex.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let content = std::fs::read_to_string(&key_path)?;
            parse_key_material(&content)
        }
        Err(e) => Err(e.into()),
    }
}

pub fn encrypt_secret(key: &[u8; 32], plaintext: &str) -> Result<String, AppError> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AppError::Internal("Invalid AES-256-GCM key".into()))?;
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| AppError::Internal(format!("OS RNG failure: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| AppError::Internal("Secret encryption failed".into()))?;

    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(format!("{ENC_PREFIX}{}", B64.encode(combined)))
}

pub fn decrypt_secret(key: &[u8; 32], encoded: &str) -> Result<String, AppError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let payload = trimmed.strip_prefix(ENC_PREFIX).ok_or_else(|| {
        AppError::Internal("Encrypted secret payload has unsupported format".into())
    })?;
    let raw = B64
        .decode(payload)
        .map_err(|_| AppError::Internal("Encrypted secret payload is invalid base64".into()))?;
    if raw.len() < 12 + 16 {
        return Err(AppError::Internal(
            "Encrypted secret payload is truncated".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = raw.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AppError::Internal("Invalid AES-256-GCM key".into()))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| {
            AppError::Internal(
                "Failed to decrypt storage credential (check OMNI_STORAGE_MASTER_KEY)".into(),
            )
        })?;
    String::from_utf8(plaintext)
        .map_err(|_| AppError::Internal("Decrypted credential is not valid UTF-8".into()))
}

pub fn mask_access_key(access_key: &str) -> String {
    let chars: Vec<char> = access_key.trim().chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    if chars.len() <= 8 {
        return "••••••••".to_owned();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_aes256_gcm_credentials_and_rejects_wrong_key() {
        let key_a =
            parse_key_material("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap();
        let key_b =
            parse_key_material("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
                .unwrap();

        let enc = encrypt_secret(&key_a, "super-secret-r2-token-value").unwrap();
        assert!(enc.starts_with(ENC_PREFIX));
        assert!(!enc.contains("super-secret"));

        let dec = decrypt_secret(&key_a, &enc).unwrap();
        assert_eq!(dec, "super-secret-r2-token-value");
        assert!(decrypt_secret(&key_b, &enc).is_err());
        assert_eq!(mask_access_key("ab12cd34ef56gh78"), "ab12••••gh78");
        assert_eq!(mask_access_key("short"), "••••••••");
    }
}

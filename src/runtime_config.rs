use crate::{db, error::AppError};
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::RwLock};

pub const KEY_SERVER_NAME: &str = "server_name";
pub const KEY_PUBLIC_CATALOG: &str = "public_catalog";
pub const KEY_BACKUP_RETENTION: &str = "backup_retention";
pub const KEY_DEFAULT_LIBRARY_MAX_BOOKS: &str = "default_library_max_books";
pub const KEY_DEFAULT_LIBRARY_MAX_BYTES: &str = "default_library_max_bytes";

pub const ALL_SETTING_KEYS: &[&str] = &[
    KEY_SERVER_NAME,
    KEY_PUBLIC_CATALOG,
    KEY_BACKUP_RETENTION,
    KEY_DEFAULT_LIBRARY_MAX_BOOKS,
    KEY_DEFAULT_LIBRARY_MAX_BYTES,
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EffectiveSettings {
    pub server_name: String,
    pub public_catalog: bool,
    pub backup_retention: usize,
    pub default_library_max_books: i64,
    pub default_library_max_bytes: i64,
}

#[derive(Debug, Clone)]
struct RuntimeInner {
    effective: EffectiveSettings,
    overrides: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct RuntimeSettings {
    defaults: EffectiveSettings,
    inner: RwLock<RuntimeInner>,
}

impl RuntimeSettings {
    pub fn new(defaults: EffectiveSettings, conn: &Connection) -> Result<Self, AppError> {
        let store = Self {
            inner: RwLock::new(RuntimeInner {
                effective: defaults.clone(),
                overrides: BTreeMap::new(),
            }),
            defaults,
        };
        store.reload(conn)?;
        Ok(store)
    }

    pub fn reload(&self, conn: &Connection) -> Result<(), AppError> {
        let mut stmt = conn.prepare("SELECT key, value FROM server_settings")?;
        let mut map = BTreeMap::new();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (k, v) = row?;
            if ALL_SETTING_KEYS.contains(&k.as_str()) {
                map.insert(k, v);
            }
        }

        let mut eff = self.defaults.clone();
        if let Some(v) = map.get(KEY_SERVER_NAME) {
            let trimmed = v.trim();
            if !trimmed.is_empty()
                && trimmed.chars().count() <= 80
                && !trimmed.chars().any(char::is_control)
            {
                eff.server_name = trimmed.to_owned();
            }
        }
        if let Some(v) = map.get(KEY_PUBLIC_CATALOG) {
            if let Some(b) = parse_bool(v) {
                eff.public_catalog = b;
            }
        }
        if let Some(v) = map.get(KEY_BACKUP_RETENTION) {
            if let Ok(n) = v.trim().parse::<usize>() {
                eff.backup_retention = n.clamp(1, 100);
            }
        }
        if let Some(v) = map.get(KEY_DEFAULT_LIBRARY_MAX_BOOKS) {
            if let Ok(n) = v.trim().parse::<i64>() {
                if (0..=100_000).contains(&n) {
                    eff.default_library_max_books = n;
                }
            }
        }
        if let Some(v) = map.get(KEY_DEFAULT_LIBRARY_MAX_BYTES) {
            if let Ok(n) = v.trim().parse::<i64>() {
                if (0..=100 * 1024 * 1024 * 1024).contains(&n) {
                    eff.default_library_max_bytes = n;
                }
            }
        }

        if let Ok(mut guard) = self.inner.write() {
            guard.effective = eff;
            guard.overrides = map;
        }
        Ok(())
    }

    pub fn snapshot(&self) -> EffectiveSettings {
        self.inner
            .read()
            .map(|g| g.effective.clone())
            .unwrap_or_else(|_| self.defaults.clone())
    }

    pub fn defaults(&self) -> &EffectiveSettings {
        &self.defaults
    }

    pub fn overridden_keys(&self) -> Vec<String> {
        self.inner
            .read()
            .map(|g| g.overrides.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn server_name(&self) -> String {
        self.inner
            .read()
            .map(|g| g.effective.server_name.clone())
            .unwrap_or_else(|_| self.defaults.server_name.clone())
    }

    pub fn public_catalog(&self) -> bool {
        self.inner
            .read()
            .map(|g| g.effective.public_catalog)
            .unwrap_or(self.defaults.public_catalog)
    }

    pub fn backup_retention(&self) -> usize {
        self.inner
            .read()
            .map(|g| g.effective.backup_retention)
            .unwrap_or(self.defaults.backup_retention)
    }

    pub fn default_library_max_books(&self) -> i64 {
        self.inner
            .read()
            .map(|g| g.effective.default_library_max_books)
            .unwrap_or(self.defaults.default_library_max_books)
    }

    pub fn default_library_max_bytes(&self) -> i64 {
        self.inner
            .read()
            .map(|g| g.effective.default_library_max_bytes)
            .unwrap_or(self.defaults.default_library_max_bytes)
    }

    pub fn persist_override(
        conn: &Connection,
        key: &str,
        value: &str,
        updated_by: &str,
    ) -> Result<(), AppError> {
        conn.execute(
            "INSERT INTO server_settings(key, value, updated_at, updated_by)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(key) DO UPDATE SET
               value = excluded.value,
               updated_at = excluded.updated_at,
               updated_by = excluded.updated_by",
            params![key, value, db::now_ms(), updated_by],
        )?;
        Ok(())
    }

    pub fn delete_override(conn: &Connection, key: Option<&str>) -> Result<(), AppError> {
        match key {
            Some(k) => {
                conn.execute("DELETE FROM server_settings WHERE key = ?1", [k])?;
            }
            None => {
                conn.execute("DELETE FROM server_settings", [])?;
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        let (effective, overridden_keys) = self
            .inner
            .read()
            .map(|g| (g.effective.clone(), g.overrides.keys().cloned().collect()))
            .unwrap_or_else(|_| (self.defaults.clone(), Vec::new()));
        json!({
            "effective": effective,
            "env_defaults": self.defaults(),
            "overridden_keys": overridden_keys,
        })
    }
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_settings_overlay_and_reset_work() {
        let dir = std::env::temp_dir().join(format!(
            "omnivault-rt-cfg-{}-{}",
            std::process::id(),
            db::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vdb = db::VaultDb::open(&dir).unwrap();
        let defaults = EffectiveSettings {
            server_name: "OmniVault".to_owned(),
            public_catalog: false,
            backup_retention: 10,
            default_library_max_books: db::DEFAULT_LIBRARY_MAX_BOOKS,
            default_library_max_bytes: db::DEFAULT_LIBRARY_MAX_BYTES,
        };
        let rt = {
            let conn = vdb.read().unwrap();
            RuntimeSettings::new(defaults.clone(), &conn).unwrap()
        };
        assert_eq!(rt.server_name(), "OmniVault");
        assert!(!rt.public_catalog());
        assert!(rt.overridden_keys().is_empty());

        vdb.write(|conn| {
            RuntimeSettings::persist_override(conn, KEY_SERVER_NAME, "My Study Vault", "admin")?;
            RuntimeSettings::persist_override(conn, KEY_PUBLIC_CATALOG, "true", "admin")?;
            RuntimeSettings::persist_override(conn, KEY_BACKUP_RETENTION, "24", "admin")?;
            rt.reload(conn)?;
            Ok(())
        })
        .unwrap();

        assert_eq!(rt.server_name(), "My Study Vault");
        assert!(rt.public_catalog());
        assert_eq!(rt.backup_retention(), 24);
        assert_eq!(rt.overridden_keys().len(), 3);

        vdb.write(|conn| {
            RuntimeSettings::delete_override(conn, Some(KEY_PUBLIC_CATALOG))?;
            rt.reload(conn)?;
            Ok(())
        })
        .unwrap();
        assert!(!rt.public_catalog());
        assert_eq!(rt.overridden_keys().len(), 2);

        vdb.write(|conn| {
            RuntimeSettings::delete_override(conn, None)?;
            rt.reload(conn)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(rt.snapshot(), defaults);
        assert!(rt.overridden_keys().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

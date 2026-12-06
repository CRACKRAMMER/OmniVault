use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibraryInfo {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub visibility: String,
    pub sort_order: i64,
    pub book_count: i64,
    #[serde(default)]
    pub allow_client_upload: bool,
    #[serde(default)]
    pub can_upload: bool,
    #[serde(default)]
    pub max_books: i64,
    #[serde(default)]
    pub max_bytes: i64,
    #[serde(default)]
    pub used_bytes: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminLibraryRow {
    #[serde(flatten)]
    pub library: LibraryInfo,
    pub grant_count: i64,
    pub can_manage: bool,
    #[serde(default)]
    pub storage_backend_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibraryGrantInfo {
    pub library_id: String,
    pub user_id: Option<String>,
    pub email: String,
    pub name: String,
    pub role: String,
    pub is_pending_email: bool,
    pub granted_by: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserLibraryGrant {
    pub library_id: String,
    pub library_name: String,
    pub library_visibility: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserInfo {
    pub id: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub last_seen_at: i64,
    #[serde(default)]
    pub grants: Vec<UserLibraryGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogBook {
    pub id: String,
    pub book_key: String,
    pub content_hash: String,
    pub format: String,
    pub filename: String,
    pub title: String,
    pub author: String,
    pub description: String,
    pub page_count: Option<i64>,
    pub size: u64,
    pub has_cover: bool,
    pub cover_mime: String,
    pub tags: Vec<String>,
    pub metadata_error: String,
    pub visibility: String,
    pub owner_id: String,
    #[serde(default)]
    pub library_ids: Vec<String>,
    pub can_edit: bool,
    pub can_delete: bool,
    pub uploaded_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminBookRow {
    #[serde(flatten)]
    pub book: CatalogBook,
    pub owner_name: String,
    pub blob_relpath: String,
    #[serde(default)]
    pub storage_backend_id: String,
    pub has_custom_cover: bool,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSessionInfo {
    pub id: String,
    pub user_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_email: String,
    pub device_name: String,
    pub platform: String,
    pub scope: String,
    #[serde(default)]
    pub library_ids: Vec<String>,
    pub created_at: i64,
    pub last_seen_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub sort_order: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookStateRecord {
    pub book_key: String,
    pub reading_status: String,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressRecord {
    pub book_key: String,
    pub locator: Value,
    pub percentage: f64,
    pub device_id: String,
    pub device_name: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnotationRecord {
    pub id: String,
    pub book_key: String,
    pub kind: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub quote: String,
    #[serde(default)]
    pub note: String,
    pub locator: Value,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadingSessionRecord {
    pub id: String,
    pub book_key: String,
    pub date_key: String,
    pub duration_sec: i64,
    pub started_at: i64,
    pub ended_at: i64,
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreferencesRecord {
    pub preferences: Value,
    pub updated_at: i64,
}

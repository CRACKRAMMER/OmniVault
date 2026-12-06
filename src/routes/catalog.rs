use crate::{auth::Principal, error::AppError, storage, AppState};
use axum::{
    extract::{Query, State},
    Extension, Json,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize, Default)]
pub struct ScanQuery {
    #[serde(default)]
    pub deep: bool,
}

/// `POST /admin/api/scan` — requires fine-grained `vault:scan` permission.
pub async fn admin_scan(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<ScanQuery>,
) -> Result<Json<storage::ScanReport>, AppError> {
    principal.require_perm("vault:scan")?;
    let deep = query.deep;
    let report = tokio::task::spawn_blocking(move || {
        storage::scan_with_mode(&state.db, &state.storage_dir, deep)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(report))
}

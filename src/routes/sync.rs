use crate::{
    auth::Principal,
    db,
    error::AppError,
    models::{
        AnnotationRecord, BookStateRecord, CollectionRecord, PreferencesRecord, ProgressRecord,
        ReadingSessionRecord,
    },
    AppState,
};
use axum::{extract::State, Extension, Json};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashSet, sync::Arc};

const FUTURE_CLOCK_SKEW_TOLERANCE_MS: i64 = 60_000;
const DEFAULT_SYNC_LIMIT: usize = 500;
const MAX_SYNC_LIMIT: usize = 2000;

#[derive(Deserialize, Default)]
pub struct IncomingSyncChanges {
    #[serde(default)]
    pub collections: Vec<CollectionRecord>,
    #[serde(default)]
    pub book_states: Vec<BookStateRecord>,
    #[serde(default, alias = "progress")]
    pub reading_progress: Vec<ProgressRecord>,
    #[serde(default)]
    pub annotations: Vec<AnnotationRecord>,
    #[serde(default)]
    pub reading_sessions: Vec<ReadingSessionRecord>,
    #[serde(default)]
    pub preferences: Option<PreferencesRecord>,
}

#[derive(Deserialize)]
pub struct SyncRequest {
    pub since_seq: i64,
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub changes: IncomingSyncChanges,
}

#[derive(Serialize)]
pub struct OutgoingSyncDeltas {
    pub collections: Vec<CollectionRecord>,
    pub book_states: Vec<BookStateRecord>,
    pub reading_progress: Vec<ProgressRecord>,
    pub annotations: Vec<AnnotationRecord>,
    pub reading_sessions: Vec<ReadingSessionRecord>,
    pub preferences: Option<PreferencesRecord>,
}

#[derive(Serialize)]
pub struct SyncResponse {
    pub head_seq: i64,
    pub has_more: bool,
    pub catalog_version: String,
    pub public_catalog_seq: i64,
    pub user_catalog_seq: i64,
    pub server_time: i64,
    pub deltas: OutgoingSyncDeltas,
}

/// `POST /protocol/v1/sync` — per-user monotonic cursor delta sync with:
/// - Strict isolation by `principal.user_id`
/// - Paginated pull via `limit` + `has_more` with mathematically gap-free `cutoff_seq`
/// - O(1) composite `catalog_version` (`public_catalog_seq:user_catalog_seq`)
/// - No-echo snapshot before applying incoming writes
/// - Clock clamping (`server_now + 60s`) & LWW conflict winner echo
/// - Idempotent `reading_sessions` merge (`MAX(duration_sec)` & `MAX(ended_at)`)
pub async fn handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<SyncRequest>,
) -> Result<Json<SyncResponse>, AppError> {
    principal.require_perm("sync:rw")?;

    if req.since_seq < 0
        || req.device_id.trim().is_empty()
        || req.device_id.len() > 128
        || req.device_name.len() > 128
    {
        return Err(AppError::BadRequest("Invalid sync request envelope".into()));
    }
    validate_incoming(&req.changes)?;

    let limit = req
        .limit
        .unwrap_or(DEFAULT_SYNC_LIMIT)
        .clamp(1, MAX_SYNC_LIMIT);
    let fetch_limit = (limit + 1) as i64;
    let user_id = principal.user_id.clone();

    let response = tokio::task::spawn_blocking(move || {
        state.db.write(|conn| {
            let tx = conn.transaction()?;
            db::ensure_user_clock(&tx, &user_id)?;

            let server_now = db::now_ms();
            let max_client_ts = server_now + FUTURE_CLOCK_SKEW_TOLERANCE_MS;
            let clamp_ts = |ts: i64| ts.min(max_client_ts);
            let since = req.since_seq;

            // Snapshot remote rows strictly BEFORE applying incoming writes (zero echo).
            let raw_cols: Vec<(CollectionRecord, i64)> = tx
                .prepare(
                    "SELECT id, name, description, sort_order, updated_at, deleted_at, seq
                     FROM sync_collections
                     WHERE user_id = ?1 AND seq > ?2
                     ORDER BY seq ASC LIMIT ?3",
                )?
                .query_map(params![user_id, since, fetch_limit], |r| {
                    Ok((
                        CollectionRecord {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            description: r.get(2)?,
                            sort_order: r.get(3)?,
                            updated_at: r.get(4)?,
                            deleted_at: r.get(5)?,
                        },
                        r.get(6)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let raw_states: Vec<(BookStateRecord, i64)> = tx
                .prepare(
                    "SELECT book_key, reading_status, collection_ids_json, updated_at, seq
                     FROM sync_book_states
                     WHERE user_id = ?1 AND seq > ?2
                     ORDER BY seq ASC LIMIT ?3",
                )?
                .query_map(params![user_id, since, fetch_limit], |r| {
                    let cols_json: String = r.get(2)?;
                    Ok((
                        BookStateRecord {
                            book_key: r.get(0)?,
                            reading_status: r.get(1)?,
                            collection_ids: serde_json::from_str(&cols_json).unwrap_or_default(),
                            updated_at: r.get(3)?,
                        },
                        r.get(4)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let raw_progress: Vec<(ProgressRecord, i64)> = tx
                .prepare(
                    "SELECT book_key, locator_json, percentage, device_id, device_name, updated_at, seq
                     FROM sync_progress
                     WHERE user_id = ?1 AND seq > ?2
                     ORDER BY seq ASC LIMIT ?3",
                )?
                .query_map(params![user_id, since, fetch_limit], |r| {
                    let loc_str: String = r.get(1)?;
                    Ok((
                        ProgressRecord {
                            book_key: r.get(0)?,
                            locator: serde_json::from_str(&loc_str).unwrap_or(Value::Null),
                            percentage: r.get(2)?,
                            device_id: r.get(3)?,
                            device_name: r.get(4)?,
                            updated_at: r.get(5)?,
                        },
                        r.get(6)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let raw_anns: Vec<(AnnotationRecord, i64)> = tx
                .prepare(
                    "SELECT id, book_key, kind, color, quote, note, locator_json, created_at, updated_at, deleted_at, seq
                     FROM sync_annotations
                     WHERE user_id = ?1 AND seq > ?2
                     ORDER BY seq ASC LIMIT ?3",
                )?
                .query_map(params![user_id, since, fetch_limit], |r| {
                    let loc_str: String = r.get(6)?;
                    Ok((
                        AnnotationRecord {
                            id: r.get(0)?,
                            book_key: r.get(1)?,
                            kind: r.get(2)?,
                            color: r.get(3)?,
                            quote: r.get(4)?,
                            note: r.get(5)?,
                            locator: serde_json::from_str(&loc_str).unwrap_or(Value::Null),
                            created_at: r.get(7)?,
                            updated_at: r.get(8)?,
                            deleted_at: r.get(9)?,
                        },
                        r.get(10)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let raw_sessions: Vec<(ReadingSessionRecord, i64)> = tx
                .prepare(
                    "SELECT id, book_key, date_key, duration_sec, started_at, ended_at, device_id, seq
                     FROM sync_reading_sessions
                     WHERE user_id = ?1 AND seq > ?2
                     ORDER BY seq ASC LIMIT ?3",
                )?
                .query_map(params![user_id, since, fetch_limit], |r| {
                    Ok((
                        ReadingSessionRecord {
                            id: r.get(0)?,
                            book_key: r.get(1)?,
                            date_key: r.get(2)?,
                            duration_sec: r.get(3)?,
                            started_at: r.get(4)?,
                            ended_at: r.get(5)?,
                            device_id: r.get(6)?,
                        },
                        r.get(7)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let raw_pref: Option<(PreferencesRecord, i64)> = tx
                .query_row(
                    "SELECT preferences_json, updated_at, seq FROM sync_preferences WHERE user_id = ?1 AND seq > ?2",
                    params![user_id, since],
                    |r| {
                        let pref_str: String = r.get(0)?;
                        Ok((
                            PreferencesRecord {
                                preferences: serde_json::from_str(&pref_str).unwrap_or(Value::Null),
                                updated_at: r.get(1)?,
                            },
                            r.get(2)?,
                        ))
                    },
                )
                .optional()?;

            // Determine safe pagination cutoff across all entity tables so zero rows are ever skipped.
            let mut cutoff_seq: Option<i64> = None;
            let mut consider_truncated = |rows_len: usize, last_included_seq: Option<i64>| {
                if rows_len > limit {
                    if let Some(seq) = last_included_seq {
                        cutoff_seq = Some(cutoff_seq.map_or(seq, |cur| cur.min(seq)));
                    }
                }
            };
            consider_truncated(raw_cols.len(), raw_cols.get(limit.saturating_sub(1)).map(|x| x.1));
            consider_truncated(raw_states.len(), raw_states.get(limit.saturating_sub(1)).map(|x| x.1));
            consider_truncated(raw_progress.len(), raw_progress.get(limit.saturating_sub(1)).map(|x| x.1));
            consider_truncated(raw_anns.len(), raw_anns.get(limit.saturating_sub(1)).map(|x| x.1));
            consider_truncated(raw_sessions.len(), raw_sessions.get(limit.saturating_sub(1)).map(|x| x.1));

            let has_more = cutoff_seq.is_some();
            let keep = |seq: i64| cutoff_seq.is_none_or(|c| seq <= c);

            let mut collections: Vec<CollectionRecord> = raw_cols
                .into_iter()
                .filter(|(_, s)| keep(*s))
                .map(|(v, _)| v)
                .collect();
            let mut seen_cols: HashSet<String> = collections.iter().map(|c| c.id.clone()).collect();

            let mut book_states: Vec<BookStateRecord> = raw_states
                .into_iter()
                .filter(|(_, s)| keep(*s))
                .map(|(v, _)| v)
                .collect();
            let mut seen_book_states: HashSet<String> =
                book_states.iter().map(|b| b.book_key.clone()).collect();

            let mut reading_progress: Vec<ProgressRecord> = raw_progress
                .into_iter()
                .filter(|(_, s)| keep(*s))
                .map(|(v, _)| v)
                .collect();
            let mut seen_progress: HashSet<String> =
                reading_progress.iter().map(|p| p.book_key.clone()).collect();

            let mut annotations: Vec<AnnotationRecord> = raw_anns
                .into_iter()
                .filter(|(_, s)| keep(*s))
                .map(|(v, _)| v)
                .collect();
            let mut seen_anns: HashSet<String> = annotations.iter().map(|a| a.id.clone()).collect();

            let mut reading_sessions: Vec<ReadingSessionRecord> = raw_sessions
                .into_iter()
                .filter(|(_, s)| keep(*s))
                .map(|(v, _)| v)
                .collect();
            let mut seen_sessions: HashSet<String> =
                reading_sessions.iter().map(|s| s.id.clone()).collect();

            let mut preferences: Option<PreferencesRecord> = raw_pref
                .and_then(|(v, s)| if keep(s) { Some(v) } else { None });

            // 1. Collections (LWW by clamped updated_at)
            for c in &req.changes.collections {
                let ts_in = clamp_ts(c.updated_at);
                let del_in = c.deleted_at.map(clamp_ts);
                let existing: Option<CollectionRecord> = tx
                    .query_row(
                        "SELECT id, name, description, sort_order, updated_at, deleted_at FROM sync_collections WHERE user_id = ?1 AND id = ?2",
                        params![user_id, c.id],
                        |r| {
                            Ok(CollectionRecord {
                                id: r.get(0)?,
                                name: r.get(1)?,
                                description: r.get(2)?,
                                sort_order: r.get(3)?,
                                updated_at: r.get(4)?,
                                deleted_at: r.get(5)?,
                            })
                        },
                    )
                    .optional()?;
                match existing {
                    None => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        tx.execute(
                            "INSERT INTO sync_collections(user_id, id, name, description, sort_order, updated_at, deleted_at, seq) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![user_id, c.id, c.name.trim(), c.description.trim(), c.sort_order, ts_in, del_in, seq],
                        )?;
                    }
                    Some(cur) if ts_in > cur.updated_at => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        tx.execute(
                            "UPDATE sync_collections SET name=?3, description=?4, sort_order=?5, updated_at=?6, deleted_at=?7, seq=?8 WHERE user_id=?1 AND id=?2",
                            params![user_id, c.id, c.name.trim(), c.description.trim(), c.sort_order, ts_in, del_in, seq],
                        )?;
                    }
                    Some(cur) => {
                        if seen_cols.insert(cur.id.clone()) {
                            collections.push(cur);
                        }
                    }
                }
            }

            // 2. Book states (reading_status & collection_ids)
            for bs in &req.changes.book_states {
                let ts_in = clamp_ts(bs.updated_at);
                let existing: Option<BookStateRecord> = tx
                    .query_row(
                        "SELECT book_key, reading_status, collection_ids_json, updated_at FROM sync_book_states WHERE user_id = ?1 AND book_key = ?2",
                        params![user_id, bs.book_key],
                        |r| {
                            let cols_json: String = r.get(2)?;
                            Ok(BookStateRecord {
                                book_key: r.get(0)?,
                                reading_status: r.get(1)?,
                                collection_ids: serde_json::from_str(&cols_json).unwrap_or_default(),
                                updated_at: r.get(3)?,
                            })
                        },
                    )
                    .optional()?;
                match existing {
                    None => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let cols_json = serde_json::to_string(&bs.collection_ids).unwrap();
                        tx.execute(
                            "INSERT INTO sync_book_states(user_id, book_key, reading_status, collection_ids_json, updated_at, seq) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                            params![user_id, bs.book_key, bs.reading_status, cols_json, ts_in, seq],
                        )?;
                    }
                    Some(cur) if ts_in > cur.updated_at => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let cols_json = serde_json::to_string(&bs.collection_ids).unwrap();
                        tx.execute(
                            "UPDATE sync_book_states SET reading_status=?3, collection_ids_json=?4, updated_at=?5, seq=?6 WHERE user_id=?1 AND book_key=?2",
                            params![user_id, bs.book_key, bs.reading_status, cols_json, ts_in, seq],
                        )?;
                    }
                    Some(cur) => {
                        if seen_book_states.insert(cur.book_key.clone()) {
                            book_states.push(cur);
                        }
                    }
                }
            }

            // 3. Reading progress (LWW by clamped updated_at)
            for p in &req.changes.reading_progress {
                let ts_in = clamp_ts(p.updated_at);
                let existing: Option<ProgressRecord> = tx
                    .query_row(
                        "SELECT book_key, locator_json, percentage, device_id, device_name, updated_at FROM sync_progress WHERE user_id = ?1 AND book_key = ?2",
                        params![user_id, p.book_key],
                        |r| {
                            let loc_str: String = r.get(1)?;
                            Ok(ProgressRecord {
                                book_key: r.get(0)?,
                                locator: serde_json::from_str(&loc_str).unwrap_or(Value::Null),
                                percentage: r.get(2)?,
                                device_id: r.get(3)?,
                                device_name: r.get(4)?,
                                updated_at: r.get(5)?,
                            })
                        },
                    )
                    .optional()?;
                let dev_id = if p.device_id.trim().is_empty() {
                    req.device_id.as_str()
                } else {
                    p.device_id.as_str()
                };
                let dev_name = if p.device_name.trim().is_empty() {
                    req.device_name.as_str()
                } else {
                    p.device_name.as_str()
                };
                match existing {
                    None => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let loc_json = serde_json::to_string(&p.locator).unwrap();
                        tx.execute(
                            "INSERT INTO sync_progress(user_id, book_key, locator_json, percentage, device_id, device_name, updated_at, seq) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![user_id, p.book_key, loc_json, p.percentage.clamp(0.0, 1.0), dev_id, dev_name, ts_in, seq],
                        )?;
                    }
                    Some(cur) if ts_in > cur.updated_at => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let loc_json = serde_json::to_string(&p.locator).unwrap();
                        tx.execute(
                            "UPDATE sync_progress SET locator_json=?3, percentage=?4, device_id=?5, device_name=?6, updated_at=?7, seq=?8 WHERE user_id=?1 AND book_key=?2",
                            params![user_id, p.book_key, loc_json, p.percentage.clamp(0.0, 1.0), dev_id, dev_name, ts_in, seq],
                        )?;
                    }
                    Some(cur) => {
                        if seen_progress.insert(cur.book_key.clone()) {
                            reading_progress.push(cur);
                        }
                    }
                }
            }

            // 4. Annotations (highlights & bookmarks with tombstones)
            for a in &req.changes.annotations {
                let ts_in = clamp_ts(a.updated_at);
                let created_in = clamp_ts(a.created_at);
                let del_in = a.deleted_at.map(clamp_ts);
                let existing: Option<AnnotationRecord> = tx
                    .query_row(
                        "SELECT id, book_key, kind, color, quote, note, locator_json, created_at, updated_at, deleted_at FROM sync_annotations WHERE user_id = ?1 AND id = ?2",
                        params![user_id, a.id],
                        |r| {
                            let loc_str: String = r.get(6)?;
                            Ok(AnnotationRecord {
                                id: r.get(0)?,
                                book_key: r.get(1)?,
                                kind: r.get(2)?,
                                color: r.get(3)?,
                                quote: r.get(4)?,
                                note: r.get(5)?,
                                locator: serde_json::from_str(&loc_str).unwrap_or(Value::Null),
                                created_at: r.get(7)?,
                                updated_at: r.get(8)?,
                                deleted_at: r.get(9)?,
                            })
                        },
                    )
                    .optional()?;
                match existing {
                    None => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let loc_json = serde_json::to_string(&a.locator).unwrap();
                        tx.execute(
                            "INSERT INTO sync_annotations(user_id, id, book_key, kind, color, quote, note, locator_json, created_at, updated_at, deleted_at, seq) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                            params![user_id, a.id, a.book_key, a.kind, a.color, a.quote, a.note, loc_json, created_in, ts_in, del_in, seq],
                        )?;
                    }
                    Some(cur) if ts_in > cur.updated_at => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let loc_json = serde_json::to_string(&a.locator).unwrap();
                        tx.execute(
                            "UPDATE sync_annotations SET kind=?3, color=?4, quote=?5, note=?6, locator_json=?7, updated_at=?8, deleted_at=?9, seq=?10 WHERE user_id=?1 AND id=?2",
                            params![user_id, a.id, a.kind, a.color, a.quote, a.note, loc_json, ts_in, del_in, seq],
                        )?;
                    }
                    Some(cur) => {
                        if seen_anns.insert(cur.id.clone()) {
                            annotations.push(cur);
                        }
                    }
                }
            }

            // 5. Reading sessions: idempotent by `(user_id, id)` merging `MAX(duration_sec)` & `MAX(ended_at)`
            for s in &req.changes.reading_sessions {
                let started_in = clamp_ts(s.started_at);
                let ended_in = clamp_ts(s.ended_at);
                let existing: Option<ReadingSessionRecord> = tx
                    .query_row(
                        "SELECT id, book_key, date_key, duration_sec, started_at, ended_at, device_id FROM sync_reading_sessions WHERE user_id = ?1 AND id = ?2",
                        params![user_id, s.id],
                        |r| {
                            Ok(ReadingSessionRecord {
                                id: r.get(0)?,
                                book_key: r.get(1)?,
                                date_key: r.get(2)?,
                                duration_sec: r.get(3)?,
                                started_at: r.get(4)?,
                                ended_at: r.get(5)?,
                                device_id: r.get(6)?,
                            })
                        },
                    )
                    .optional()?;

                let dev_id = if s.device_id.trim().is_empty() {
                    req.device_id.as_str()
                } else {
                    s.device_id.as_str()
                };
                match existing {
                    None => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        tx.execute(
                            "INSERT INTO sync_reading_sessions(user_id, id, book_key, date_key, duration_sec, started_at, ended_at, device_id, seq) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                            params![user_id, s.id, s.book_key, s.date_key, s.duration_sec, started_in, ended_in, dev_id, seq],
                        )?;
                    }
                    Some(cur) => {
                        let merged_dur = cur.duration_sec.max(s.duration_sec);
                        let merged_end = cur.ended_at.max(ended_in);
                        if merged_dur > cur.duration_sec || merged_end > cur.ended_at {
                            let seq = db::next_user_seq(&tx, &user_id)?;
                            tx.execute(
                                "UPDATE sync_reading_sessions SET duration_sec=?3, ended_at=?4, seq=?5 WHERE user_id=?1 AND id=?2",
                                params![user_id, s.id, merged_dur, merged_end, seq],
                            )?;
                        } else if cur.duration_sec > s.duration_sec && seen_sessions.insert(cur.id.clone()) {
                            // Echo back larger merged session so sender converges.
                            reading_sessions.push(cur);
                        }
                    }
                }
            }

            // 6. Preferences (LWW per user)
            if let Some(ref pref) = req.changes.preferences {
                let ts_in = clamp_ts(pref.updated_at);
                let existing: Option<PreferencesRecord> = tx
                    .query_row(
                        "SELECT preferences_json, updated_at FROM sync_preferences WHERE user_id = ?1",
                        [&user_id],
                        |r| {
                            let pref_str: String = r.get(0)?;
                            Ok(PreferencesRecord {
                                preferences: serde_json::from_str(&pref_str).unwrap_or(Value::Null),
                                updated_at: r.get(1)?,
                            })
                        },
                    )
                    .optional()?;
                match existing {
                    None => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let pref_json = serde_json::to_string(&pref.preferences).unwrap();
                        tx.execute(
                            "INSERT INTO sync_preferences(user_id, preferences_json, updated_at, seq) VALUES(?1, ?2, ?3, ?4)",
                            params![user_id, pref_json, ts_in, seq],
                        )?;
                    }
                    Some(cur) if ts_in > cur.updated_at => {
                        let seq = db::next_user_seq(&tx, &user_id)?;
                        let pref_json = serde_json::to_string(&pref.preferences).unwrap();
                        tx.execute(
                            "UPDATE sync_preferences SET preferences_json=?2, updated_at=?3, seq=?4 WHERE user_id=?1",
                            params![user_id, pref_json, ts_in, seq],
                        )?;
                    }
                    Some(cur) => {
                        if preferences.is_none() {
                            preferences = Some(cur);
                        }
                    }
                }
            }

            let latest_user_seq = db::current_user_seq(&tx, &user_id)?;
            let head_seq = cutoff_seq.unwrap_or(latest_user_seq);
            let (public_catalog_seq, user_catalog_seq) = db::get_catalog_seqs(&tx, &user_id)?;
            tx.commit()?;

            Ok(SyncResponse {
                head_seq,
                has_more,
                catalog_version: db::format_catalog_version(public_catalog_seq, user_catalog_seq),
                public_catalog_seq,
                user_catalog_seq,
                server_time: server_now,
                deltas: OutgoingSyncDeltas {
                    collections,
                    book_states,
                    reading_progress,
                    annotations,
                    reading_sessions,
                    preferences,
                },
            })
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(response))
}

fn validate_incoming(changes: &IncomingSyncChanges) -> Result<(), AppError> {
    if changes.collections.len() > 500
        || changes.book_states.len() > 2000
        || changes.reading_progress.len() > 2000
        || changes.annotations.len() > 5000
        || changes.reading_sessions.len() > 5000
    {
        return Err(AppError::BadRequest(
            "Sync batch exceeds maximum record count".into(),
        ));
    }

    for c in &changes.collections {
        if c.id.trim().is_empty()
            || c.id.len() > 128
            || c.name.trim().is_empty()
            || c.name.len() > 120
            || c.description.len() > 1000
        {
            return Err(AppError::BadRequest(
                "Invalid collection in sync batch".into(),
            ));
        }
    }

    for bs in &changes.book_states {
        if bs.book_key.trim().is_empty()
            || bs.book_key.len() > 160
            || !matches!(
                bs.reading_status.as_str(),
                "unread" | "reading" | "finished"
            )
            || bs.collection_ids.len() > 50
            || bs.collection_ids.iter().any(|cid| cid.len() > 128)
        {
            return Err(AppError::BadRequest(
                "Invalid book_state in sync batch".into(),
            ));
        }
    }

    for p in &changes.reading_progress {
        let locator_len = serde_json::to_string(&p.locator)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if p.book_key.trim().is_empty()
            || p.book_key.len() > 160
            || !p.percentage.is_finite()
            || !(0.0..=1.0).contains(&p.percentage)
            || p.device_id.len() > 128
            || p.device_name.len() > 128
            || locator_len > 8 * 1024
        {
            return Err(AppError::BadRequest(
                "Invalid progress in sync batch".into(),
            ));
        }
    }

    for a in &changes.annotations {
        let locator_len = serde_json::to_string(&a.locator)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if a.id.trim().is_empty()
            || a.id.len() > 128
            || a.book_key.trim().is_empty()
            || a.book_key.len() > 160
            || !matches!(a.kind.as_str(), "bookmark" | "highlight")
            || a.color
                .as_deref()
                .is_some_and(|c| !matches!(c, "amber" | "sage" | "rose" | "sky"))
            || a.quote.len() > 4000
            || a.note.len() > 10_000
            || locator_len > 8 * 1024
        {
            return Err(AppError::BadRequest(
                "Invalid annotation in sync batch".into(),
            ));
        }
    }

    for s in &changes.reading_sessions {
        if s.id.trim().is_empty()
            || s.id.len() > 128
            || s.book_key.trim().is_empty()
            || s.book_key.len() > 160
            || s.date_key.len() != 10
            || s.duration_sec <= 0
            || s.duration_sec > 86_400
            || s.device_id.len() > 128
        {
            return Err(AppError::BadRequest(
                "Invalid reading_session in sync batch".into(),
            ));
        }
    }

    if let Some(ref prefs) = changes.preferences {
        let prefs_len = serde_json::to_string(&prefs.preferences)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if prefs_len > 64 * 1024 {
            return Err(AppError::BadRequest(
                "Synced preferences payload exceeds 64 KiB limit".into(),
            ));
        }
    }

    Ok(())
}

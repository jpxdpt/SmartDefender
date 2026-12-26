//! Shared explicit record limits; counts describe capacity, not detection health.
use serde::Serialize;

pub const MAX_AI_RUNS: i64 = 2_000;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Available,
    NearLimit,
    Full,
    OverLimit,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Usage {
    pub used: i64,
    pub limit: i64,
    pub remaining: i64,
    /// Occupancy of the configured record/payload limit, capped at 100%.
    pub basis_points: u16,
    pub level: Level,
}
impl Usage {
    pub fn new(used: i64, limit: i64) -> Result<Self, &'static str> {
        if used < 0 || limit <= 0 {
            return Err("contagem/limite de capacidade inválido");
        }
        let scaled = i128::from(used) * 10_000 / i128::from(limit);
        let level = if used > limit {
            Level::OverLimit
        } else if used == limit {
            Level::Full
        } else if scaled >= 8000 {
            Level::NearLimit
        } else {
            Level::Available
        };
        Ok(Self {
            used,
            limit,
            remaining: limit.saturating_sub(used).max(0),
            basis_points: scaled.min(10_000) as u16,
            level,
        })
    }
}
#[derive(Debug, Serialize)]
pub struct JournalCapacity {
    pub observed_at: chrono::DateTime<chrono::Utc>,
    pub events: Usage,
    pub alerts: Usage,
    pub ai_history: Option<Usage>,
    /// Count/head comparison only, not a cryptographic integrity verdict.
    pub ai_history_state: &'static str,
    pub policy: &'static str,
}
#[cfg(feature = "journal")]
pub(crate) fn journal_capacity(
    conn: &rusqlite::Connection,
    events: i64,
    alerts: i64,
) -> Result<JournalCapacity, Box<dyn std::error::Error>> {
    let tables:i64=conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('ai_audit','ai_audit_head')",[],|r|r.get(0))?;
    let (history, state) = match tables {
        0 => (None, "not_initialized"),
        2 => {
            let count: i64 = conn.query_row("SELECT count(*) FROM ai_audit", [], |r| r.get(0))?;
            use rusqlite::OptionalExtension;
            let head: Option<i64> = conn
                .query_row("SELECT total FROM ai_audit_head WHERE id=1", [], |r| {
                    r.get(0)
                })
                .optional()?;
            (
                Some(Usage::new(count, MAX_AI_RUNS)?),
                if head == Some(count) {
                    "count_only"
                } else {
                    "count_mismatch"
                },
            )
        }
        _ => (None, "incomplete_schema"),
    };
    Ok(JournalCapacity {
        observed_at: chrono::Utc::now(),
        events: Usage::new(events, crate::journal::MAX_JOURNAL_EVENTS)?,
        alerts: Usage::new(alerts, crate::journal::MAX_JOURNAL_ALERTS)?,
        ai_history: history,
        ai_history_state: state,
        policy: "reject_writes_exceeding_limit_no_automatic_deletion",
    })
}
#[cfg(feature = "transport")]
#[derive(Debug, Serialize)]
pub struct QueueCapacity {
    pub batches: Usage,
    pub payload_bytes: Usage,
    pub policy: &'static str,
}

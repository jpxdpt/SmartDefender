//! Bounded, locally hash-chained audit of successful structured model runs.
//! This is an integrity check, not an external attestation or tamper-proof log.
use crate::{
    Event,
    investigator::{StructuredInvestigation, validate_structured_choice},
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};

use crate::capacity::MAX_AI_RUNS as MAX_RUNS;
const MAX_RUNS_PER_ALERT: i64 = 50;
const MAX_ENTRY_BYTES: usize = 16 * 1024;
const PAGE_SIZE: usize = 20;
const GENESIS: &str = "genesis";
type Error = Box<dyn std::error::Error>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub schema_version: u32,
    pub seq: i64,
    pub organization: String,
    pub actor: String,
    pub timestamp: String,
    pub alert_id: String,
    pub result: Value,
}
#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub entry: AuditEntry,
    pub record_hash: String,
}
#[derive(Debug, Serialize)]
pub struct HistoryPage {
    pub verified: bool,
    pub total: usize,
    pub records: Vec<AuditRecord>,
}
pub struct History {
    conn: Connection,
}
fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 4096
}
fn hash(prev: &str, entry: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"defender-investigation-audit-v1\0");
    h.update(prev.as_bytes());
    h.update([0]);
    h.update(entry.as_bytes());
    format!("{:x}", h.finalize())
}
fn table_exists(conn: &Connection, name: &str) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )
}
impl History {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        conn.execute_batch("PRAGMA foreign_keys=ON;PRAGMA synchronous=FULL;")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match (
            table_exists(&tx, "ai_audit")?,
            table_exists(&tx, "ai_audit_head")?,
        ) {
            (false, false) => {
                tx.execute_batch("CREATE TABLE ai_audit(seq INTEGER PRIMARY KEY,alert_id TEXT NOT NULL REFERENCES alerts(alert_id),entry TEXT NOT NULL,prev_hash TEXT NOT NULL,record_hash TEXT NOT NULL);CREATE INDEX ai_audit_alert ON ai_audit(alert_id,seq);CREATE TABLE ai_audit_head(id INTEGER PRIMARY KEY CHECK(id=1),total INTEGER NOT NULL,record_hash TEXT NOT NULL);INSERT INTO ai_audit_head VALUES(1,0,'genesis');")?;
            }
            (true, true) => {}
            _ => return Err("tabelas de auditoria IA incompletas".into()),
        }
        tx.commit()?;
        Ok(Self { conn })
    }
    pub fn view(path: &Path) -> Result<Self, Error> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        Ok(Self { conn })
    }
    pub fn check_capacity(&self, org: &str, alert_id: &str) -> Result<(), Error> {
        let state = verify(&self.conn, org, alert_id)?;
        ensure_capacity(&state)
    }
    pub fn history(&self, org: &str, alert_id: &str) -> Result<HistoryPage, Error> {
        let mut state = verify(&self.conn, org, alert_id)?;
        state.records.reverse();
        state.records.truncate(PAGE_SIZE);
        Ok(HistoryPage {
            verified: true,
            total: state.matching as usize,
            records: state.records,
        })
    }
    pub fn append(
        &mut self,
        org: &str,
        actor: &str,
        alert_id: &str,
        result: &StructuredInvestigation,
    ) -> Result<AuditRecord, Error> {
        if !valid_slug(actor) || !valid_slug(org) || !valid_id(alert_id) {
            return Err("identidade/alerta inválidos".into());
        }
        if result.mode != "local_schema_constrained_model_response"
            || result.real_operations != 0
            || result.model.trim().is_empty()
            || result.model.len() > 128
            || result.model.chars().any(|c| c.is_control())
            || result.elapsed_ms > 120_000
        {
            return Err("resultado de investigação inválido".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = verify(&tx, org, alert_id)?;
        ensure_capacity(&state)?;
        // Independently bind the recorded answer to the current durable alert/evidence.
        let alert: Value = serde_json::from_str(&tx.query_row::<String, _, _>(
            "SELECT body FROM alerts WHERE alert_id=?1",
            [alert_id],
            |r| r.get(0),
        )?)?;
        if alert.get("alert_id").and_then(Value::as_str) != Some(alert_id) {
            return Err("ID do alerta persistido inconsistente".into());
        }
        let endpoint = alert
            .get("endpoint_id")
            .and_then(Value::as_str)
            .ok_or("alerta sem endpoint")?;
        let refs = alert
            .get("evidence_refs")
            .and_then(Value::as_array)
            .ok_or("alerta sem evidência")?;
        let mut events = Vec::new();
        for id in refs.iter().take(16) {
            let id = id.as_str().ok_or("ID de evidência inválido")?;
            let body: String = tx.query_row(
                "SELECT body FROM events WHERE endpoint=?1 AND event_id=?2",
                params![endpoint, id],
                |r| r.get(0),
            )?;
            if body.len() > crate::ingest::MAX_RECORD_BYTES {
                return Err("evidência acima do limite".into());
            }
            let event: Event = serde_json::from_str(&body)?;
            if event.event_id != id || event.endpoint_id != endpoint {
                return Err("âmbito de evidência inconsistente".into());
            }
            events.push(event);
        }
        let expected = validate_structured_choice(&alert, &events, &result.model_choice)?;
        if serde_json::to_value(expected)? != serde_json::to_value(&result.evaluation)? {
            return Err("avaliação não corresponde à seleção validada".into());
        }
        if let Some(metrics) = &result.context {
            let (_, expected) = crate::investigator::compact_context(&alert, &events)?;
            if metrics != &expected {
                return Err("métricas de contexto não correspondem à evidência".into());
            }
        }
        let entry = AuditEntry {
            schema_version: 1,
            seq: state.total + 1,
            organization: org.to_owned(),
            actor: actor.to_owned(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            alert_id: alert_id.to_owned(),
            result: serde_json::to_value(result)?,
        };
        let json = serde_json::to_string(&entry)?;
        if json.len() > MAX_ENTRY_BYTES {
            return Err("registo de investigação acima do limite".into());
        }
        let digest = hash(&state.head, &json);
        tx.execute(
            "INSERT INTO ai_audit(seq,alert_id,entry,prev_hash,record_hash) VALUES(?1,?2,?3,?4,?5)",
            params![entry.seq, alert_id, json, state.head, digest],
        )?;
        if tx.execute("UPDATE ai_audit_head SET total=?1,record_hash=?2 WHERE id=1 AND total=?3 AND record_hash=?4",params![entry.seq,digest,state.total,state.head])?!=1{
            return Err("cabeça de auditoria alterada".into());
        }
        tx.commit()?;
        Ok(AuditRecord {
            entry,
            record_hash: digest,
        })
    }
}
struct Verified {
    total: i64,
    matching: i64,
    head: String,
    records: Vec<AuditRecord>,
}
fn ensure_capacity(state: &Verified) -> Result<(), Error> {
    if state.total >= MAX_RUNS || state.matching >= MAX_RUNS_PER_ALERT {
        return Err(
            "limite de histórico de investigações; não foi descartado nenhum registo".into(),
        );
    }
    Ok(())
}
fn valid_stored_result(result: &Value, alert_id: &str) -> bool {
    let Some(object) = result.as_object() else {
        return false;
    };
    let metrics_ok = match object.get("context") {
        None => object.len() == 6,
        Some(value) => {
            object.len() == 7
                && serde_json::from_value::<crate::investigator::ContextMetrics>(value.clone())
                    .is_ok_and(|m| m.valid())
        }
    };
    if !metrics_ok
        || result["mode"] != "local_schema_constrained_model_response"
        || result["real_operations"] != 0
        || !result["model"].as_str().is_some_and(|s| {
            !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control())
        })
        || !result["elapsed_ms"]
            .as_u64()
            .is_some_and(|ms| ms <= 120_000)
    {
        return false;
    }
    let Ok(choice) = serde_json::from_value::<crate::investigator::StructuredChoice>(
        result["model_choice"].clone(),
    ) else {
        return false;
    };
    if choice.evidence.is_empty()
        || choice.evidence.len() > 4
        || choice.evidence.iter().any(|i| *i == 0 || *i > 16)
        || choice
            .evidence
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != choice.evidence.len()
    {
        return false;
    }
    if let Some(count) = result["context"]["references"].as_u64()
        && choice.evidence.iter().any(|i| *i as u64 > count)
    {
        return false;
    }
    let evaluation = &result["evaluation"];
    let proposal = &evaluation["proposal"];
    let recommendation = match choice.recommendation {
        crate::investigator::TriageRecommendation::ReviewEvidence => "review_evidence",
        crate::investigator::TriageRecommendation::NotifyOperator => "notify_operator",
    };
    evaluation.as_object().is_some_and(|o| o.len() == 3)
        && evaluation["mode"] == "observation_only_no_actions_executed"
        && proposal.as_object().is_some_and(|o| o.len() == 5)
        && proposal["alert_id"].as_str() == Some(alert_id)
        && proposal["endpoint_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 256)
        && proposal["assessment"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 2000)
        && proposal["evidence_refs"].as_array().is_some_and(|a| {
            a.len() == choice.evidence.len()
                && a.iter()
                    .all(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 256))
        })
        && proposal["actions"] == serde_json::json!([recommendation])
        && evaluation["decisions"]
            == serde_json::json!([{"action":recommendation,"disposition":"recommendation_only"}])
}
fn verify(conn: &Connection, org: &str, alert_id: &str) -> Result<Verified, Error> {
    if !valid_slug(org) || !valid_id(alert_id) {
        return Err("organização/alerta inválidos".into());
    }
    // Check existence, never leak results for an alert outside this journal.
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM alerts WHERE alert_id=?1)",
        [alert_id],
        |r| r.get(0),
    )?;
    if !exists {
        return Err("alerta não encontrado".into());
    }
    let mut state = Verified {
        total: 0,
        matching: 0,
        head: GENESIS.to_owned(),
        records: Vec::new(),
    };
    // A single SQL statement snapshots chain and persisted head even while
    // another operator is writing. NULL row represents an empty chain.
    let mut stmt=conn.prepare("SELECT h.total,h.record_hash,a.seq,a.alert_id,CASE WHEN length(CAST(a.entry AS BLOB))<=?1 THEN a.entry ELSE NULL END,a.prev_hash,a.record_hash FROM ai_audit_head h LEFT JOIN ai_audit a ON 1=1 WHERE h.id=1 ORDER BY a.seq")?;
    let mut rows = stmt.query([MAX_ENTRY_BYTES as i64])?;
    let mut anchored = None;
    while let Some(row) = rows.next()? {
        let total: i64 = row.get(0)?;
        let head: String = row.get(1)?;
        if !(0..=MAX_RUNS).contains(&total) {
            return Err("limite/cabeça de auditoria inválida".into());
        }
        anchored = Some((total, head));
        let Some(seq) = row.get::<_, Option<i64>>(2)? else {
            continue;
        };
        let stored_alert: String = row.get(3)?;
        let entry: String = row
            .get::<_, Option<String>>(4)?
            .ok_or("registo de auditoria acima do limite")?;
        let prev: String = row.get(5)?;
        let digest: String = row.get(6)?;
        if seq != state.total + 1
            || seq > MAX_RUNS
            || prev != state.head
            || hash(&prev, &entry) != digest
        {
            return Err("cadeia de auditoria IA inconsistente".into());
        }
        let entry: AuditEntry = serde_json::from_str(&entry)?;
        if entry.seq != seq
            || entry.schema_version != 1
            || entry.organization != org
            || entry.alert_id != stored_alert
            || !valid_slug(&entry.actor)
            || chrono::DateTime::parse_from_rfc3339(&entry.timestamp).is_err()
            || !valid_stored_result(&entry.result, &entry.alert_id)
        {
            return Err("registo de auditoria inválido".into());
        }
        state.total = seq;
        state.head = digest.clone();
        if stored_alert == alert_id {
            state.matching += 1;
            if state.matching > MAX_RUNS_PER_ALERT {
                return Err("limite de histórico do alerta".into());
            }
            state.records.push(AuditRecord {
                entry,
                record_hash: digest,
            });
        }
    }
    let Some((total, head)) = anchored else {
        return Err("cabeça de auditoria IA em falta".into());
    };
    if total != state.total || head != state.head {
        return Err("cabeça e cadeia de auditoria divergem".into());
    }
    Ok(state)
}

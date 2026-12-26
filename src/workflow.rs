//! Durable response state machine in a *virtual* lab. No system API or executor.
//! Every transition is transactionally recorded with a local hash chain.
use crate::investigator::{ActionKind, demo_proposal};
use chrono::Utc;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transition {
    Approve,
    Simulate,
    Rollback,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Plan {
    pub id: String,
    pub alert_id: String,
    pub endpoint_id: String,
    pub state: String,
    pub revision: i64,
    pub mode: &'static str,
    pub virtual_connected: bool,
    pub real_operations: u32,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditEntry {
    plan_id: String,
    revision: i64,
    from: String,
    to: String,
    actor: String,
    timestamp: String,
    mode: String,
}
pub struct Workflow {
    conn: Connection,
}
impl Workflow {
    pub fn open(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        conn.execute_batch("PRAGMA foreign_keys=ON;PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS virtual_response (id TEXT PRIMARY KEY,alert_id TEXT UNIQUE NOT NULL REFERENCES alerts(alert_id),endpoint TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('requested','approved','verified','rolled_back')),revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS virtual_endpoint (endpoint TEXT PRIMARY KEY,connected INTEGER NOT NULL CHECK(connected IN (0,1)),owner_plan TEXT REFERENCES virtual_response(id));
        CREATE TABLE IF NOT EXISTS virtual_audit (seq INTEGER PRIMARY KEY,entry TEXT NOT NULL,prev_hash TEXT NOT NULL,record_hash TEXT NOT NULL);")?;
        Ok(Self { conn })
    }
    pub fn view(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        Ok(Self { conn })
    }
    pub fn request(&mut self, alert_id: &str) -> Result<Plan, Box<dyn std::error::Error>> {
        self.request_as(alert_id, "lab_operator")
    }
    pub fn request_as(
        &mut self,
        alert_id: &str,
        actor: &str,
    ) -> Result<Plan, Box<dyn std::error::Error>> {
        validate_actor(actor)?;
        if alert_id.is_empty() || alert_id.len() > 4096 {
            return Err("alerta inválido".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        verify_chain(&tx, "")?;
        let body: String = tx.query_row(
            "SELECT body FROM alerts WHERE alert_id=?1",
            [alert_id],
            |r| r.get(0),
        )?;
        let alert: Value = serde_json::from_str(&body)?;
        let evaluation = demo_proposal(&alert)?;
        if evaluation.proposal.alert_id != alert_id
            || !evaluation
                .proposal
                .actions
                .contains(&ActionKind::RequestContainmentReview)
        {
            return Err("alerta não elegível para simulação".into());
        }
        let id = format!("virtual:{alert_id}");
        let endpoint = evaluation.proposal.endpoint_id;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM virtual_response WHERE id=?1)",
            [&id],
            |r| r.get(0),
        )?;
        if !exists {
            let count: i64 =
                tx.query_row("SELECT count(*) FROM virtual_response", [], |r| r.get(0))?;
            if count >= 10_000 {
                return Err("limite de planos virtuais".into());
            }
            tx.execute(
                "INSERT INTO virtual_response VALUES (?1,?2,?3,'requested',0)",
                params![&id, alert_id, &endpoint],
            )?;
            tx.execute("INSERT INTO virtual_endpoint(endpoint,connected,owner_plan) VALUES (?1,1,NULL) ON CONFLICT(endpoint) DO NOTHING",[&endpoint])?;
            append_audit(&tx, &id, 0, "none", "requested", actor)?;
        }
        let plan = fetch(&tx, &id)?;
        tx.commit()?;
        Ok(plan)
    }
    pub fn advance(
        &mut self,
        id: &str,
        expected: i64,
        transition: Transition,
    ) -> Result<Plan, Box<dyn std::error::Error>> {
        self.advance_as(id, expected, transition, "lab_operator")
    }
    pub fn advance_as(
        &mut self,
        id: &str,
        expected: i64,
        transition: Transition,
        actor: &str,
    ) -> Result<Plan, Box<dyn std::error::Error>> {
        validate_actor(actor)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        verify_chain(&tx, "")?;
        let plan = fetch(&tx, id)?;
        if plan.revision != expected {
            return Err("revisão desatualizada; volta a consultar o plano".into());
        }
        let target = match (plan.state.as_str(), transition) {
            ("requested", Transition::Approve) => "approved",
            ("approved", Transition::Simulate) => {
                let update=tx.execute("UPDATE virtual_endpoint SET connected=0,owner_plan=?1 WHERE endpoint=?2 AND connected=1 AND owner_plan IS NULL",params![id,&plan.endpoint_id])?;
                if update != 1 {
                    return Err("estado virtual ocupado por outro plano".into());
                }
                let verified: bool = tx.query_row(
                    "SELECT connected=0 AND owner_plan=?1 FROM virtual_endpoint WHERE endpoint=?2",
                    params![id, &plan.endpoint_id],
                    |r| r.get(0),
                )?;
                if !verified {
                    return Err("não foi possível verificar o isolamento virtual".into());
                }
                "verified"
            }
            ("verified", Transition::Rollback) => {
                if tx.execute("UPDATE virtual_endpoint SET connected=1,owner_plan=NULL WHERE endpoint=?1 AND connected=0 AND owner_plan=?2",params![&plan.endpoint_id,id])?!=1{return Err("estado virtual não pertence a este plano".into());}
                let restored:bool=tx.query_row("SELECT connected=1 AND owner_plan IS NULL FROM virtual_endpoint WHERE endpoint=?1",[&plan.endpoint_id],|r|r.get(0))?;
                if !restored {
                    return Err("rollback virtual não verificado".into());
                }
                "rolled_back"
            }
            _ => return Err("transição não permitida; autorização ou estado incorreto".into()),
        };
        let revision = expected.checked_add(1).ok_or("revisão inválida")?;
        if tx.execute(
            "UPDATE virtual_response SET state=?1,revision=?2 WHERE id=?3 AND revision=?4",
            params![target, revision, id, expected],
        )? != 1
        {
            return Err("plano atualizado em concorrência".into());
        }
        append_audit(&tx, id, revision, &plan.state, target, actor)?;
        let plan = fetch(&tx, id)?;
        tx.commit()?;
        Ok(plan)
    }
    pub fn plan_for_alert(&self, id: &str) -> Result<Option<Plan>, Box<dyn std::error::Error>> {
        let plan_id: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM virtual_response WHERE alert_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        plan_id.map(|id| fetch(&self.conn, &id)).transpose()
    }
    pub fn audit_for_plan(&self, id: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        verify_chain(&self.conn, id)
    }
}
fn verify_chain(conn: &Connection, id: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut stmt =
        conn.prepare("SELECT entry,prev_hash,record_hash FROM virtual_audit ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    let mut prev = "genesis".to_owned();
    let mut result = Vec::new();
    let mut count = 0;
    while let Some(row) = rows.next()? {
        count += 1;
        if count > 40_000 {
            return Err("limite de histórico de auditoria".into());
        }
        let entry: String = row.get(0)?;
        let previous: String = row.get(1)?;
        let hash: String = row.get(2)?;
        if previous != prev || record_hash(&previous, &entry) != hash {
            return Err("cadeia de auditoria virtual inconsistente".into());
        }
        let entry: AuditEntry = serde_json::from_str(&entry)?;
        if entry.plan_id == id {
            result.push(json!({"entry":entry,"record_hash":hash}));
        }
        prev = hash;
    }
    Ok(result)
}

fn fetch(conn: &Connection, id: &str) -> Result<Plan, Box<dyn std::error::Error>> {
    Ok(conn.query_row("SELECT p.id,p.alert_id,p.endpoint,p.state,p.revision,e.connected FROM virtual_response p JOIN virtual_endpoint e ON e.endpoint=p.endpoint WHERE p.id=?1",[id],|r|Ok(Plan{id:r.get(0)?,alert_id:r.get(1)?,endpoint_id:r.get(2)?,state:r.get(3)?,revision:r.get(4)?,mode:"virtual_sandbox_no_os_changes",virtual_connected:r.get(5)?,real_operations:0}))?)
}
fn record_hash(prev: &str, entry: &str) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update([0]);
    h.update(entry.as_bytes());
    format!("{:x}", h.finalize())
}
fn append_audit(
    tx: &Transaction<'_>,
    id: &str,
    revision: i64,
    from: &str,
    to: &str,
    actor: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let prev = tx
        .query_row(
            "SELECT record_hash FROM virtual_audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_else(|| "genesis".into());
    let entry = serde_json::to_string(&AuditEntry {
        plan_id: id.to_owned(),
        revision,
        from: from.to_owned(),
        to: to.to_owned(),
        actor: actor.into(),
        timestamp: Utc::now().to_rfc3339(),
        mode: "virtual_only".into(),
    })?;
    tx.execute(
        "INSERT INTO virtual_audit(entry,prev_hash,record_hash) VALUES (?1,?2,?3)",
        params![&entry, &prev, record_hash(&prev, &entry)],
    )?;
    Ok(())
}

fn validate_actor(actor: &str) -> Result<(), String> {
    if actor.is_empty()
        || actor.len() > 64
        || !actor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("identidade de operador inválida".into());
    }
    Ok(())
}

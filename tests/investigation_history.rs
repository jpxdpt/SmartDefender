#![cfg(all(feature = "dashboard", feature = "agent"))]
use defender_detector::{
    Event, Rule,
    investigation_history::History,
    investigator::{
        Observation, StructuredChoice, StructuredInvestigation, TriageRecommendation,
        validate_structured_choice,
    },
    journal::Journal,
};
use serde_json::Value;
use std::{
    io::Cursor,
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
};
struct Fixture {
    dir: PathBuf,
    db: PathBuf,
    alert: Value,
    evidence: Vec<Event>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
impl Fixture {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("defender-ai-history-{}-{name}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let db = dir.join("org.db");
        let rules: Vec<Rule> =
            serde_yaml::from_str(include_str!("../examples/rules.yaml")).unwrap();
        let mut j = Journal::open(&db).unwrap();
        let alerts = j
            .replay(rules, Cursor::new(include_str!("../examples/events.jsonl")))
            .unwrap();
        assert_eq!(alerts.len(), 1);
        let alert = j.get_alert(&alerts[0].alert_id).unwrap();
        let evidence = j.evidence_for_alert(&alert).unwrap();
        drop(j);
        History::open(&db).unwrap();
        Self {
            dir,
            db,
            alert,
            evidence,
        }
    }
    fn id(&self) -> &str {
        self.alert["alert_id"].as_str().unwrap()
    }
    fn result(&self) -> StructuredInvestigation {
        let choice = StructuredChoice {
            observation: Observation::InsufficientContext,
            evidence: vec![1],
            recommendation: TriageRecommendation::ReviewEvidence,
        };
        let evaluation = validate_structured_choice(&self.alert, &self.evidence, &choice).unwrap();
        StructuredInvestigation {
            mode: "local_schema_constrained_model_response",
            model: "local".into(),
            elapsed_ms: 100,
            context: None,
            model_choice: choice,
            evaluation,
            real_operations: 0,
        }
    }
}
#[test]
fn persisted_history_reopens_and_is_scoped_newest_first() {
    let f = Fixture::new("reopen");
    let mut h = History::open(&f.db).unwrap();
    let first = h.append("org", "analyst-a", f.id(), &f.result()).unwrap();
    let second = h.append("org", "analyst-b", f.id(), &f.result()).unwrap();
    assert_eq!(first.entry.seq, 1);
    assert_eq!(second.entry.seq, 2);
    drop(h);
    let read = History::view(&f.db).unwrap();
    let page = read.history("org", f.id()).unwrap();
    assert!(page.verified);
    assert_eq!(page.total, 2);
    assert_eq!(page.records[0].entry.actor, "analyst-b");
    assert_eq!(page.records[1].record_hash, first.record_hash);
    assert_eq!(page.records[0].entry.result["real_operations"], 0);
    assert!(read.history("other", f.id()).is_err());
    assert!(read.history("org", "foreign-alert").is_err());
}
#[test]
fn invalid_result_never_commits() {
    let f = Fixture::new("invalid");
    let mut h = History::open(&f.db).unwrap();
    let mut result = f.result();
    result.real_operations = 1;
    assert!(h.append("org", "analyst", f.id(), &result).is_err());
    let mut result = f.result();
    result.evaluation.proposal.endpoint_id = "OTHER".into();
    assert!(h.append("org", "analyst", f.id(), &result).is_err());
    let mut result = f.result();
    result.evaluation.proposal.evidence_refs = vec!["foreign".into()];
    assert!(h.append("org", "analyst", f.id(), &result).is_err());
    let mut result = f.result();
    result.model_choice.evidence = vec![99];
    assert!(h.append("org", "analyst", f.id(), &result).is_err());
    assert_eq!(h.history("org", f.id()).unwrap().total, 0);
}
#[test]
fn record_and_head_rollback_together_on_failed_update() {
    let f = Fixture::new("rollback");
    let mut h = History::open(&f.db).unwrap();
    let conn = rusqlite::Connection::open(&f.db).unwrap();
    conn.execute_batch("CREATE TRIGGER reject_ai_head BEFORE UPDATE ON ai_audit_head BEGIN SELECT RAISE(ABORT,'test rollback'); END;").unwrap();
    assert!(h.append("org", "analyst", f.id(), &f.result()).is_err());
    assert_eq!(h.history("org", f.id()).unwrap().total, 0);
    conn.execute_batch("DROP TRIGGER reject_ai_head;").unwrap();
    h.append("org", "analyst", f.id(), &f.result()).unwrap();
    assert_eq!(h.history("org", f.id()).unwrap().total, 1);
}
#[test]
fn tampering_and_truncation_are_detected() {
    let f = Fixture::new("tamper");
    let mut h = History::open(&f.db).unwrap();
    h.append("org", "analyst", f.id(), &f.result()).unwrap();
    h.append("org", "analyst", f.id(), &f.result()).unwrap();
    let conn = rusqlite::Connection::open(&f.db).unwrap();
    let entry: String = conn
        .query_row("SELECT entry FROM ai_audit WHERE seq=1", [], |r| r.get(0))
        .unwrap();
    conn.execute(
        "UPDATE ai_audit SET entry=?1 WHERE seq=1",
        [entry.replace("analyst", "attacker")],
    )
    .unwrap();
    assert!(h.history("org", f.id()).is_err());
    assert!(h.append("org", "analyst", f.id(), &f.result()).is_err());
    conn.execute("UPDATE ai_audit SET entry=?1 WHERE seq=1", [entry])
        .unwrap();
    conn.execute("DELETE FROM ai_audit WHERE seq=2", [])
        .unwrap();
    assert!(h.history("org", f.id()).is_err());
    assert!(h.check_capacity("org", f.id()).is_err());
}
#[test]
fn concurrent_appends_serialize_and_history_is_bounded() {
    let f = Arc::new(Fixture::new("concurrent"));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|i| {
            let f = f.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut h = History::open(&f.db).unwrap();
                barrier.wait();
                h.append("org", &format!("analyst-{i}"), f.id(), &f.result())
                    .unwrap()
                    .entry
                    .seq
            })
        })
        .collect();
    let mut seq: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    seq.sort();
    assert_eq!(seq, [1, 2]);
    let mut h = History::open(&f.db).unwrap();
    for _ in 2..50 {
        h.append("org", "analyst", f.id(), &f.result()).unwrap();
    }
    let page = h.history("org", f.id()).unwrap();
    assert_eq!(page.total, 50);
    assert_eq!(page.records.len(), 20);
    assert_eq!(page.records[0].entry.seq, 50);
    assert!(h.check_capacity("org", f.id()).is_err());
    assert!(h.append("org", "analyst", f.id(), &f.result()).is_err());
    assert_eq!(h.history("org", f.id()).unwrap().total, 50);
}
#[test]
fn missing_head_fails_instead_of_reinitializing() {
    let f = Fixture::new("head");
    let mut h = History::open(&f.db).unwrap();
    h.append("org", "analyst", f.id(), &f.result()).unwrap();
    drop(h);
    let conn = rusqlite::Connection::open(&f.db).unwrap();
    conn.execute("DROP TABLE ai_audit_head", []).unwrap();
    drop(conn);
    assert!(History::open(Path::new(&f.db)).is_err());
}
#[test]
fn old_history_and_new_context_metrics_coexist_and_invalid_metrics_refused() {
    let f = Fixture::new("context");
    let mut h = History::open(&f.db).unwrap();
    h.append("org", "analyst", f.id(), &f.result()).unwrap();
    let (_, m) = defender_detector::investigator::compact_context(&f.alert, &f.evidence).unwrap();
    let mut result = f.result();
    result.context = Some(m.clone());
    h.append("org", "analyst", f.id(), &result).unwrap();
    let mut tampered = m;
    tampered.input_bytes += 1;
    result.context = Some(tampered);
    assert!(h.append("org", "analyst", f.id(), &result).is_err());
    let page = h.history("org", f.id()).unwrap();
    assert_eq!(page.total, 2);
    assert_eq!(
        page.records[0].entry.result["context"]["format"],
        "grouped_v1"
    );
    assert!(page.records[1].entry.result.get("context").is_none());
}

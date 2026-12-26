#![cfg(all(feature = "dashboard", feature = "agent"))]
use defender_detector::{
    Rule,
    journal::Journal,
    workflow::{Transition, Workflow},
};
use std::io::Cursor;
fn fixture(name: &str) -> (std::path::PathBuf, std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("defender-workflow-{name}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join("events.db");
    let rules: Vec<Rule> = serde_yaml::from_str(include_str!("../examples/rules.yaml")).unwrap();
    let mut j = Journal::open(&db).unwrap();
    let alerts = j
        .replay(rules, Cursor::new(include_str!("../examples/events.jsonl")))
        .unwrap();
    let id = alerts[0].alert_id.clone();
    (dir, db, id)
}
#[test]
fn approval_execution_rollback_requires_expected_state_and_records_audit() {
    let (dir, db, id) = fixture("states");
    {
        let mut w = Workflow::open(&db).unwrap();
        let p = w.request(&id).unwrap();
        assert_eq!(p.state, "requested");
        assert_eq!(w.request(&id).unwrap().revision, 0);
        assert!(w.advance(&p.id, 0, Transition::Simulate).is_err());
        let p = w.advance(&p.id, 0, Transition::Approve).unwrap();
        assert!(w.advance(&p.id, 0, Transition::Approve).is_err());
        let p = w.advance(&p.id, 1, Transition::Simulate).unwrap();
        assert_eq!(p.state, "verified");
        assert!(!p.virtual_connected);
        assert_eq!(p.real_operations, 0);
        let p = w.advance(&p.id, 2, Transition::Rollback).unwrap();
        assert_eq!(p.state, "rolled_back");
        assert!(p.virtual_connected);
        assert_eq!(w.audit_for_plan(&p.id).unwrap().len(), 4);
    }
    {
        let w = Workflow::view(&db).unwrap();
        assert_eq!(w.plan_for_alert(&id).unwrap().unwrap().state, "rolled_back");
    }
    std::fs::remove_file(db).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[test]
fn tampered_audit_rejects_transition() {
    let (dir, db, id) = fixture("audit");
    let plan = {
        let mut w = Workflow::open(&db).unwrap();
        w.request(&id).unwrap()
    };
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute("UPDATE virtual_audit SET entry='tampered'", [])
            .unwrap();
    }
    {
        let mut w = Workflow::open(&db).unwrap();
        assert!(w.audit_for_plan(&plan.id).is_err());
        assert!(w.advance(&plan.id, 0, Transition::Approve).is_err());
        assert_eq!(w.plan_for_alert(&id).unwrap().unwrap().state, "requested");
    }
    std::fs::remove_file(db).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

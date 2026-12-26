#![cfg(all(feature = "journal", feature = "demo-lab"))]
use defender_detector::{
    capacity::{Level, Usage},
    journal::Journal,
};
use rusqlite::Connection;
use std::process::Command;

#[test]
fn levels_use_exact_limits_and_bound_arithmetic() {
    for (used, level, left, bp) in [
        (0, Level::Available, 100, 0),
        (79, Level::Available, 21, 7900),
        (80, Level::NearLimit, 20, 8000),
        (99, Level::NearLimit, 1, 9900),
        (100, Level::Full, 0, 10000),
        (101, Level::OverLimit, 0, 10000),
    ] {
        let u = Usage::new(used, 100).unwrap();
        assert_eq!((u.level, u.remaining, u.basis_points), (level, left, bp));
    }
    assert_eq!(Usage::new(i64::MAX, 1).unwrap().level, Level::OverLimit);
    assert!(Usage::new(-1, 5).is_err());
    assert!(Usage::new(1, 0).is_err());
}
#[test]
fn actual_database_counts_limits_read_only_and_history_state() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("journal.db");
    drop(Journal::open(&db).unwrap());
    let read = || Journal::open_read_only(&db).unwrap().capacity().unwrap();
    let empty = read();
    assert_eq!(empty.events.used, 0);
    assert_eq!(empty.alerts.limit, 10000);
    assert!(empty.ai_history.is_none());
    assert_eq!(empty.ai_history_state, "not_initialized");
    // Synthetic capacity boundary fixture only, not a replay/attack or measured events.
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<80000) INSERT INTO events(seq,endpoint,event_id,body) SELECT i,'fixture',printf('fixture-%d',i),'{}' FROM n;").unwrap();
    let near = read();
    assert_eq!(near.events.used, 80000);
    assert_eq!(near.events.level, Level::NearLimit);
    conn.execute_batch("WITH RECURSIVE n(i) AS (SELECT 80001 UNION ALL SELECT i+1 FROM n WHERE i<100000) INSERT INTO events(seq,endpoint,event_id,body) SELECT i,'fixture',printf('fixture-%d',i),'{}' FROM n;").unwrap();
    let full = read();
    assert_eq!(full.events.level, Level::Full);
    conn.execute(
        "INSERT INTO events VALUES(100001,'fixture','overflow','{}')",
        [],
    )
    .unwrap();
    assert_eq!(read().events.level, Level::OverLimit);
    conn.execute_batch("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10000) INSERT INTO alerts(seq,alert_id,body) SELECT i,printf('alert-%d',i),'{}' FROM n;").unwrap();
    assert_eq!(read().alerts.level, Level::Full);
    drop(defender_detector::investigation_history::History::open(&db).unwrap());
    let actual = read();
    assert_eq!(actual.ai_history.unwrap().used, 0);
    assert_eq!(actual.ai_history_state, "count_only");
    conn.execute("UPDATE ai_audit_head SET total=1 WHERE id=1", [])
        .unwrap();
    assert_eq!(read().ai_history_state, "count_mismatch");
    drop(conn);
    let bytes = std::fs::read(&db).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_defender-detector"))
        .arg("journal-capacity")
        .arg(&db)
        .output()
        .unwrap();
    assert!(output.status.success());
    let v: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["events"]["used"], 100001);
    assert_eq!(v["alerts"]["used"], 10000);
    assert_eq!(std::fs::read(&db).unwrap(), bytes);
    let absent = dir.path().join("missing.db");
    assert!(
        !Command::new(env!("CARGO_BIN_EXE_defender-detector"))
            .arg("journal-capacity")
            .arg(&absent)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(!absent.exists());
}
#[test]
fn local_queue_capacity_distinguishes_payload_and_batches() {
    use defender_detector::spool::Spool;
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("queue.db");
    drop(Spool::open(&db).unwrap());
    let out = || Spool::read_only(&db).unwrap().status().unwrap();
    assert_eq!(out().capacity.batches.limit, 256);
    assert_eq!(out().capacity.payload_bytes.limit, 16 * 1024 * 1024);
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<205) INSERT INTO spool_batches(seq,digest,body,records,bytes) SELECT i,printf('fixture-%d',i),'',1,65536 FROM n;").unwrap();
    let v = out();
    assert_eq!(v.capacity.batches.level, Level::NearLimit);
    assert_eq!(v.capacity.payload_bytes.level, Level::NearLimit);
    assert_eq!(v.capacity.payload_bytes.used, 205 * 65536);
}

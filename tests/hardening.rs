#[cfg(feature = "journal")]
use defender_detector::journal::Journal;
use defender_detector::{
    Detector, Event, Limits, Rule,
    ingest::{normalize_windows_xml, read_record},
};
use std::io::{BufReader, Cursor};

fn rules() -> Vec<Rule> {
    serde_yaml::from_str(include_str!("../examples/rules.yaml")).unwrap()
}
fn e(id: &str, endpoint: &str, seconds: i64, kind: &str) -> Event {
    Event {
        schema_version: 1,
        event_id: id.into(),
        endpoint_id: endpoint.into(),
        source: "synthetic".into(),
        timestamp_utc: chrono::DateTime::from_timestamp(1_790_000_000 + seconds, 0).unwrap(),
        event_type: kind.into(),
        health: None,
    }
}
#[cfg(feature = "journal")]
fn line(e: &Event) -> String {
    format!("{}\n", serde_json::to_string(e).unwrap())
}
const KIND: &str = "synthetic.file_changed";

#[test]
fn delayed_exact_duplicate_does_not_change_watermark() {
    let mut d = Detector::new(rules()).unwrap();
    let a = e("a", "x", 1, KIND);
    d.process(a.clone()).unwrap();
    d.process(e("b", "x", 3, KIND)).unwrap();
    assert!(d.process(a).unwrap().is_empty());
    assert_eq!(d.process(e("c", "x", 4, KIND)).unwrap().len(), 1);
    assert_eq!(d.metrics().duplicates, 1);
}
#[test]
fn conflicting_duplicate_is_rejected() {
    let mut d = Detector::new(rules()).unwrap();
    d.process(e("a", "x", 1, KIND)).unwrap();
    assert!(d.process(e("a", "x", 2, "synthetic.benign")).is_err());
    assert!(d.process(e("b", "x", 1, KIND)).unwrap().is_empty());
}
#[test]
fn source_and_multi_signal_rule() {
    let mut r = rules();
    r[0].required_event_types = vec!["synthetic.second_signal".into()];
    r[0].source = Some("synthetic".into());
    let mut d = Detector::new(r).unwrap();
    for i in 0..3 {
        assert!(
            d.process(e(&format!("x{i}"), "x", i, KIND))
                .unwrap()
                .is_empty()
        );
    }
    let mut other = e("bad-source", "x", 3, "synthetic.second_signal");
    other.source = "other".into();
    assert!(d.process(other).unwrap().is_empty());
    assert_eq!(
        d.process(e("signal", "x", 4, "synthetic.second_signal"))
            .unwrap()
            .len(),
        1
    );
}
#[test]
fn inclusive_window_and_cooldown_boundary() {
    let mut d = Detector::new(rules()).unwrap();
    d.process(e("a", "x", 0, KIND)).unwrap();
    d.process(e("b", "x", 5, KIND)).unwrap();
    assert_eq!(d.process(e("c", "x", 10, KIND)).unwrap().len(), 1);
    d.process(e("d", "x", 60, KIND)).unwrap();
    assert!(d.process(e("e", "x", 65, KIND)).unwrap().is_empty());
    assert_eq!(d.process(e("f", "x", 70, KIND)).unwrap().len(), 1);
}
#[test]
fn expired_states_and_dedup_are_reclaimed() {
    let mut d = Detector::with_limits(
        rules(),
        Limits {
            max_seen: 2,
            max_states: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    d.process(e("a", "x", 0, KIND)).unwrap();
    d.process(e("b", "x", 1, KIND)).unwrap();
    assert!(d.process(e("c", "y", 2, KIND)).is_err());
    d.process(e("expire", "x", 62, "synthetic.benign")).unwrap();
    d.process(e("d", "y", 62, KIND)).unwrap();
    assert_eq!(d.metrics().seen_entries, 2);
    assert_eq!(d.metrics().active_states, 1);
}
#[test]
fn capacity_rejection_does_not_advance_clock_or_drop_state() {
    let mut d = Detector::with_limits(
        rules(),
        Limits {
            max_states: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    d.process(e("a", "x", 0, KIND)).unwrap();
    assert!(d.process(e("z", "y", 5, KIND)).is_err());
    d.process(e("b", "x", 1, KIND)).unwrap();
    assert_eq!(d.process(e("c", "x", 2, KIND)).unwrap().len(), 1);
}
#[test]
fn input_line_limit_is_enforced() {
    let mut reader = BufReader::with_capacity(2, Cursor::new(b"12345\n"));
    let mut line = Vec::new();
    assert!(read_record(&mut reader, &mut line, 4).is_err());
    assert!(line.len() <= 4);
}
#[test]
fn xml_normalizes_system_only() {
    let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{test}"/><EventID>4625</EventID><TimeCreated SystemTime="2026-12-23T22:00:00.1234567Z"/><EventRecordID>42</EventRecordID><Channel>Security</Channel><Computer>private-host</Computer></System><EventData><Data Name="TargetUserName">private-user</Data></EventData></Event>"#;
    let event = normalize_windows_xml(xml, "LAB-01").unwrap();
    assert_eq!(event.event_type, "windows.security.logon_failure");
    let s = serde_json::to_string(&event).unwrap();
    assert!(!s.contains("private-user"));
    assert!(!s.contains("private-host"));
    assert_eq!(normalize_windows_xml(xml, "LAB-01").unwrap(), event);
    assert!(
        normalize_windows_xml(
            &xml.replace("<Event xmlns", "<Other xmlns")
                .replace("</Event>", "</Other>"),
            "LAB-01"
        )
        .is_err()
    );
    assert_eq!(
        normalize_windows_xml(
            &xml.replace("<EventID>", "<EventID Qualifiers=\"0\">"),
            "LAB-01"
        )
        .unwrap(),
        event
    );
}
#[test]
fn xml_rejects_bad_metadata_and_dtd() {
    assert!(normalize_windows_xml("<!DOCTYPE Event><Event/>", "x").is_err());
    assert!(normalize_windows_xml("<Event/>", "x").is_err());
}
#[cfg(feature = "journal")]
#[test]
fn journal_deduplicates_between_restarts_and_recovers_window() {
    let dir = std::env::temp_dir().join(format!(
        "defender-journal-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("events.db");
    let a = line(&e("1", "x", 0, KIND));
    let b = line(&e("2", "x", 1, KIND));
    let c = line(&e("3", "x", 2, KIND));
    {
        let mut j = Journal::open(&db).unwrap();
        assert!(
            j.replay(rules(), Cursor::new(format!("{a}{b}")))
                .unwrap()
                .is_empty()
        );
    }
    {
        let mut j = Journal::open(&db).unwrap();
        assert_eq!(
            j.replay(rules(), Cursor::new(format!("{a}{b}{c}")))
                .unwrap()
                .len(),
            1
        );
        assert!(
            j.replay(rules(), Cursor::new(format!("{a}{b}{c}")))
                .unwrap()
                .is_empty()
        );
        assert_eq!(j.alerts().unwrap().len(), 1);
    }
    std::fs::remove_file(db).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[cfg(feature = "journal")]
#[test]
fn journal_rolls_back_malformed_batch_and_rejects_rule_changes() {
    let mut j = Journal::open(std::path::Path::new(":memory:")).unwrap();
    let a = line(&e("1", "x", 0, KIND));
    let b = line(&e("2", "x", 1, KIND));
    let c = line(&e("3", "x", 2, KIND));
    assert!(
        j.replay(rules(), Cursor::new(format!("{a}{b}{c}broken\n")))
            .is_err()
    );
    assert!(j.alerts().unwrap().is_empty());
    assert_eq!(
        j.replay(rules(), Cursor::new(format!("{a}{b}{c}")))
            .unwrap()
            .len(),
        1
    );
    let mut r = rules();
    r[0].threshold = 2;
    assert!(j.replay(r, Cursor::new("".to_string())).is_err());
    assert_eq!(j.alerts().unwrap().len(), 1);
}

#[test]
fn windows_defender_signal_requires_matching_provider() {
    let rules: Vec<Rule> =
        serde_yaml::from_str(include_str!("../examples/windows-rules.yaml")).unwrap();
    let mut d = Detector::new(rules).unwrap();
    let mut spoof = e("other", "LAB", 0, "windows.event.1116");
    spoof.source = "Other:Other".into();
    assert!(d.process(spoof).unwrap().is_empty());
    let mut candidate = e("av", "LAB", 1, "windows.event.1116");
    candidate.source =
        "Microsoft-Windows-Windows Defender/Operational:Microsoft-Windows-Windows Defender".into();
    let alerts = d.process(candidate).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "WINDOWS-AV-SIGNAL-DEMO");
}

#[test]
fn snapshot_restores_multiple_signals_and_cooldown() {
    let mut r = rules();
    r[0].required_event_types = vec!["synthetic.signal".into()];
    let mut d = Detector::new(r.clone()).unwrap();
    d.process(e("1", "x", 0, KIND)).unwrap();
    d.process(e("2", "x", 1, KIND)).unwrap();
    let mut restored = Detector::restore_json(r.clone(), &d.snapshot_json().unwrap()).unwrap();
    let event = e("3", "x", 2, "synthetic.signal");
    assert_eq!(
        d.process(event.clone()).unwrap(),
        restored.process(event).unwrap()
    );
    let mut restored = Detector::restore_json(r, &restored.snapshot_json().unwrap()).unwrap();
    assert!(restored.process(e("4", "x", 3, KIND)).unwrap().is_empty());
}
#[test]
fn snapshot_rejects_bad_watermark_or_bad_evidence() {
    let mut d = Detector::new(rules()).unwrap();
    d.process(e("a", "x", 1, KIND)).unwrap();
    let state = d.snapshot_json().unwrap();
    let mut snapshot: serde_json::Value = serde_json::from_str(&state).unwrap();
    snapshot["watermarks"][0][1] = serde_json::json!("2030-01-01T00:00:00Z");
    assert!(Detector::restore_json(rules(), &snapshot.to_string()).is_err());
    let mut snapshot: serde_json::Value = serde_json::from_str(&state).unwrap();
    snapshot["states"][0][2]["events"][0][1] = serde_json::json!("not-seen");
    assert!(Detector::restore_json(rules(), &snapshot.to_string()).is_err());
}
#[cfg(feature = "journal")]
#[test]
fn journal_migrates_v02_and_detects_checkpoint_divergence() {
    let dir = std::env::temp_dir().join(format!("defender-migrate-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join("events.db");
    let a = line(&e("1", "x", 0, KIND));
    let b = line(&e("2", "x", 1, KIND));
    let c = line(&e("3", "x", 2, KIND));
    {
        let mut journal = Journal::open(&db).unwrap();
        journal
            .replay(rules(), Cursor::new(format!("{a}{b}")))
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute("DELETE FROM metadata WHERE key LIKE 'detector_state_%'", [])
            .unwrap();
    }
    {
        let mut journal = Journal::open(&db).unwrap();
        assert_eq!(journal.replay(rules(), Cursor::new(c)).unwrap().len(), 1);
    }
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE metadata SET value='0' WHERE key='detector_state_events'",
            [],
        )
        .unwrap();
    }
    {
        let mut journal = Journal::open(&db).unwrap();
        assert!(journal.replay(rules(), Cursor::new("")).is_err());
    }
    std::fs::remove_file(db).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[cfg(feature = "journal")]
#[test]
fn incidents_group_same_endpoint_within_time_window_only() {
    let mut r = rules();
    r[0].threshold = 1;
    r[0].cooldown_seconds = 0;
    let mut journal = Journal::open(std::path::Path::new(":memory:")).unwrap();
    let events = [
        e("a", "x", 0, KIND),
        e("b", "x", 60, KIND),
        e("c", "y", 61, KIND),
        e("d", "x", 400, KIND),
    ];
    let input = events.iter().map(line).collect::<String>();
    assert_eq!(
        journal
            .replay(r.clone(), Cursor::new(input.clone()))
            .unwrap()
            .len(),
        4
    );
    assert!(journal.replay(r, Cursor::new(input)).unwrap().is_empty());
    let o = journal.overview().unwrap();
    assert_eq!(o["incidents"], 3);
    assert_eq!(o["alerts"], 4);
    assert!(
        o["recent_incidents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["alert_count"] == 2)
    );
}
#[test]
fn endpoint_clocks_are_independent_and_restore_preserves_them() {
    let mut d = Detector::new(rules()).unwrap();
    assert!(d.process(e("a", "slow", 0, KIND)).unwrap().is_empty());
    assert!(d.process(e("a", "fast", 90, KIND)).unwrap().is_empty());
    assert!(d.process(e("b", "slow", 1, KIND)).unwrap().is_empty());
    let mut d = Detector::restore_json(rules(), &d.snapshot_json().unwrap()).unwrap();
    assert_eq!(d.process(e("c", "slow", 2, KIND)).unwrap().len(), 1);
    assert!(d.process(e("b", "fast", 89, KIND)).is_err());
}
#[cfg(feature = "journal")]
#[test]
fn journal_independent_endpoint_clocks_persist() {
    let mut journal = Journal::open(std::path::Path::new(":memory:")).unwrap();
    let fast = line(&e("a", "fast", 100, KIND));
    let slow = [
        e("a", "slow", 0, KIND),
        e("b", "slow", 1, KIND),
        e("c", "slow", 2, KIND),
    ]
    .iter()
    .map(line)
    .collect::<String>();
    journal.replay(rules(), Cursor::new(fast)).unwrap();
    assert_eq!(journal.replay(rules(), Cursor::new(slow)).unwrap().len(), 1);
    assert_eq!(journal.overview().unwrap()["endpoints"], 2);
}

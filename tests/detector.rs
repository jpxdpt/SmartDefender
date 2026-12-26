use defender_detector::{Detector, Event, Rule};

fn rules() -> Vec<Rule> {
    serde_yaml::from_str(include_str!("../examples/rules.yaml")).unwrap()
}

fn event(id: &str, endpoint: &str, seconds: u32, kind: &str) -> Event {
    serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "event_id": id,
        "endpoint_id": endpoint,
        "source": "synthetic",
        "timestamp_utc": format!("2026-12-23T22:00:{seconds:02}Z"),
        "event_type": kind
    }))
    .unwrap()
}

#[test]
fn replay_example_is_deterministic() {
    fn replay() -> String {
        let mut detector = Detector::new(rules()).unwrap();
        let alerts: Vec<_> = include_str!("../examples/events.jsonl")
            .lines()
            .flat_map(|line| {
                detector
                    .process(serde_json::from_str(line).unwrap())
                    .unwrap()
            })
            .collect();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].evidence_refs,
            ["synthetic-001", "synthetic-002", "synthetic-003"]
        );
        serde_json::to_string(&alerts).unwrap()
    }
    assert_eq!(replay(), replay());
}

#[test]
fn benign_and_different_endpoints_do_not_trigger() {
    let mut d = Detector::new(rules()).unwrap();
    for e in [
        event("1", "a", 0, "synthetic.file_changed"),
        event("2", "b", 1, "synthetic.file_changed"),
        event("3", "a", 2, "synthetic.benign"),
        event("4", "a", 15, "synthetic.file_changed"),
    ] {
        assert!(d.process(e).unwrap().is_empty());
    }
}

#[test]
fn duplicates_do_not_count_and_out_of_order_is_rejected() {
    let mut d = Detector::new(rules()).unwrap();
    let e = event("1", "a", 1, "synthetic.file_changed");
    assert!(d.process(e.clone()).unwrap().is_empty());
    assert!(d.process(e).unwrap().is_empty());
    assert!(
        d.process(event("2", "a", 2, "synthetic.file_changed"))
            .unwrap()
            .is_empty()
    );
    assert!(
        d.process(event("old", "a", 0, "synthetic.file_changed"))
            .is_err()
    );
    assert_eq!(
        d.process(event("3", "a", 3, "synthetic.file_changed"))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn cooldown_suppresses_repeated_alerts() {
    let mut d = Detector::new(rules()).unwrap();
    for i in 0..6 {
        let alerts = d
            .process(event(&i.to_string(), "a", i, "synthetic.file_changed"))
            .unwrap();
        assert_eq!(alerts.len(), usize::from(i == 2));
    }
}

#[test]
fn rejects_invalid_rules() {
    let mut r = rules();
    r[0].threshold = 0;
    assert!(Detector::new(r).is_err());
    let r = rules();
    assert!(Detector::new(vec![r[0].clone(), r[0].clone()]).is_err());
}

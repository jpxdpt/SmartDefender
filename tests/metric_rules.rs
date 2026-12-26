use chrono::{Duration, Utc};
use defender_detector::{Detector, Event, Rule, health::HealthMetrics};

fn event(
    endpoint: &str,
    seconds: i64,
    rate: Option<u32>,
    cpu: Option<u16>,
    available: u64,
) -> Event {
    Event {
        schema_version: 1,
        event_id: format!("{endpoint}-{seconds}"),
        endpoint_id: endpoint.into(),
        source: "defender.agent".into(),
        timestamp_utc: Utc::now() + Duration::seconds(seconds),
        event_type: "agent.heartbeat".into(),
        health: Some(HealthMetrics {
            cpu_basis_points: cpu,
            memory_total_bytes: 1000,
            memory_available_bytes: available,
            task_creations_per_second: rate,
        }),
    }
}
fn rules() -> Vec<Rule> {
    serde_yaml::from_str(include_str!("../examples/resource-rules.yaml")).unwrap()
}
#[test]
fn metric_rules_ignore_unavailable_and_low_values_and_correlate_per_endpoint() {
    let mut d = Detector::new(rules()).unwrap();
    assert!(
        d.process(event("A", 0, None, None, 500))
            .unwrap()
            .is_empty()
    );
    assert!(
        d.process(event("A", 1, Some(39), Some(8500), 500))
            .unwrap()
            .is_empty()
    );
    assert!(
        d.process(event("A", 2, Some(40), Some(9000), 100))
            .unwrap()
            .is_empty()
    );
    assert!(
        d.process(event("B", 2, Some(40), Some(9000), 100))
            .unwrap()
            .is_empty()
    );
    assert!(
        d.process(event("A", 3, Some(50), Some(9500), 50))
            .unwrap()
            .is_empty()
    );
    let snapshot = d.snapshot_json().unwrap();
    let mut d = Detector::restore_json(rules(), &snapshot).unwrap();
    let got = d.process(event("A", 4, Some(60), Some(10000), 0)).unwrap();
    assert_eq!(got.len(), 3);
    assert!(
        got.iter()
            .all(|a| a.endpoint_id == "A" && a.evidence_refs.len() == 3)
    );
    assert!(
        d.process(event("A", 5, Some(60), Some(10000), 0))
            .unwrap()
            .is_empty()
    );
    assert!(
        d.process(event("B", 5, None, None, 500))
            .unwrap()
            .is_empty()
    );
}
#[test]
fn metric_rule_schema_fails_closed_and_old_rules_serialization_unchanged() {
    let mut r = rules();
    r[0].metric_filter.as_mut().unwrap().at_least = 0;
    assert!(Detector::new(r).is_err());
    let mut r = rules();
    r[0].event_type = "filesystem.change".into();
    assert!(Detector::new(r).is_err());
    let mut r = rules();
    r[1].source = None;
    assert!(Detector::new(r).is_err());
    let old: Vec<Rule> = serde_yaml::from_str(include_str!("../examples/rules.yaml")).unwrap();
    let encoded = serde_json::to_string(&old).unwrap();
    assert!(!encoded.contains("metric_filter"));
}

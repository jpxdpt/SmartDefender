#[cfg(feature = "journal")]
use chrono::{Duration, Utc};
use defender_detector::{Event, health::HealthMetrics};
#[test]
fn legacy_event_bytes_still_canonical_and_health_bound_to_heartbeat() {
    let line = include_str!("../examples/events.jsonl")
        .lines()
        .next()
        .unwrap();
    let mut event: Event = serde_json::from_str(line).unwrap();
    assert_eq!(serde_json::to_string(&event).unwrap(), line);
    event.health = Some(HealthMetrics {
        cpu_basis_points: Some(1200),
        memory_total_bytes: 1024,
        memory_available_bytes: 256,
        task_creations_per_second: None,
    });
    assert!(event.validate().is_err());
    event.event_type = "agent.heartbeat".into();
    event.source = "defender.agent".into();
    assert!(event.validate().is_ok());
    event.health.as_mut().unwrap().memory_available_bytes = 1025;
    assert!(event.validate().is_err());
}
#[test]
#[cfg(feature = "journal")]
fn health_and_heartbeat_recency_are_returned_with_correct_scope() {
    use defender_detector::{Rule, journal::Journal};
    let now = Utc::now();
    let rules: Vec<Rule> = serde_yaml::from_str(include_str!("../examples/rules.yaml")).unwrap();
    let mut events = Vec::new();
    for (endpoint, age, source, kind) in [
        ("FRESH", 1, "defender.agent", "agent.heartbeat"),
        ("STALE", 20, "defender.agent", "agent.heartbeat"),
        ("FUTURE", -60, "defender.agent", "agent.heartbeat"),
        ("NO-HEARTBEAT", 1, "synthetic", "synthetic.benign"),
    ] {
        let event = Event {
            schema_version: 1,
            event_id: format!("event-{endpoint}"),
            endpoint_id: endpoint.into(),
            source: source.into(),
            timestamp_utc: now - Duration::seconds(age),
            event_type: kind.into(),
            health: (source == "defender.agent").then_some(HealthMetrics {
                cpu_basis_points: Some(2200),
                memory_total_bytes: 1024,
                memory_available_bytes: 512,
                task_creations_per_second: None,
            }),
        };
        events.push(serde_json::to_string(&event).unwrap());
    }
    let mut j = Journal::open(std::path::Path::new(":memory:")).unwrap();
    j.replay(rules, std::io::Cursor::new(events.join("\n")))
        .unwrap();
    let data = j.telemetry().unwrap();
    let devices = data["devices"].as_array().unwrap();
    for (endpoint, expected) in [
        ("FRESH", "recent_heartbeat"),
        ("STALE", "stale_heartbeat"),
        ("FUTURE", "clock_skew"),
        ("NO-HEARTBEAT", "no_heartbeat"),
    ] {
        let device = devices
            .iter()
            .find(|d| d["endpoint_id"] == endpoint)
            .unwrap();
        assert_eq!(device["status"], expected);
        if endpoint == "NO-HEARTBEAT" {
            assert!(device["health"].is_null());
        } else {
            assert_eq!(device["health"]["cpu_basis_points"], 2200);
        }
    }
}

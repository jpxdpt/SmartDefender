//! Synthetic detector-only throughput/latency test. Not a real-time Windows or idle-RAM measurement.
use chrono::{DateTime, Utc};
use defender_detector::{Detector, Event, Rule};
use std::time::Instant;
fn main() {
    let rules: Vec<Rule> = serde_yaml::from_str(include_str!("rules.yaml")).expect("demo rules");
    let mut detector = Detector::new(rules).expect("detector");
    let count = 100_000u32;
    let mut latencies = Vec::with_capacity(count as usize);
    let start = Instant::now();
    let mut alerts = 0;
    for i in 0..count {
        let event = Event {
            schema_version: 1,
            event_id: format!("synthetic-{i}"),
            endpoint_id: format!("LAB-{:02}", i % 50),
            source: "synthetic".into(),
            timestamp_utc: DateTime::<Utc>::from_timestamp(1_790_000_000 + i64::from(i / 100), 0)
                .unwrap(),
            event_type: if i % 6000 < 150 {
                "synthetic.file_changed"
            } else {
                "synthetic.benign"
            }
            .into(),
            health: None,
        };
        let t = Instant::now();
        alerts += detector.process(event).expect("within demo bounds").len();
        latencies.push(t.elapsed().as_nanos());
    }
    assert_eq!(alerts, 850, "expected synthetic clusters");
    let seconds = start.elapsed().as_secs_f64();
    latencies.sort_unstable();
    let at = |p: usize| latencies[(latencies.len() - 1) * p / 100] as f64 / 1000.;
    println!(
        "{}",
        serde_json::json!({"synthetic_events":count,"endpoints":50,"alerts":alerts,"seconds":seconds,"events_per_second":f64::from(count)/seconds,"process_latency_p50_us":at(50),"process_latency_p95_us":at(95),"process_latency_p99_us":at(99),"metrics":detector.metrics()})
    );
}

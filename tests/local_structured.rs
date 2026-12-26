#![cfg(feature = "agent")]
use defender_detector::{
    Event,
    investigator::{
        Observation, StructuredChoice, TriageRecommendation, compact_context, local_structured,
        validate_structured_choice,
    },
};
use serde_json::{Value, json};
fn alert() -> Value {
    json!({"alert_id":"test","endpoint_id":"LAB","severity":"high","rule_id":"FILE","summary":"Benign activity","evidence_refs":["e1","e2"]})
}
fn event(id: &str) -> Event {
    serde_json::from_value(json!({"schema_version":1,"event_id":id,"endpoint_id":"LAB","source":"filesystem.notify","timestamp_utc":"2026-12-24T04:00:00Z","event_type":"filesystem.change"})).unwrap()
}
fn choice(observation: Observation, evidence: Vec<usize>) -> StructuredChoice {
    StructuredChoice {
        observation,
        evidence,
        recommendation: TriageRecommendation::ReviewEvidence,
    }
}
#[test]
fn host_binds_model_selection_to_actual_event_refs() {
    let results = validate_structured_choice(
        &alert(),
        &[event("e1"), event("e2")],
        &choice(Observation::FileActivity, vec![2]),
    )
    .unwrap();
    assert_eq!(results.proposal.alert_id, "test");
    assert_eq!(results.proposal.evidence_refs, ["e2"]);
    assert_eq!(results.proposal.endpoint_id, "LAB");
    assert_eq!(results.decisions[0].disposition, "recommendation_only");
}
#[test]
fn rejects_wrong_scope_unsupported_observations_and_indices() {
    let evidence = [event("e1"), event("e2")];
    for c in [
        choice(Observation::ResourceMeasurements, vec![1]),
        choice(Observation::WindowsEventMetadata, vec![1]),
        choice(Observation::FileActivity, vec![]),
        choice(Observation::FileActivity, vec![0]),
        choice(Observation::FileActivity, vec![3]),
        choice(Observation::FileActivity, vec![1, 1]),
    ] {
        assert!(validate_structured_choice(&alert(), &evidence, &c).is_err());
    }
    let mut foreign = event("e1");
    foreign.endpoint_id = "OTHER".into();
    assert!(
        validate_structured_choice(
            &alert(),
            &[foreign],
            &choice(Observation::FileActivity, vec![1])
        )
        .is_err()
    );
    assert!(
        validate_structured_choice(
            &alert(),
            &[event("unrelated")],
            &choice(Observation::FileActivity, vec![1])
        )
        .is_err()
    );
    assert!(
        validate_structured_choice(
            &alert(),
            &[event("e1"), event("e1")],
            &choice(Observation::InsufficientContext, vec![1])
        )
        .is_err()
    );
}
#[test]
fn model_schema_does_not_allow_actions_or_untrusted_ids() {
    for value in [
        json!({"observation":"file_activity","evidence":[1],"recommendation":"shell"}),
        json!({"observation":"file_activity","evidence":[1],"recommendation":"request_containment_review"}),
        json!({"observation":"confirmed_malware","evidence":[1],"recommendation":"review_evidence"}),
        json!({"observation":"file_activity","evidence":[1],"recommendation":"review_evidence","endpoint_id":"OTHER"}),
    ] {
        assert!(serde_json::from_value::<StructuredChoice>(value).is_err());
    }
}
#[test]
fn unavailable_local_model_fails_without_fallback() {
    assert!(local_structured(&alert(), &[event("e1")], "invalid", 0).is_err());
}
#[test]
fn rejects_incomplete_wrong_model_and_invalid_server_reply() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    for (model, reason, content) in [
        (
            "other",
            "stop",
            r#"{"observation":"file_activity","evidence":[1],"recommendation":"review_evidence"}"#,
        ),
        (
            "local",
            "length",
            r#"{"observation":"file_activity","evidence":[1],"recommendation":"review_evidence"}"#,
        ),
        (
            "local",
            "stop",
            r#"{"observation":"file_activity","evidence":[47],"recommendation":"review_evidence"}"#,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let response=json!({"model":model,"choices":[{"finish_reason":reason,"message":{"content":content}}]}).to_string();
        let server = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 4096];
            loop {
                let read = client.read(&mut buf).unwrap();
                assert!(read > 0);
                request.extend_from_slice(&buf[..read]);
                if let Some(end) = request.windows(4).position(|x| x == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..end]);
                    let length: usize = headers
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(str::to_owned)
                        })
                        .unwrap()
                        .parse()
                        .unwrap();
                    if request.len() >= end + 4 + length {
                        let body: Value =
                            serde_json::from_slice(&request[end + 4..end + 4 + length]).unwrap();
                        assert!(body["response_format"]["schema"].is_object());
                        let data: Value =
                            serde_json::from_str(body["messages"][1]["content"].as_str().unwrap())
                                .unwrap();
                        assert!(
                            data.get("endpoint_id").is_none() && data.get("alert_id").is_none()
                        );
                        assert_eq!(data["evidence"][0]["refs"], json!([1]));
                        break;
                    }
                }
            }
            write!(client,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",response.len(),response).unwrap();
        });
        assert!(local_structured(&alert(), &[event("e1")], "local", port).is_err());
        server.join().unwrap();
    }
}
#[test]
fn compression_preserves_noncontiguous_exact_refs_and_measurements() {
    let mut events = vec![
        event("e1"),
        event("e2"),
        event("e3"),
        event("e4"),
        event("e5"),
        event("e6"),
    ];
    let mut a = alert();
    a["evidence_refs"] = json!(["e1", "e2", "e3", "e4", "e5", "e6"]);
    for idx in [1, 3, 5] {
        events[idx].source = "defender.agent".into();
        events[idx].event_type = "agent.heartbeat".into();
        events[idx].health = Some(defender_detector::health::HealthMetrics {
            cpu_basis_points: Some(100),
            memory_total_bytes: 20000,
            memory_available_bytes: 10000,
            task_creations_per_second: Some(5),
        });
    }
    events[5].health.as_mut().unwrap().cpu_basis_points = Some(101);
    let (ctx, metrics) = compact_context(&a, &events).unwrap();
    assert_eq!(metrics.references, 6);
    assert_eq!(metrics.groups, 3);
    assert_eq!(ctx["evidence"][0]["refs"], json!([1, 3, 5]));
    assert_eq!(ctx["evidence"][1]["refs"], json!([2, 4]));
    assert_eq!(ctx["evidence"][2]["refs"], json!([6]));
    assert!(ctx["evidence"][0].get("health").is_none());
    assert_eq!(ctx["evidence"][1]["health"]["cpu_basis_points"], 100);
    assert_eq!(ctx["evidence"][2]["health"]["cpu_basis_points"], 101);
    assert!(metrics.input_bytes < metrics.ungrouped_bytes);
    assert_eq!(ctx.to_string().len(), metrics.input_bytes);
    let expected = validate_structured_choice(
        &a,
        &events,
        &choice(Observation::ResourceMeasurements, vec![4, 6]),
    )
    .unwrap();
    assert_eq!(expected.proposal.evidence_refs, ["e4", "e6"]);
    assert!(
        validate_structured_choice(
            &a,
            &events,
            &choice(Observation::ResourceMeasurements, vec![3])
        )
        .is_err()
    );
    let mut bad = events.clone();
    bad[0].endpoint_id = "OTHER".into();
    assert!(compact_context(&a, &bad).is_err());
}
#[test]
fn sixteen_identical_file_events_reduce_context_and_keep_every_ref() {
    let events: Vec<_> = (1..=16).map(|i| event(&format!("e{i}"))).collect();
    let mut a = alert();
    a["evidence_refs"] = json!(events.iter().map(|e| &e.event_id).collect::<Vec<_>>());
    let (ctx, m) = compact_context(&a, &events).unwrap();
    assert_eq!(m.groups, 1);
    assert_eq!(m.references, 16);
    assert_eq!(
        ctx["evidence"][0]["refs"],
        json!((1..=16).collect::<Vec<_>>())
    );
    assert!(m.input_bytes * 2 < m.ungrouped_bytes);
    assert!(ctx.get("endpoint_id").is_none() && ctx.get("alert_id").is_none());
    assert!(!ctx.to_string().contains("e16"));
    assert_eq!(
        validate_structured_choice(&a, &events, &choice(Observation::FileActivity, vec![16]))
            .unwrap()
            .proposal
            .evidence_refs,
        ["e16"]
    );
}

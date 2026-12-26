#![cfg(feature = "agent")]
use defender_detector::investigator::{ActionKind, Proposal, demo_proposal, evaluate};
use serde_json::json;
fn alert() -> serde_json::Value {
    json!({"alert_id":"demo-1","endpoint_id":"LAB","severity":"high","rule_id":"R","summary":"Synthetic test","evidence_refs":["e1","e2"]})
}
fn proposal() -> Proposal {
    Proposal {
        alert_id: "demo-1".into(),
        endpoint_id: "LAB".into(),
        assessment: "Possível incidente, requer investigação".into(),
        evidence_refs: vec!["e1".into()],
        actions: vec![ActionKind::RequestContainmentReview],
    }
}
#[test]
fn containment_never_executes() {
    let v = evaluate(&alert(), proposal()).unwrap();
    assert_eq!(v.mode, "observation_only_no_actions_executed");
    assert_eq!(
        v.decisions[0].disposition,
        "human_approval_required_no_executor"
    );
}
#[test]
fn rejects_cross_endpoint_or_unknown_evidence() {
    let mut p = proposal();
    p.endpoint_id = "OTHER".into();
    assert!(evaluate(&alert(), p).is_err());
    let mut p = proposal();
    p.evidence_refs.push("foreign".into());
    assert!(evaluate(&alert(), p).is_err());
}
#[test]
fn rejects_untyped_action_and_extra_fields() {
    let bad = json!({"alert_id":"demo-1","endpoint_id":"LAB","assessment":"bad","evidence_refs":["e1"],"actions":["shell"]});
    assert!(serde_json::from_value::<Proposal>(bad).is_err());
    let bad = json!({"alert_id":"demo-1","endpoint_id":"LAB","assessment":"ok","evidence_refs":["e1"],"actions":["review_evidence"],"command":"ignored?"});
    assert!(serde_json::from_value::<Proposal>(bad).is_err());
}
#[test]
fn demo_is_explicitly_not_ai_and_no_actions_run() {
    let p = demo_proposal(&alert()).unwrap();
    assert!(p.proposal.assessment.contains("não uma resposta de IA"));
    assert_eq!(p.mode, "observation_only_no_actions_executed");
}
#[test]
fn simulation_is_approval_bound_and_virtual_only() {
    use defender_detector::investigator::simulate_containment;
    let a = alert();
    assert!(simulate_containment(&a, false).is_err());
    let sim = simulate_containment(&a, true).unwrap();
    assert_eq!(sim.mode, "virtual_sandbox_no_os_changes");
    assert_eq!(sim.real_operations, 0);
    assert!(sim.verified_virtual_state);
    let mut low = a;
    low["severity"] = json!("medium");
    assert!(simulate_containment(&low, true).is_err());
}

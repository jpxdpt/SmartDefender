use defender_detector::{
    Rule,
    evaluate::{Corpus, evaluate},
};

#[test]
fn filesystem_context_validation_and_legacy_baseline_use_same_cases() {
    let context_rules: Vec<Rule> =
        serde_yaml::from_str(include_str!("../examples/files-context-rules.yaml")).unwrap();
    let legacy_rules: Vec<Rule> =
        serde_yaml::from_str(include_str!("../examples/files-rules.yaml")).unwrap();
    let validation: Corpus =
        serde_json::from_str(include_str!("../examples/files-context-validation.json")).unwrap();

    let context_report = evaluate(context_rules, validation).unwrap();
    assert_eq!(context_report.cases, 11);
    // Experimental triage can flag benign workflows: the three added
    // authorized scenarios are labeled as known false positives.
    assert_eq!(context_report.expected_signal_cases, 2);
    assert_eq!(context_report.true_positive_cases, 2);
    assert_eq!(context_report.false_positive_cases, 4);
    assert_eq!(context_report.true_negative_cases, 5);
    assert_eq!(context_report.false_negative_cases, 0);

    // Synthetic count-only baseline: project the exact same validation events
    // to filesystem.change. This is not equivalent to historical Windows
    // acquisition: notify 8.2.2 reports FILE_ACTION_MODIFIED as ModifyKind::Any,
    // which the legacy Windows profile excludes.
    let mut baseline: Corpus =
        serde_json::from_str(include_str!("../examples/files-context-validation.json")).unwrap();
    for case in &mut baseline.cases {
        for expected in &mut case.expected_rules {
            *expected = "FILESYSTEM-BURST-DEMO".into();
        }
        for event in &mut case.events {
            if event.source == "filesystem.notify" {
                event.event_type = "filesystem.change".into();
            }
        }
    }
    let legacy_report = evaluate(legacy_rules, baseline).unwrap();
    assert_eq!(legacy_report.cases, context_report.cases);
    assert_eq!(legacy_report.alert_cases, 8);
    assert_eq!(legacy_report.true_positive_cases, 2);
    assert_eq!(legacy_report.false_positive_cases, 6);
    assert_eq!(legacy_report.true_negative_cases, 3);
    assert_eq!(legacy_report.false_negative_cases, 0);
}

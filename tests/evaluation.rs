use defender_detector::{
    Rule,
    evaluate::{Corpus, evaluate},
};
#[test]
fn fixture_corpus_reports_known_false_positive_without_hiding_it() {
    let rules: Vec<Rule> =
        serde_yaml::from_str(include_str!("../examples/corpus-rules.yaml")).unwrap();
    let corpus: Corpus =
        serde_json::from_str(include_str!("../examples/evaluation-corpus.json")).unwrap();
    let report = evaluate(rules, corpus).unwrap();
    assert_eq!(report.cases, 9);
    assert_eq!(report.exact_match_cases, 8);
    assert_eq!(report.false_positive_cases, 1);
    assert_eq!(report.false_negative_cases, 0);
    assert_eq!(
        report.mode,
        "synthetic_expected_signals_not_production_accuracy"
    );
    assert_eq!(
        report.results.last().unwrap().unexpected,
        ["FILESYSTEM-BURST-DEMO"]
    );
}

#[test]
fn wrong_rule_counts_as_both_missing_and_unexpected_not_true_positive() {
    let rules: Vec<Rule> =
        serde_yaml::from_str(include_str!("../examples/corpus-rules.yaml")).unwrap();
    let mut corpus: Corpus =
        serde_json::from_str(include_str!("../examples/evaluation-corpus.json")).unwrap();
    let mut case = corpus.cases.remove(2);
    case.expected_rules = vec!["FILESYSTEM-BURST-DEMO".into()];
    corpus.cases = vec![case];
    let report = evaluate(rules, corpus).unwrap();
    assert_eq!(report.true_positive_cases, 0);
    assert_eq!(report.false_positive_cases, 1);
    assert_eq!(report.false_negative_cases, 1);
    assert_eq!(report.exact_match_cases, 0);
}

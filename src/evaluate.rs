//! Offline labelled-fixture evaluation. Counts expected detection signals,
//! not verified malicious activity and not production precision/recall.
use crate::{Detector, Event, Rule};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    pub schema_version: u32,
    pub cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub description: String,
    pub expected_rules: Vec<String>,
    pub events: Vec<Event>,
}
#[derive(Serialize)]
pub struct CaseResult {
    pub id: String,
    pub description: String,
    pub events: usize,
    pub expected_rules: Vec<String>,
    pub observed_rules: Vec<String>,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
    pub passed: bool,
}
#[derive(Serialize)]
pub struct Report {
    pub mode: &'static str,
    pub cases: usize,
    pub expected_signal_cases: usize,
    pub alert_cases: usize,
    pub true_positive_cases: usize,
    pub false_positive_cases: usize,
    pub true_negative_cases: usize,
    pub false_negative_cases: usize,
    pub exact_match_cases: usize,
    pub results: Vec<CaseResult>,
}
pub fn evaluate(rules: Vec<Rule>, corpus: Corpus) -> Result<Report, String> {
    Detector::new(rules.clone())?;
    if corpus.schema_version != 1 || corpus.cases.is_empty() || corpus.cases.len() > 100 {
        return Err("corpus inválido ou acima do limite".into());
    }
    let rule_ids: HashSet<_> = rules.iter().map(|r| r.id.as_str()).collect();
    let mut ids = HashSet::new();
    let mut report = Report {
        mode: "synthetic_expected_signals_not_production_accuracy",
        cases: corpus.cases.len(),
        expected_signal_cases: 0,
        alert_cases: 0,
        true_positive_cases: 0,
        false_positive_cases: 0,
        true_negative_cases: 0,
        false_negative_cases: 0,
        exact_match_cases: 0,
        results: Vec::new(),
    };
    for case in corpus.cases {
        if case.id.trim().is_empty()
            || case.id.len() > 128
            || case.description.len() > 1024
            || case.events.len() > 1000
            || !ids.insert(case.id.clone())
        {
            return Err("caso inválido, repetido ou acima do limite".into());
        }
        let expected: BTreeSet<_> = case.expected_rules.iter().cloned().collect();
        if expected.len() != case.expected_rules.len()
            || expected.iter().any(|id| !rule_ids.contains(id.as_str()))
        {
            return Err(format!("regras esperadas inválidas no caso {}", case.id));
        }
        let mut detector = Detector::new(rules.clone())?;
        let mut observed = BTreeSet::new();
        let event_count = case.events.len();
        for event in case.events {
            for alert in detector
                .process(event)
                .map_err(|e| format!("caso {}: {e}", case.id))?
            {
                observed.insert(alert.rule_id);
            }
        }
        let missing: Vec<_> = expected.difference(&observed).cloned().collect();
        let unexpected: Vec<_> = observed.difference(&expected).cloned().collect();
        let passed = missing.is_empty() && unexpected.is_empty();
        report.expected_signal_cases += usize::from(!expected.is_empty());
        report.alert_cases += usize::from(!observed.is_empty());
        report.exact_match_cases += usize::from(passed);
        // A wrong rule must not count as a successful detection. A case may
        // simultaneously have a matched signal, missing signals and extras.
        report.true_positive_cases += usize::from(!expected.is_disjoint(&observed));
        report.false_positive_cases += usize::from(!unexpected.is_empty());
        report.true_negative_cases += usize::from(expected.is_empty() && observed.is_empty());
        report.false_negative_cases += usize::from(!missing.is_empty());
        report.results.push(CaseResult {
            id: case.id,
            description: case.description,
            events: event_count,
            expected_rules: expected.into_iter().collect(),
            observed_rules: observed.into_iter().collect(),
            missing,
            unexpected,
            passed,
        });
    }
    Ok(report)
}

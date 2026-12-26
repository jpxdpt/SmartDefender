use defender_detector::{
    Detector, Rule, Severity,
    ingest::{normalize_windows_xml, normalize_windows_xml_in_channel},
};

const SECURITY: &str = "Microsoft-Windows-Security-Auditing";
const EVENTLOG: &str = "Microsoft-Windows-Eventlog";
const AV_CH: &str = "Microsoft-Windows-Windows Defender/Operational";
const AV: &str = "Microsoft-Windows-Windows Defender";
const SYSMON_CH: &str = "Microsoft-Windows-Sysmon/Operational";
const SYSMON: &str = "Microsoft-Windows-Sysmon";

fn policy() -> Vec<Rule> {
    serde_yaml::from_str(include_str!("../examples/windows-observation-rules.yaml")).unwrap()
}
fn xml(channel: &str, provider: &str, code: u32, record: u64) -> String {
    format!(
        r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{code}</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="2026-12-24T03:00:00Z"/><Channel>{channel}</Channel><Computer>private-host</Computer></System><EventData><Data Name="TargetUserName">private-user</Data><Data Name="CommandLine">private-command</Data></EventData></Event>"#
    )
}
#[test]
fn eight_new_signals_are_exact_and_keep_numeric_types() {
    let signals = [
        (
            "Security",
            EVENTLOG,
            1102,
            "WINDOWS-AUDIT-LOG-CLEARED",
            Severity::High,
        ),
        (
            "Security",
            SECURITY,
            4719,
            "WINDOWS-AUDIT-POLICY-CHANGE",
            Severity::Medium,
        ),
        (
            "Security",
            SECURITY,
            4697,
            "WINDOWS-SERVICE-INSTALL",
            Severity::Low,
        ),
        (
            "Security",
            SECURITY,
            4698,
            "WINDOWS-SCHEDULED-TASK-CREATED",
            Severity::Low,
        ),
        (
            "Security",
            SECURITY,
            4732,
            "WINDOWS-LOCAL-GROUP-MEMBER-ADDED",
            Severity::Low,
        ),
        (
            AV_CH,
            AV,
            5001,
            "WINDOWS-AV-REALTIME-DISABLED",
            Severity::High,
        ),
        (
            SYSMON_CH,
            SYSMON,
            16,
            "WINDOWS-SYSMON-CONFIG-CHANGE",
            Severity::Medium,
        ),
        (
            SYSMON_CH,
            SYSMON,
            255,
            "WINDOWS-SYSMON-INTERNAL-ERROR",
            Severity::Medium,
        ),
    ];
    assert_eq!(policy().len(), 10);
    for (channel, provider, code, rule, severity) in signals {
        let mut d = Detector::new(policy()).unwrap();
        for (i, (wrong_channel, wrong_provider)) in
            [("Application", provider), (channel, "Other-Provider")]
                .into_iter()
                .enumerate()
        {
            let evt = normalize_windows_xml(
                &xml(wrong_channel, wrong_provider, code, i as u64 + 1),
                "LAB",
            )
            .unwrap();
            assert!(d.process(evt).unwrap().is_empty(), "{rule} wrong origin");
        }
        let evt =
            normalize_windows_xml_in_channel(&xml(channel, provider, code, 3), "LAB", channel)
                .unwrap();
        assert_eq!(evt.event_type, format!("windows.event.{code}"));
        let serialized = serde_json::to_string(&evt).unwrap();
        assert!(!serialized.contains("private-"));
        let alerts = d.process(evt.clone()).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, rule);
        assert_eq!(alerts[0].severity, severity);
        assert_eq!(alerts[0].evidence_refs, vec![evt.event_id.clone()]);
        assert!(d.process(evt).unwrap().is_empty());
    }
}
#[test]
fn routine_context_is_not_promoted_to_an_attack() {
    let mut d = Detector::new(policy()).unwrap();
    let cases = [
        ("Security", SECURITY, 4624),
        ("Security", SECURITY, 4688),
        (AV_CH, AV, 5000),
        (AV_CH, AV, 1117),
        (SYSMON_CH, SYSMON, 1),
        (SYSMON_CH, SYSMON, 3),
        (SYSMON_CH, SYSMON, 4),
        (SYSMON_CH, SYSMON, 11),
    ];
    for (i, (ch, provider, code)) in cases.into_iter().enumerate() {
        assert!(
            d.process(
                normalize_windows_xml(&xml(ch, provider, code, i as u64 + 1), "LAB").unwrap()
            )
            .unwrap()
            .is_empty()
        );
    }
}
#[test]
fn aliases_require_correct_channel_and_provider_and_native_binding() {
    let raw = xml("Security", SECURITY, 4625, 1);
    assert_eq!(
        normalize_windows_xml_in_channel(&raw, "LAB", "security")
            .unwrap()
            .event_type,
        "windows.security.logon_failure"
    );
    assert!(normalize_windows_xml_in_channel(&raw, "LAB", "System").is_err());
    let wrong = xml("Application", SECURITY, 4625, 1);
    assert_eq!(
        normalize_windows_xml(&wrong, "LAB").unwrap().event_type,
        "windows.event.4625"
    );
    let wrong_provider = xml("Security", "Other", 4625, 1);
    assert_eq!(
        normalize_windows_xml(&wrong_provider, "LAB")
            .unwrap()
            .event_type,
        "windows.event.4625"
    );
    assert!(
        normalize_windows_xml(
            &xml("Security:Microsoft-Windows", "Eventlog", 1102, 1),
            "LAB"
        )
        .is_err()
    );
    assert!(
        normalize_windows_xml(
            &xml("Security", "Microsoft:Windows-Eventlog", 1102, 1),
            "LAB"
        )
        .is_err()
    );
}
#[test]
fn previous_logon_rule_still_needs_five_failures_on_same_endpoint() {
    let mut d = Detector::new(policy()).unwrap();
    for i in 1..=4 {
        let raw = xml("Security", SECURITY, 4625, i);
        assert!(
            d.process(normalize_windows_xml(&raw, "A").unwrap())
                .unwrap()
                .is_empty()
        );
    }
    assert!(
        d.process(normalize_windows_xml(&xml("Security", SECURITY, 4625, 5), "B").unwrap())
            .unwrap()
            .is_empty()
    );
    let alerts = d
        .process(normalize_windows_xml(&xml("Security", SECURITY, 4625, 5), "A").unwrap())
        .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "WINDOWS-LOGON-FAILURE-DEMO");
}

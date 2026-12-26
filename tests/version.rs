#[test]
fn cli_reports_actual_build_and_features() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_defender-detector"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["os"], std::env::consts::OS);
    assert_eq!(json["arch"], std::env::consts::ARCH);
    assert_eq!(json["mode"], "observation_only_no_real_containment");
    assert_eq!(json["features"]["journal"], cfg!(feature = "journal"));
    assert_eq!(json["features"]["dashboard"], cfg!(feature = "dashboard"));
    assert_eq!(json["features"]["agent"], cfg!(feature = "agent"));
    assert_eq!(json["features"]["transport"], cfg!(feature = "transport"));
    assert_eq!(json["features"]["windows_event_log"], cfg!(windows));
    assert_eq!(json["features"]["demo_lab"], cfg!(feature = "demo-lab"));
}

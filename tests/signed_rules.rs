use defender_detector::signed_rules::{signature_message, verify_rule_bytes};
use ed25519_dalek::{Signer, SigningKey};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn signed_rules_require_exact_bytes_and_the_pinned_key() {
    // Synthetic deterministic test-only keys. Never use these keys operationally.
    let key = SigningKey::from_bytes(&[17; 32]);
    let other = SigningKey::from_bytes(&[19; 32]);
    let data = b"- id: test\n";
    let signature = key.sign(&signature_message(data));
    let pubkey = hex(key.verifying_key().as_bytes());
    let sig = hex(&signature.to_bytes());
    assert!(verify_rule_bytes(data, pubkey.as_bytes(), sig.as_bytes()).is_ok());
    assert!(verify_rule_bytes(b"- id: changed\n", pubkey.as_bytes(), sig.as_bytes()).is_err());
    assert!(
        verify_rule_bytes(
            data,
            hex(other.verifying_key().as_bytes()).as_bytes(),
            sig.as_bytes()
        )
        .is_err()
    );
    assert!(verify_rule_bytes(data, pubkey.as_bytes(), b"broken").is_err());
    assert!(verify_rule_bytes(data, b"broken", sig.as_bytes()).is_err());
    // Signature for a different protocol cannot authorize a rule file.
    assert!(
        verify_rule_bytes(
            data,
            pubkey.as_bytes(),
            hex(&key.sign(data).to_bytes()).as_bytes()
        )
        .is_err()
    );
}

#[test]
fn cli_fails_closed_when_signature_or_key_missing() {
    use std::{
        fs,
        process::Command,
        time::{SystemTime, UNIX_EPOCH},
    };
    let dir = std::env::temp_dir().join(format!(
        "defender-signature-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let rules = dir.join("rules.yaml");
    let bytes = include_bytes!("../examples/rules.yaml");
    fs::write(&rules, bytes).unwrap();
    let key_path = dir.join("public.hex");
    let key = SigningKey::from_bytes(&[17; 32]);
    fs::write(&key_path, hex(key.verifying_key().as_bytes())).unwrap();
    let events = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/events.jsonl");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_defender-detector"))
            .env("DEFENDER_RULE_VERIFY_KEY", &key_path)
            .args(["replay"])
            .arg(&rules)
            .arg(&events)
            .output()
            .unwrap()
    };
    assert!(!run().status.success());
    fs::write(
        dir.join("rules.yaml.sig"),
        hex(&key.sign(&signature_message(bytes)).to_bytes()),
    )
    .unwrap();
    assert!(run().status.success());
    fs::write(&rules, [bytes.as_slice(), b"\n"].concat()).unwrap();
    assert!(!run().status.success());
    fs::remove_dir_all(dir).unwrap();
}

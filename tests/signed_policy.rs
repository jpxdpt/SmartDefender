#![cfg(all(feature = "journal", feature = "demo-lab"))]
use defender_detector::signed_policy as p;
use ed25519_dalek::{Signer, SigningKey};
use std::process::Command;

const RULES: &[u8] = include_bytes!("../examples/rules.yaml");
const SCOPE: &str = "school-lab";
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn signer() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
} // test only
fn bundle(seq: i64, rules: &[u8], scope: &str) -> (Vec<u8>, Vec<u8>) {
    let m = serde_json::to_vec(&p::Manifest {
        schema_version: 1,
        scope: scope.into(),
        sequence: seq,
        rules_sha256: p::sha256(rules),
    })
    .unwrap();
    let sig = hex(&signer().sign(&p::signature_message(&m)).to_bytes()).into_bytes();
    (m, sig)
}
fn pubkey() -> Vec<u8> {
    hex(signer().verifying_key().as_bytes()).into_bytes()
}
#[test]
fn explicit_monotonic_acceptance_and_scope() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("policy.db");
    let (a, sa) = bundle(1, RULES, SCOPE);
    let (b, sb) = bundle(2, RULES, SCOPE);
    let k = pubkey();
    assert!(p::accept(&db, RULES, &a, &sa, &k, SCOPE).is_err());
    assert!(!db.exists());
    assert!(p::load_accepted(&db, RULES, &a, &sa, &k, SCOPE).is_err());
    p::init(&db, RULES, &a, &sa, &k, SCOPE).unwrap();
    assert!(p::init(&db, RULES, &b, &sb, &k, SCOPE).is_err());
    p::load_accepted(&db, RULES, &a, &sa, &k, SCOPE).unwrap();
    assert!(p::load_accepted(&db, RULES, &b, &sb, &k, SCOPE).is_err());
    p::accept(&db, RULES, &b, &sb, &k, SCOPE).unwrap();
    p::accept(&db, RULES, &b, &sb, &k, SCOPE).unwrap();
    assert!(p::accept(&db, RULES, &a, &sa, &k, SCOPE).is_err());
    assert!(p::load_accepted(&db, RULES, &a, &sa, &k, SCOPE).is_err());
    let mut divergent = b.clone();
    divergent.push(b' ');
    let sd = hex(&signer().sign(&p::signature_message(&divergent)).to_bytes());
    assert!(p::accept(&db, RULES, &divergent, sd.as_bytes(), &k, SCOPE).is_err());
    assert!(p::load_accepted(&db, RULES, &divergent, sd.as_bytes(), &k, SCOPE).is_err());
    let (other, os) = bundle(3, RULES, "other");
    assert!(p::accept(&db, RULES, &other, &os, &k, "other").is_err());
    let other_key = SigningKey::from_bytes(&[43; 32]);
    let os = hex(&other_key.sign(&p::signature_message(&b)).to_bytes());
    assert!(
        p::accept(
            &db,
            RULES,
            &b,
            os.as_bytes(),
            hex(other_key.verifying_key().as_bytes()).as_bytes(),
            SCOPE
        )
        .is_err()
    );
    p::load_accepted(&db, RULES, &b, &sb, &k, SCOPE).unwrap();
}
#[test]
fn invalid_bundles_and_state_refused() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("policy.db");
    let k = pubkey();
    let (a, sa) = bundle(1, RULES, SCOPE);
    p::init(&db, RULES, &a, &sa, &k, SCOPE).unwrap();
    let (b, sb) = bundle(2, RULES, SCOPE);
    assert!(p::accept(&db, b"tamper", &b, &sb, &k, SCOPE).is_err());
    assert!(p::accept(&db, RULES, &b, &sa, &k, SCOPE).is_err());
    let bad = b"not a valid rule document";
    let (m, s) = bundle(3, bad, SCOPE);
    assert!(p::accept(&db, bad, &m, &s, &k, SCOPE).is_err());
    let (m, s) = bundle(0, RULES, SCOPE);
    assert!(p::accept(&db, RULES, &m, &s, &k, SCOPE).is_err());
    let wrong = hex(&signer()
        .sign(&defender_detector::signed_rules::signature_message(&b))
        .to_bytes());
    assert!(p::accept(&db, RULES, &b, wrong.as_bytes(), &k, SCOPE).is_err());
    p::load_accepted(&db, RULES, &a, &sa, &k, SCOPE).unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute("UPDATE policy_floor SET sequence=2", [])
        .unwrap();
    assert!(p::accept(&db, RULES, &b, &sb, &k, SCOPE).is_err());
    conn.execute("DELETE FROM policy_floor", []).unwrap();
    assert!(p::load_accepted(&db, RULES, &a, &sa, &k, SCOPE).is_err());
    assert!(p::accept(&db, RULES, &b, &sb, &k, SCOPE).is_err());
}
#[test]
fn concurrent_acceptance_cannot_lower_floor() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("policy.db");
    let k = pubkey();
    let (a, sa) = bundle(1, RULES, SCOPE);
    p::init(&db, RULES, &a, &sa, &k, SCOPE).unwrap();
    let handles: Vec<_> = (2..=8)
        .map(|seq| {
            let db = db.clone();
            std::thread::spawn(move || {
                let (m, s) = bundle(seq, RULES, SCOPE);
                p::accept(&db, RULES, &m, &s, &pubkey(), SCOPE).is_ok()
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(results[6]);
    let (m, s) = bundle(8, RULES, SCOPE);
    p::load_accepted(&db, RULES, &m, &s, &k, SCOPE).unwrap();
    let (m, s) = bundle(7, RULES, SCOPE);
    assert!(p::accept(&db, RULES, &m, &s, &k, SCOPE).is_err());
}
#[test]
fn cli_opt_in_fails_closed_and_legacy_works() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("policy.db");
    let rules = d.path().join("rules.yaml");
    let key = d.path().join("public.hex");
    std::fs::write(&rules, RULES).unwrap();
    std::fs::write(&key, pubkey()).unwrap();
    let manifest = d.path().join("rules.yaml.policy.json");
    let sig = d.path().join("rules.yaml.policy.json.sig");
    let (m, s) = bundle(1, RULES, SCOPE);
    std::fs::write(&manifest, &m).unwrap();
    std::fs::write(&sig, &s).unwrap();
    let new_cmd = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_defender-detector"));
        cmd.env_remove("DEFENDER_RULE_VERIFY_KEY")
            .env_remove("DEFENDER_POLICY_STATE")
            .env_remove("DEFENDER_POLICY_SCOPE");
        cmd
    };
    let cmd = |verb: &str| {
        new_cmd()
            .arg(verb)
            .arg(&db)
            .arg(SCOPE)
            .arg(&rules)
            .arg(&key)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(!cmd("verify-signed-policy"));
    assert!(cmd("init-signed-policy"));
    assert!(cmd("verify-signed-policy"));
    let events = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/events.jsonl");
    let run = |state: bool, scope: bool| {
        let mut c = new_cmd();
        c.env("DEFENDER_RULE_VERIFY_KEY", &key);
        if state {
            c.env("DEFENDER_POLICY_STATE", &db);
        }
        if scope {
            c.env("DEFENDER_POLICY_SCOPE", SCOPE);
        }
        c.arg("replay")
            .arg(&rules)
            .arg(&events)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(!run(true, false));
    assert!(!run(false, true));
    assert!(run(true, true));
    let (m, s) = bundle(2, RULES, SCOPE);
    std::fs::write(&manifest, &m).unwrap();
    std::fs::write(&sig, &s).unwrap();
    assert!(!run(true, true));
    assert!(cmd("accept-signed-policy"));
    assert!(run(true, true));
    let legacy = hex(&signer()
        .sign(&defender_detector::signed_rules::signature_message(RULES))
        .to_bytes());
    std::fs::write(d.path().join("rules.yaml.sig"), legacy).unwrap();
    assert!(run(false, false));
    assert!(
        !new_cmd()
            .env("DEFENDER_POLICY_SCOPE", SCOPE)
            .args(["demo-lab", "30"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

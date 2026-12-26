//! Offline, explicitly accepted policy versions. One protected local state per scope.
//! Does not protect against replacement of the entire state or a compromised signer.
use crate::ingest::MAX_RULE_BYTES;
use crate::signed_rules::decode_hex;
use crate::{Detector, Rule};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, path::Path, time::Duration};

pub const MAX_MANIFEST_BYTES: usize = 4096;
const DOMAIN: &[u8] = b"defender-signed-policy-v1\0";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub scope: String,
    pub sequence: i64,
    pub rules_sha256: String,
}
pub fn signature_message(bytes: &[u8]) -> Vec<u8> {
    [DOMAIN, bytes].concat()
}
pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn valid_scope(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn key(bytes: &[u8]) -> Result<VerifyingKey> {
    Ok(VerifyingKey::from_bytes(&decode_hex::<32>(bytes)?)?)
}
fn parse_signed(bytes: &[u8], sig: &[u8], key: &VerifyingKey, scope: &str) -> Result<Manifest> {
    if bytes.len() > MAX_MANIFEST_BYTES || sig.len() > 256 || !valid_scope(scope) {
        return Err("manifesto ou âmbito inválido".into());
    }
    let sig = Signature::from_bytes(&decode_hex::<64>(sig)?);
    key.verify_strict(&signature_message(bytes), &sig)?;
    let m: Manifest = serde_json::from_slice(bytes)?;
    if m.schema_version != 1
        || m.scope != scope
        || m.sequence <= 0
        || m.rules_sha256.len() != 64
        || !m
            .rules_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("manifesto: versão, âmbito, sequência ou digest inválido".into());
    }
    Ok(m)
}
struct Bundle<'a> {
    bytes: &'a [u8],
    sig: &'a [u8],
    key: VerifyingKey,
    manifest: Manifest,
    rules: Vec<Rule>,
}
impl<'a> Bundle<'a> {
    fn verify(
        rules: &[u8],
        bytes: &'a [u8],
        sig: &'a [u8],
        pubkey: &[u8],
        scope: &str,
    ) -> Result<Self> {
        if rules.len() > MAX_RULE_BYTES {
            return Err("regras excedem limite".into());
        }
        let key = key(pubkey)?;
        let manifest = parse_signed(bytes, sig, &key, scope)?;
        if manifest.rules_sha256 != sha256(rules) {
            return Err("digest das regras não corresponde à política".into());
        }
        let rules: Vec<Rule> = serde_yaml::from_slice(rules)?;
        Detector::new(rules.clone())?;
        Ok(Self {
            bytes,
            sig,
            key,
            manifest,
            rules,
        })
    }
}
#[derive(Debug, Serialize)]
pub struct PolicyStatus {
    pub scope: String,
    pub sequence: i64,
    pub manifest_sha256: String,
    pub rules_sha256: String,
    pub signer_sha256: String,
}
impl Bundle<'_> {
    fn status(&self) -> PolicyStatus {
        PolicyStatus {
            scope: self.manifest.scope.clone(),
            sequence: self.manifest.sequence,
            manifest_sha256: sha256(self.bytes),
            rules_sha256: self.manifest.rules_sha256.clone(),
            signer_sha256: sha256(self.key.as_bytes()),
        }
    }
}
fn open(path: &Path, read_only: bool) -> Result<Connection> {
    let flags = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(Duration::from_secs(3))?;
    if !read_only {
        conn.execute_batch("PRAGMA synchronous=FULL;")?;
    }
    Ok(conn)
}
fn load(conn: &Connection, bundle: &Bundle<'_>) -> Result<(Vec<u8>, Manifest)> {
    // Reject missing rows/schema instead of treating loss of state as first use.
    let (scope,pin,seq,bytes,sig):(String,Vec<u8>,i64,Vec<u8>,Vec<u8>)=conn.query_row(
        "SELECT scope,signer,sequence,manifest,signature FROM policy_floor WHERE id=1 AND length(manifest)<=4096 AND length(signature)<=256",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
    if scope != bundle.manifest.scope || pin != bundle.key.as_bytes() {
        return Err("âmbito ou chave estatal não corresponde à configuração".into());
    }
    let previous = parse_signed(&bytes, &sig, &bundle.key, &scope)?;
    if previous.sequence != seq {
        return Err("sequência do estado inconsistente".into());
    }
    Ok((bytes, previous))
}
pub fn verify(
    rules: &[u8],
    manifest: &[u8],
    signature: &[u8],
    pubkey: &[u8],
    scope: &str,
) -> Result<PolicyStatus> {
    Ok(Bundle::verify(rules, manifest, signature, pubkey, scope)?.status())
}
pub fn init(
    path: &Path,
    rules: &[u8],
    manifest: &[u8],
    signature: &[u8],
    pubkey: &[u8],
    scope: &str,
) -> Result<PolicyStatus> {
    let b = Bundle::verify(rules, manifest, signature, pubkey, scope)?;
    // Explicit, one-time initialization of a new file, never overwrite existing state.
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    drop(options.open(path)?);
    let mut conn = open(path, false)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE policy_floor(id INTEGER PRIMARY KEY CHECK(id=1),scope TEXT NOT NULL,signer BLOB NOT NULL,sequence INTEGER NOT NULL CHECK(sequence>0),manifest BLOB NOT NULL,signature BLOB NOT NULL);")?;
    tx.execute(
        "INSERT INTO policy_floor VALUES (1,?1,?2,?3,?4,?5)",
        params![
            b.manifest.scope,
            b.key.as_bytes(),
            b.manifest.sequence,
            b.bytes,
            b.sig
        ],
    )?;
    tx.commit()?;
    Ok(b.status())
}
pub fn accept(
    path: &Path,
    rules: &[u8],
    manifest: &[u8],
    signature: &[u8],
    pubkey: &[u8],
    scope: &str,
) -> Result<PolicyStatus> {
    let b = Bundle::verify(rules, manifest, signature, pubkey, scope)?;
    let mut conn = open(path, false)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (previous_bytes, previous) = load(&tx, &b)?;
    if b.manifest.sequence < previous.sequence {
        return Err("rollback de política recusado".into());
    }
    if b.manifest.sequence == previous.sequence {
        if b.bytes != previous_bytes {
            return Err("manifesto divergente na mesma sequência".into());
        }
    } else {
        tx.execute(
            "UPDATE policy_floor SET sequence=?1,manifest=?2,signature=?3 WHERE id=1",
            params![b.manifest.sequence, b.bytes, b.sig],
        )?;
    }
    tx.commit()?;
    Ok(b.status())
}
pub fn load_accepted(
    path: &Path,
    rules: &[u8],
    manifest: &[u8],
    signature: &[u8],
    pubkey: &[u8],
    scope: &str,
) -> Result<Vec<Rule>> {
    let b = Bundle::verify(rules, manifest, signature, pubkey, scope)?;
    let conn = open(path, true)?;
    let (previous_bytes, previous) = load(&conn, &b)?;
    if previous.sequence != b.manifest.sequence || previous_bytes != b.bytes {
        return Err("política diferente da versão explicitamente aceite".into());
    }
    Ok(b.rules)
}

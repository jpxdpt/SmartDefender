//! Durable bounded local queue, acknowledgement-based delivery to an explicitly
//! configured loopback lab collector. No network settings or files are modified
//! except the selected queue database. No arbitrary destination or proxy.
use crate::Event;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::Path,
    time::{Duration, Instant},
};
const MAX_BATCH_BYTES: usize = 64 * 1024;
const MAX_BATCH_EVENTS: usize = 256;
const MAX_QUEUED_BYTES: i64 = 16 * 1024 * 1024;
const MAX_QUEUED_BATCHES: i64 = 256;
#[derive(Debug, Serialize)]
pub struct QueueStatus {
    pub batches: i64,
    pub events: i64,
    pub bytes: i64,
    pub endpoint: Option<String>,
    pub capacity: crate::capacity::QueueCapacity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bookmark_record_id: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    submitted: usize,
    new_alerts: usize,
    batch_sha256: String,
}
#[derive(Debug, Serialize)]
pub struct DeliveryReport {
    pub acknowledged_events: usize,
    pub attempts: usize,
    pub retryable_failures: usize,
    pub pending: QueueStatus,
}
#[derive(Debug)]
enum DeliveryError {
    Retryable(String),
    Fatal(String),
}
impl std::fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retryable(message) | Self::Fatal(message) => f.write_str(message),
        }
    }
}
impl std::error::Error for DeliveryError {}
impl From<rusqlite::Error> for DeliveryError {
    fn from(error: rusqlite::Error) -> Self {
        // A DB error is not an implicit acknowledgement; stop and inspect.
        Self::Fatal(format!("erro local da fila: {error}"))
    }
}
pub struct Spool {
    conn: Connection,
}
impl Spool {
    pub fn open(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        conn.execute_batch("PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS spool_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE IF NOT EXISTS spool_batches(seq INTEGER PRIMARY KEY,digest TEXT NOT NULL UNIQUE,body TEXT NOT NULL,records INTEGER NOT NULL,bytes INTEGER NOT NULL);")?;
        Ok(Self { conn })
    }
    pub fn read_only(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_secs(3))?;
        Ok(Self { conn })
    }
    pub fn status(&self) -> Result<QueueStatus, Box<dyn std::error::Error>> {
        let tx = self.conn.unchecked_transaction()?;
        let (batches, events, bytes) = tx.query_row(
            "SELECT count(*),coalesce(sum(records),0),coalesce(sum(bytes),0) FROM spool_batches",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let endpoint = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='endpoint'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let windows_channel: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='windows_channel'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let bookmark: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='windows_bookmark'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let bookmark_record_id = match (&windows_channel, &bookmark) {
            (Some(channel), Some(xml)) => Some(crate::ingest::bookmark_record(xml, channel)?),
            (None, Some(_)) => return Err("bookmark sem canal".into()),
            _ => None,
        };
        Ok(QueueStatus {
            batches,
            events,
            bytes,
            endpoint,
            capacity: crate::capacity::QueueCapacity {
                batches: crate::capacity::Usage::new(batches, MAX_QUEUED_BATCHES)?,
                payload_bytes: crate::capacity::Usage::new(bytes, MAX_QUEUED_BYTES)?,
                policy: "reject_new_batches_at_limit_acknowledgement_required",
            },
            windows_channel,
            bookmark_record_id,
        })
    }
    /// Claim a fresh queue for one endpoint and Windows channel, or reopen
    /// that same scope. Existing generic queues are deliberately not adopted.
    pub fn begin_windows_capture(
        &mut self,
        endpoint: &str,
        channel: &str,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        if [endpoint, channel]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 256 || s.chars().any(|c| c.is_control()))
            || channel.contains(':')
        {
            return Err("endpoint/canal inválido".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let known: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='endpoint'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let scope: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='windows_channel'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let bookmark: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='windows_bookmark'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match (known, scope) {
            (None, None) if bookmark.is_none() => {
                let count: i64 = tx.query_row(
                    "SELECT (SELECT count(*) FROM spool_batches)+(SELECT count(*) FROM spool_meta)",
                    [],
                    |r| r.get(0),
                )?;
                if count != 0 {
                    return Err("fila não está vazia".into());
                }
                tx.execute(
                    "INSERT INTO spool_meta VALUES ('endpoint',?1),('windows_channel',?2)",
                    params![endpoint, channel],
                )?;
            }
            (Some(e), Some(c)) if e == endpoint && c.eq_ignore_ascii_case(channel) => {}
            _ => return Err("fila pertence a outra captura; usar fila dedicada".into()),
        }
        let last: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='last_timestamp'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let batches: i64 = tx.query_row("SELECT count(*) FROM spool_batches", [], |r| r.get(0))?;
        if bookmark.is_some() != last.is_some() || (bookmark.is_none() && batches != 0) {
            return Err("continuidade inconsistente: bookmark e fila não correspondem".into());
        }
        if let Some(xml) = &bookmark {
            crate::ingest::bookmark_record(xml, channel)?;
        }
        tx.commit()?;
        Ok(bookmark)
    }

    pub fn enqueue<R: Read>(&mut self, input: R) -> Result<bool, Box<dyn std::error::Error>> {
        self.enqueue_inner(input, None)
    }

    /// The batch and bookmark become durable together. A stale producer's CAS
    /// or any failed insert aborts both; delivery never mutates the bookmark.
    pub fn enqueue_windows<R: Read>(
        &mut self,
        input: R,
        channel: &str,
        expected: Option<&str>,
        next: &str,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        self.enqueue_inner(input, Some((channel, expected, next)))
    }
    fn enqueue_inner<R: Read>(
        &mut self,
        input: R,
        checkpoint: Option<(&str, Option<&str>, &str)>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let mut bytes = Vec::new();
        input
            .take(MAX_BATCH_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BATCH_BYTES {
            return Err("lote acima de 64 KiB".into());
        }
        let mut events = Vec::new();
        let mut body = String::new();
        for line in bytes.split(|&v| v == b'\n') {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let event: Event = serde_json::from_slice(line)?;
            event.validate()?;
            if events.len() >= MAX_BATCH_EVENTS {
                return Err("lote acima de 256 eventos".into());
            }
            if let Some(previous) = events.last() {
                let previous: &Event = previous;
                if previous.endpoint_id != event.endpoint_id
                    || previous.timestamp_utc > event.timestamp_utc
                {
                    return Err("lote mistura endpoints ou eventos fora de ordem".into());
                }
            }
            body.push_str(&serde_json::to_string(&event)?);
            body.push('\n');
            events.push(event);
        }
        if events.is_empty() || body.len() > MAX_BATCH_BYTES {
            return Err("lote vazio ou normalizado acima do limite".into());
        }
        let digest = format!("{:x}", Sha256::digest(body.as_bytes()));
        let endpoint = &events[0].endpoint_id;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let known: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='endpoint'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let scope: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='windows_channel'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let stored_bookmark: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='windows_bookmark'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match (scope.as_deref(), checkpoint) {
            (None, None) if stored_bookmark.is_none() => {}
            (Some(scope), Some((channel, expected, next)))
                if scope.eq_ignore_ascii_case(channel) && known.is_some() =>
            {
                if stored_bookmark.as_deref() != expected {
                    return Err("bookmark alterado por outro coletor".into());
                }
                let timestamp_exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM spool_meta WHERE key='last_timestamp')",
                    [],
                    |r| r.get(0),
                )?;
                if timestamp_exists != stored_bookmark.is_some() {
                    return Err(
                        "continuidade inconsistente: bookmark e timestamp não correspondem".into(),
                    );
                }
                let mut last = match expected {
                    Some(xml) => crate::ingest::bookmark_record(xml, channel)?,
                    None => 0,
                };
                for event in &events {
                    let record = crate::ingest::windows_record_id(event, channel)?;
                    if record <= last {
                        return Err("RecordID não avança; possível quebra de continuidade".into());
                    }
                    last = record;
                }
                if crate::ingest::bookmark_record(next, channel)? != last {
                    return Err("bookmark não corresponde ao último evento do lote".into());
                }
            }
            _ => return Err("fila Windows requer commit com bookmark e canal próprios".into()),
        }
        if known.as_ref().is_some_and(|e| e != endpoint) {
            return Err("fila pertence a outro endpoint".into());
        }
        if known.is_none() {
            tx.execute("INSERT INTO spool_meta VALUES ('endpoint',?1)", [endpoint])?;
        }
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM spool_batches WHERE digest=?1)",
            [&digest],
            |r| r.get(0),
        )?;
        if exists {
            if checkpoint.is_some() {
                return Err("lote Windows já existe sem avanço de bookmark".into());
            }
            tx.commit()?;
            return Ok(false);
        }
        let (count, total): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(sum(bytes),0) FROM spool_batches",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if count >= MAX_QUEUED_BATCHES || total + body.len() as i64 > MAX_QUEUED_BYTES {
            return Err("fila cheia; nenhum lote foi descartado".into());
        }
        let latest: Option<String> = tx
            .query_row(
                "SELECT value FROM spool_meta WHERE key='last_timestamp'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(latest) = latest {
            let time = chrono::DateTime::parse_from_rfc3339(&latest)?;
            if events[0].timestamp_utc < time {
                return Err("lote começa antes do último evento enfileirado".into());
            }
        }
        tx.execute(
            "INSERT INTO spool_batches(digest,body,records,bytes) VALUES (?1,?2,?3,?4)",
            params![digest, &body, events.len() as i64, body.len() as i64],
        )?;
        tx.execute("INSERT INTO spool_meta VALUES ('last_timestamp',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[events.last().expect("nonempty").timestamp_utc.to_rfc3339()])?;
        if let Some((_, _, next)) = checkpoint {
            tx.execute("INSERT INTO spool_meta VALUES ('windows_bookmark',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [next])?;
        }
        tx.commit()?;
        Ok(true)
    }
    /// One-shot delivery of at most 32 batches to a loopback collector.
    pub fn send_local(
        &mut self,
        port: u16,
        token: &str,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        validate_destination(port, token)?;
        let client = Self::client_builder(Duration::from_secs(15)).build()?;
        self.send_to(
            &client,
            &format!("http://127.0.0.1:{port}/v1/events"),
            token,
        )
    }
    pub fn send_tls_local(
        &mut self,
        port: u16,
        token: &str,
        ca: &Path,
        cert: &Path,
        key: &Path,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        validate_destination(port, token)?;
        let client = Self::tls_client(ca, cert, key, Duration::from_secs(15))?;
        self.send_to(
            &client,
            &format!("https://127.0.0.1:{port}/v1/events"),
            token,
        )
    }
    /// Run a finite, supervised drain. While waiting for the network, the DB is
    /// not write-locked; another process may append captured events.
    pub fn run_local(
        &mut self,
        port: u16,
        token: &str,
        seconds: u64,
    ) -> Result<DeliveryReport, Box<dyn std::error::Error>> {
        validate_destination(port, token)?;
        validate_duration(seconds)?;
        let client = Self::client_builder(Duration::from_secs(2)).build()?;
        self.run_delivery(
            &client,
            &format!("http://127.0.0.1:{port}/v1/events"),
            token,
            seconds,
        )
    }
    pub fn run_tls_local(
        &mut self,
        port: u16,
        token: &str,
        seconds: u64,
        ca: &Path,
        cert: &Path,
        key: &Path,
    ) -> Result<DeliveryReport, Box<dyn std::error::Error>> {
        validate_destination(port, token)?;
        validate_duration(seconds)?;
        let client = Self::tls_client(ca, cert, key, Duration::from_secs(2))?;
        self.run_delivery(
            &client,
            &format!("https://127.0.0.1:{port}/v1/events"),
            token,
            seconds,
        )
    }
    fn tls_client(
        ca: &Path,
        cert: &Path,
        key: &Path,
        timeout: Duration,
    ) -> Result<reqwest::blocking::Client, Box<dyn std::error::Error>> {
        fn pem(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut b = Vec::new();
            std::fs::File::open(path)?
                .take(131_073)
                .read_to_end(&mut b)?;
            if b.len() > 131_072 {
                return Err("PEM excede limite".into());
            }
            Ok(b)
        }
        let ca = reqwest::Certificate::from_pem(&pem(ca)?)?;
        let mut identity = pem(cert)?;
        identity.push(b'\n');
        identity.extend(pem(key)?);
        let identity = reqwest::Identity::from_pem(&identity)?;
        Ok(Self::client_builder(timeout)
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .identity(identity)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .build()?)
    }
    fn client_builder(timeout: Duration) -> reqwest::blocking::ClientBuilder {
        reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
    }
    fn send_to(
        &mut self,
        client: &reqwest::blocking::Client,
        url: &str,
        token: &str,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let mut delivered = 0;
        for _ in 0..32 {
            match self.send_head(client, url, token)? {
                Some(count) => delivered += count,
                None => break,
            }
        }
        Ok(delivered)
    }
    fn run_delivery(
        &mut self,
        client: &reqwest::blocking::Client,
        url: &str,
        token: &str,
        seconds: u64,
    ) -> Result<DeliveryReport, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut acknowledged_events = 0;
        let mut attempts = 0;
        let mut retryable_failures = 0;
        let mut delay = Duration::from_millis(250);
        while Instant::now() < deadline {
            let sleep = match self.send_head(client, url, token) {
                Ok(Some(count)) => {
                    attempts += 1;
                    acknowledged_events += count;
                    delay = Duration::from_millis(250);
                    Duration::ZERO
                }
                Ok(None) => {
                    delay = Duration::from_millis(250);
                    Duration::from_millis(250)
                }
                Err(DeliveryError::Retryable(_)) => {
                    attempts += 1;
                    retryable_failures += 1;
                    let wait = delay;
                    delay = (delay * 2).min(Duration::from_secs(8));
                    wait
                }
                Err(error) => return Err(error.into()),
            };
            std::thread::sleep(sleep.min(deadline.saturating_duration_since(Instant::now())));
        }
        Ok(DeliveryReport {
            acknowledged_events,
            attempts,
            retryable_failures,
            pending: self.status()?,
        })
    }
    fn send_head(
        &mut self,
        client: &reqwest::blocking::Client,
        url: &str,
        token: &str,
    ) -> Result<Option<usize>, DeliveryError> {
        // Read a committed head without keeping a write transaction across network I/O.
        // Another sender may deliver the same head: the collector deduplicates, and
        // removal is conditional on both sequence and digest. A later head is only
        // observed after some valid ACK for all preceding heads.
        let item: Option<(i64, String, i64, String)> = self
            .conn
            .query_row(
                "SELECT seq,body,records,digest FROM spool_batches ORDER BY seq LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((seq, body, records, digest)) = item else {
            return Ok(None);
        };
        if body.len() > MAX_BATCH_BYTES
            || records <= 0
            || records > MAX_BATCH_EVENTS as i64
            || format!("{:x}", Sha256::digest(body.as_bytes())) != digest
        {
            return Err(DeliveryError::Fatal("lote da fila inconsistente".into()));
        }
        let records = records as usize;
        let response = client
            .post(url)
            .bearer_auth(token)
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .map_err(|_| {
                DeliveryError::Retryable("collector indisponível; lote preservado".into())
            })?;
        let status = response.status();
        if status.as_u16() == 429 || status.is_server_error() {
            return Err(DeliveryError::Retryable(format!(
                "collector temporariamente indisponível ({status}); lote preservado"
            )));
        }
        if !status.is_success() {
            return Err(DeliveryError::Fatal(format!(
                "collector rejeitou o lote ({status}); lote preservado"
            )));
        }
        let mut answer = Vec::new();
        response
            .take(4097)
            .read_to_end(&mut answer)
            .map_err(|_| DeliveryError::Retryable("ACK incompleto; lote preservado".into()))?;
        if answer.len() > 4096 {
            return Err(DeliveryError::Fatal("ack demasiado grande".into()));
        }
        let ack: Ack = serde_json::from_slice(&answer)
            .map_err(|_| DeliveryError::Fatal("ack inválido; lote preservado".into()))?;
        if ack.submitted != records
            || ack.new_alerts > records.saturating_mul(128)
            || ack.batch_sha256 != digest
        {
            return Err(DeliveryError::Fatal("ack inválido; lote preservado".into()));
        }
        let deleted = self.conn.execute(
            "DELETE FROM spool_batches WHERE seq=?1 AND digest=?2",
            params![seq, digest],
        )?;
        // A concurrent sender may already have removed this acknowledged batch.
        Ok(Some(if deleted == 1 { records } else { 0 }))
    }
}
fn validate_destination(port: u16, token: &str) -> Result<(), Box<dyn std::error::Error>> {
    if port == 0 || token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("porta ou token inválido".into());
    }
    Ok(())
}
fn validate_duration(seconds: u64) -> Result<(), Box<dyn std::error::Error>> {
    if !(1..=3600).contains(&seconds) {
        return Err("duração de 1 a 3600 segundos".into());
    }
    Ok(())
}

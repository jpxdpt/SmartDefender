//! A local observation-only SQLite replay journal. Each replay batch commits
//! events and alerts together, or rolls back entirely. No background actions.
use crate::ingest::{MAX_RECORD_BYTES, read_record};
use crate::{Alert, Detector, Event, Rule};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{io::BufRead, path::Path};

pub const MAX_JOURNAL_EVENTS: i64 = 100_000;
pub const MAX_JOURNAL_ALERTS: i64 = 10_000;
const MAX_BATCH_ALERT_BYTES: usize = 16 * 1024 * 1024;

pub struct Journal {
    conn: Connection,
}
impl Journal {
    pub fn open(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(3))?;
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, endpoint TEXT NOT NULL, event_id TEXT NOT NULL, body TEXT NOT NULL, UNIQUE(endpoint,event_id));
            CREATE TABLE IF NOT EXISTS alerts (seq INTEGER PRIMARY KEY, alert_id TEXT UNIQUE NOT NULL, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS incidents (incident_id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, first_utc INTEGER NOT NULL, last_utc INTEGER NOT NULL, severity INTEGER NOT NULL, alert_count INTEGER NOT NULL, status TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS incidents_endpoint_time ON incidents(endpoint,last_utc);
            CREATE TABLE IF NOT EXISTS incident_alerts (alert_id TEXT PRIMARY KEY REFERENCES alerts(alert_id), incident_id TEXT NOT NULL REFERENCES incidents(incident_id));")?;
        Ok(Self { conn })
    }
    pub fn replay<R: BufRead>(
        &mut self,
        rules: Vec<Rule>,
        mut input: R,
    ) -> Result<Vec<Alert>, Box<dyn std::error::Error>> {
        let signature = serde_json::to_string(&rules)?;
        let mut detector = Detector::new(rules.clone())?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row("SELECT value FROM metadata WHERE key='rules_v1'", [], |r| {
                r.get(0)
            })
            .optional()?;
        match existing {
            Some(v) if v != signature => return Err("regras diferentes das usadas na base de dados; cria um novo journal para evitar resultados inconsistentes".into()),
            None => {tx.execute("INSERT INTO metadata(key,value) VALUES ('rules_v1',?1)",[&signature])?;},
            _ => {}
        }
        let mut count: i64 = tx.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        let mut alert_count: i64 = tx.query_row("SELECT count(*) FROM alerts", [], |r| r.get(0))?;
        if count > MAX_JOURNAL_EVENTS || alert_count > MAX_JOURNAL_ALERTS {
            return Err("journal excede limite de registos".into());
        }
        // A v0.2 journal has no checkpoint; migrate by replaying it once.
        // New writes persist the bounded snapshot in the same transaction as data.
        let snapshot: Option<String> = tx
            .query_row(
                "SELECT value FROM metadata WHERE key='detector_state_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let version = snapshot
            .as_ref()
            .map(|s| {
                serde_json::from_str::<serde_json::Value>(s)
                    .map(|v| v.get("version").and_then(serde_json::Value::as_u64))
            })
            .transpose()?;
        if let Some(snapshot) = snapshot.as_ref() {
            let record_count: String = tx.query_row(
                "SELECT value FROM metadata WHERE key='detector_state_events'",
                [],
                |r| r.get(0),
            )?;
            let saved_alerts: String = tx.query_row(
                "SELECT value FROM metadata WHERE key='detector_state_alerts'",
                [],
                |r| r.get(0),
            )?;
            if record_count.parse::<i64>()? != count || saved_alerts.parse::<i64>()? != alert_count
            {
                return Err(
                    "journal e checkpoint divergem; não continuar sem recuperação explícita".into(),
                );
            }
            if version == Some(Some(2)) {
                detector = Detector::restore_json(rules.clone(), snapshot)?;
                if detector.metrics().processed != count as u64
                    || detector.metrics().alerts != alert_count as u64
                {
                    return Err("checkpoint inconsistente com journal".into());
                }
            } else if version != Some(Some(1)) {
                return Err("versão do checkpoint inválida".into());
            }
        }
        if snapshot.is_none() || version == Some(Some(1)) {
            let mut stmt = tx.prepare("SELECT body FROM events ORDER BY seq")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let body: String = row.get(0)?;
                if body.len() > MAX_RECORD_BYTES {
                    return Err("registo persistido excede limite".into());
                }
                detector.process(serde_json::from_str(&body)?)?;
            }
            if detector.metrics().processed != count as u64
                || detector.metrics().alerts != alert_count as u64
            {
                return Err("journal legado inconsistente com o detector atual".into());
            }
        }
        // Migrate alert-only journals once, inside the same transaction.
        let grouped: Option<String> = tx
            .query_row(
                "SELECT value FROM metadata WHERE key='incidents_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if grouped.is_none() {
            let mut stmt = tx.prepare("SELECT body FROM alerts ORDER BY seq")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let body: String = row.get(0)?;
                group_alert(&tx, &serde_json::from_str(&body)?)?;
            }
            tx.execute(
                "INSERT INTO metadata(key,value) VALUES ('incidents_v1','1')",
                [],
            )?;
        }
        let mut line = Vec::new();
        let mut line_num = 0;
        let mut emitted = Vec::new();
        let mut emitted_bytes = 0usize;
        while read_record(&mut input, &mut line, MAX_RECORD_BYTES)? {
            line_num += 1;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let event: Event =
                serde_json::from_slice(&line).map_err(|e| format!("linha {line_num}: {e}"))?;
            event.validate()?;
            let body = serde_json::to_string(&event)?;
            let prior: Option<String> = tx
                .query_row(
                    "SELECT body FROM events WHERE endpoint=?1 AND event_id=?2",
                    params![&event.endpoint_id, &event.event_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(prior) = prior {
                if prior != body {
                    return Err(format!(
                        "linha {line_num}: identificador reutilizado com conteúdo diferente"
                    )
                    .into());
                }
                continue;
            }
            if count >= MAX_JOURNAL_EVENTS {
                return Err("journal cheio; exporta e começa uma sessão nova".into());
            }
            let alerts = detector
                .process(event.clone())
                .map_err(|e| format!("linha {line_num}: {e}"))?;
            if alert_count + (alerts.len() as i64) > MAX_JOURNAL_ALERTS {
                return Err("limite de alertas persistidos atingido".into());
            }
            tx.execute(
                "INSERT INTO events(endpoint,event_id,body) VALUES (?1,?2,?3)",
                params![event.endpoint_id, event.event_id, body],
            )?;
            count += 1;
            for alert in alerts {
                let encoded = serde_json::to_string(&alert)?;
                emitted_bytes = emitted_bytes.saturating_add(encoded.len());
                if emitted_bytes > MAX_BATCH_ALERT_BYTES {
                    return Err(
                        "lote de alertas excede limite; divide o replay em lotes menores".into(),
                    );
                }
                tx.execute(
                    "INSERT INTO alerts(alert_id,body) VALUES (?1,?2)",
                    params![&alert.alert_id, encoded],
                )?;
                group_alert(&tx, &serde_json::to_value(&alert)?)?;
                alert_count += 1;
                emitted.push(alert);
            }
        }
        let snapshot = detector.snapshot_json()?;
        for (key, value) in [
            ("detector_state_v1", snapshot),
            ("detector_state_events", count.to_string()),
            ("detector_state_alerts", alert_count.to_string()),
        ] {
            tx.execute("INSERT INTO metadata(key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![key,value])?;
        }
        tx.commit()?;
        Ok(emitted)
    }
    pub fn open_read_only(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(3))?;
        Ok(Self { conn })
    }
    pub fn visit_alerts<F>(&self, mut visit: F) -> Result<(), Box<dyn std::error::Error>>
    where
        F: FnMut(&str) -> Result<(), Box<dyn std::error::Error>>,
    {
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM alerts ORDER BY seq LIMIT ?1")?;
        let mut rows = stmt.query([MAX_JOURNAL_ALERTS])?;
        while let Some(row) = rows.next()? {
            let body: String = row.get(0)?;
            visit(&body)?;
        }
        Ok(())
    }
    pub fn get_alert(&self, id: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let body: String =
            self.conn
                .query_row("SELECT body FROM alerts WHERE alert_id=?1", [id], |r| {
                    r.get(0)
                })?;
        Ok(serde_json::from_str(&body)?)
    }
    pub fn evidence_for_alert(
        &self,
        alert: &serde_json::Value,
    ) -> Result<Vec<Event>, Box<dyn std::error::Error>> {
        let endpoint = alert
            .get("endpoint_id")
            .and_then(serde_json::Value::as_str)
            .ok_or("endpoint inválido")?;
        let refs = alert
            .get("evidence_refs")
            .and_then(serde_json::Value::as_array)
            .ok_or("evidências inválidas")?;
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM events WHERE endpoint=?1 AND event_id=?2")?;
        let mut events = Vec::new();
        for id in refs.iter().take(16) {
            let id = id.as_str().ok_or("ID de evidência inválido")?;
            let body: String = stmt.query_row(params![endpoint, id], |r| r.get(0))?;
            if body.len() > MAX_RECORD_BYTES {
                return Err("evidência acima do limite".into());
            }
            let event: Event = serde_json::from_str(&body)?;
            event.validate()?;
            if event.event_id != id || event.endpoint_id != endpoint {
                return Err("a referência de evidência não corresponde ao evento".into());
            }
            events.push(event);
        }
        Ok(events)
    }
    /// Only summaries from the same existing incident as the selected alert.
    pub fn related_alerts(
        &self,
        id: &str,
    ) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
        let origin = self.get_alert(id)?;
        let origin_endpoint = origin
            .get("endpoint_id")
            .and_then(serde_json::Value::as_str)
            .ok_or("endpoint do alerta inválido")?;
        let mut stmt=self.conn.prepare("SELECT a.body FROM alerts a JOIN incident_alerts ia ON a.alert_id=ia.alert_id WHERE ia.incident_id=(SELECT incident_id FROM incident_alerts WHERE alert_id=?1) AND a.alert_id<>?1 ORDER BY a.seq DESC LIMIT 8")?;
        let mut rows = stmt.query([id])?;
        let mut related = Vec::new();
        while let Some(row) = rows.next()? {
            let body: String = row.get(0)?;
            if body.len() > 1024 * 1024 {
                return Err("alerta relacionado acima do limite".into());
            }
            let a: serde_json::Value = serde_json::from_str(&body)?;
            if a.get("endpoint_id").and_then(serde_json::Value::as_str) != Some(origin_endpoint) {
                return Err("agrupamento contém endpoint diferente".into());
            }
            related.push(serde_json::json!({"alert_id":a.get("alert_id"),"endpoint_id":a.get("endpoint_id"),"timestamp_utc":a.get("timestamp_utc"),"severity":a.get("severity"),"rule_id":a.get("rule_id")}));
        }
        Ok(related)
    }
    /// Bounded live view of persisted telemetry. A heartbeat is an agent
    /// observation, not proof of endpoint security or authenticity beyond transport.
    pub fn telemetry(&self) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        use chrono::Utc;
        let now = Utc::now();
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM events ORDER BY seq DESC LIMIT 50")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut recent = Vec::new();
        for row in rows {
            let body = row?;
            if body.len() > MAX_RECORD_BYTES {
                return Err("evento persistido excede limite".into());
            }
            let event: Event = serde_json::from_str(&body)?;
            event.validate()?;
            recent.push(event);
        }
        let mut stmt=self.conn.prepare("SELECT endpoint,count(*),max(seq),max(CASE WHEN json_extract(body,'$.event_type')='agent.heartbeat' AND json_extract(body,'$.source')='defender.agent' THEN seq END) FROM events GROUP BY endpoint ORDER BY max(seq) DESC LIMIT 100")?;
        let grouped = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        })?;
        let mut devices = Vec::new();
        let mut read = self
            .conn
            .prepare("SELECT body FROM events WHERE seq=?1 AND endpoint=?2")?;
        for entry in grouped {
            let (endpoint, count, last, heartbeat) = entry?;
            let decode = |body: String| -> Result<Event, Box<dyn std::error::Error>> {
                if body.len() > MAX_RECORD_BYTES {
                    return Err("evento persistido excede limite".into());
                }
                let event: Event = serde_json::from_str(&body)?;
                event.validate()?;
                if event.endpoint_id != endpoint {
                    return Err("endpoint inconsistente".into());
                }
                Ok(event)
            };
            let last = decode(read.query_row(params![last, &endpoint], |r| r.get(0))?)?;
            let beat = heartbeat
                .map(|seq| read.query_row(params![seq, &endpoint], |r| r.get::<_, String>(0)))
                .transpose()?
                .map(decode)
                .transpose()?;
            let state = if let Some(b) = &beat {
                let age = now.signed_duration_since(b.timestamp_utc).num_seconds();
                if age < -5 {
                    "clock_skew"
                } else if age <= 8 {
                    "recent_heartbeat"
                } else {
                    "stale_heartbeat"
                }
            } else {
                "no_heartbeat"
            };
            devices.push(serde_json::json!({"endpoint_id":endpoint,"events":count,"last_event_utc":last.timestamp_utc,"last_heartbeat_utc":beat.as_ref().map(|e|e.timestamp_utc),"health":beat.and_then(|e|e.health),"status":state}));
        }
        Ok(serde_json::json!({"observed_at":now,"devices":devices,"recent_events":recent}))
    }

    pub fn capacity(&self) -> Result<crate::capacity::JournalCapacity, Box<dyn std::error::Error>> {
        let tx = self.conn.unchecked_transaction()?;
        let (events, alerts) = tx.query_row(
            "SELECT (SELECT count(*) FROM events),(SELECT count(*) FROM alerts)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        crate::capacity::journal_capacity(&tx, events, alerts)
    }

    pub fn overview(&self) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let tx = self.conn.unchecked_transaction()?;
        let events: i64 = tx.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        let endpoints: i64 =
            tx.query_row("SELECT count(DISTINCT endpoint) FROM events", [], |r| {
                r.get(0)
            })?;
        let count: i64 = tx.query_row("SELECT count(*) FROM alerts", [], |r| r.get(0))?;
        let mut stmt = tx.prepare("SELECT body FROM alerts ORDER BY seq DESC LIMIT 100")?;
        let mut rows = stmt.query([])?;
        let mut alerts = Vec::new();
        let mut bytes = 0usize;
        while let Some(row) = rows.next()? {
            let body: String = row.get(0)?;
            bytes = bytes.saturating_add(body.len());
            if bytes > MAX_BATCH_ALERT_BYTES {
                break;
            }
            alerts.push(serde_json::from_str::<serde_json::Value>(&body)?);
        }
        let incident_count: i64 =
            tx.query_row("SELECT count(*) FROM incidents", [], |r| r.get(0))?;
        let mut stmt=tx.prepare("SELECT incident_id,endpoint,first_utc,last_utc,severity,alert_count,status FROM incidents ORDER BY last_utc DESC,incident_id LIMIT 100")?;
        let incidents=stmt.query_map([],|r|Ok(serde_json::json!({"incident_id":r.get::<_,String>(0)?,"endpoint_id":r.get::<_,String>(1)?,"first_utc":r.get::<_,i64>(2)?,"last_utc":r.get::<_,i64>(3)?,"severity":r.get::<_,i64>(4)?,"alert_count":r.get::<_,i64>(5)?,"status":r.get::<_,String>(6)?})))?.collect::<Result<Vec<_>,_>>()?;
        let capacity = crate::capacity::journal_capacity(&tx, events, count)?;
        Ok(
            serde_json::json!({"events":events,"endpoints":endpoints,"alerts":count,"incidents":incident_count,"recent_incidents":incidents,"recent_alerts":alerts,"mode":"observation_only","capacity":capacity,"version":env!("CARGO_PKG_VERSION")}),
        )
    }
    pub fn alerts(&self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM alerts ORDER BY seq LIMIT ?1")?;
        let rows = stmt.query_map([MAX_JOURNAL_ALERTS], |r| r.get(0))?;
        Ok(rows.collect::<Result<Vec<String>, _>>()?)
    }
}

/// Group temporally adjacent alerts from the same endpoint for review, not as proof of a shared attack.
fn group_alert(
    tx: &rusqlite::Transaction<'_>,
    alert: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let id = alert
        .get("alert_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("alerta inválido")?;
    let endpoint = alert
        .get("endpoint_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("endpoint inválido")?;
    let timestamp = chrono::DateTime::parse_from_rfc3339(
        alert
            .get("timestamp_utc")
            .and_then(serde_json::Value::as_str)
            .ok_or("timestamp inválido")?,
    )?
    .timestamp();
    let severity = match alert.get("severity").and_then(serde_json::Value::as_str) {
        Some("low") => 1,
        Some("medium") => 2,
        Some("high") => 3,
        Some("critical") => 4,
        _ => return Err("severidade inválida".into()),
    };
    let previous:Option<String>=tx.query_row("SELECT incident_id FROM incidents WHERE endpoint=?1 AND last_utc<=?2 AND last_utc>=?3 AND status='needs_investigation' ORDER BY last_utc DESC,incident_id LIMIT 1",params![endpoint,timestamp,timestamp.saturating_sub(300)],|r|r.get(0)).optional()?;
    let incident = if let Some(previous) = previous {
        tx.execute("UPDATE incidents SET last_utc=?1,severity=max(severity,?2),alert_count=alert_count+1 WHERE incident_id=?3",params![timestamp,severity,&previous])?;
        previous
    } else {
        let incident = format!("incident:{id}");
        tx.execute(
            "INSERT INTO incidents VALUES (?1,?2,?3,?3,?4,1,'needs_investigation')",
            params![&incident, endpoint, timestamp, severity],
        )?;
        incident
    };
    tx.execute(
        "INSERT INTO incident_alerts(alert_id,incident_id) VALUES (?1,?2)",
        params![id, incident],
    )?;
    Ok(())
}

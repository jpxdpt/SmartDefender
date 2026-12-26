//! Bounded capture-to-durable-spool bridge. No transport is performed here.
use crate::{
    Event,
    spool::{QueueStatus, Spool},
};
use std::{
    io::Cursor,
    path::Path,
    time::{Duration, Instant},
};

const MAX_EVENTS: usize = 64;
const MAX_BYTES: usize = 64 * 1024;
const MAX_DELAY: Duration = Duration::from_millis(250);

pub struct CaptureBatch<'a> {
    spool: &'a mut Spool,
    body: Vec<u8>,
    records: usize,
    since: Instant,
    failed: bool,
    windows: Option<WindowsCursor>,
}
struct WindowsCursor {
    channel: String,
    committed: Option<String>,
    pending: Option<String>,
}
impl<'a> CaptureBatch<'a> {
    pub fn new(spool: &'a mut Spool) -> Self {
        Self {
            spool,
            body: Vec::new(),
            records: 0,
            since: Instant::now(),
            failed: false,
            windows: None,
        }
    }
    pub fn new_windows(
        spool: &'a mut Spool,
        endpoint: &str,
        channel: &str,
    ) -> Result<Self, String> {
        let committed = spool
            .begin_windows_capture(endpoint, channel)
            .map_err(|e| e.to_string())?;
        let mut batch = Self::new(spool);
        batch.windows = Some(WindowsCursor {
            channel: channel.to_owned(),
            committed,
            pending: None,
        });
        Ok(batch)
    }
    pub fn committed_bookmark(&self) -> Option<&str> {
        self.windows
            .as_ref()
            .and_then(|cursor| cursor.committed.as_deref())
    }
    pub fn accept(&mut self, event: Option<Event>) -> Result<(), String> {
        self.accept_inner(event.map(|event| (event, None)))
    }
    pub fn accept_windows(&mut self, event: Option<(Event, String)>) -> Result<(), String> {
        if self.windows.is_none() {
            return Err("captura Windows não inicializada".into());
        }
        self.accept_inner(event.map(|(event, xml)| (event, Some(xml))))
    }
    fn accept_inner(&mut self, event: Option<(Event, Option<String>)>) -> Result<(), String> {
        if self.failed {
            return Err("captura interrompida após erro da fila".into());
        }
        if let Some((event, bookmark)) = event {
            event.validate()?;
            match (&self.windows, &bookmark) {
                (Some(cursor), Some(xml)) => {
                    let record = crate::ingest::windows_record_id(&event, &cursor.channel)?;
                    if crate::ingest::bookmark_record(xml, &cursor.channel)? != record {
                        return Err("bookmark não corresponde ao evento".into());
                    }
                    let previous = cursor.pending.as_ref().or(cursor.committed.as_ref());
                    if let Some(last) = previous
                        && record <= crate::ingest::bookmark_record(last, &cursor.channel)?
                    {
                        return Err("RecordID não avança".into());
                    }
                }
                (None, None) => {}
                _ => return Err("evento e bookmark devem ser recebidos juntos".into()),
            }
            let mut line = serde_json::to_vec(&event).map_err(|e| e.to_string())?;
            line.push(b'\n');
            if line.len() > MAX_BYTES {
                return Err("evento excede limite do lote".into());
            }
            if self.records > 0 && self.body.len() + line.len() > MAX_BYTES {
                self.flush()?;
            }
            if self.records == 0 {
                self.since = Instant::now();
            }
            self.body.extend_from_slice(&line);
            self.records += 1;
            if let Some(cursor) = &mut self.windows {
                cursor.pending = bookmark;
            }
        }
        if self.records >= MAX_EVENTS || (self.records > 0 && self.since.elapsed() >= MAX_DELAY) {
            self.flush()?;
        }
        Ok(())
    }
    pub fn flush(&mut self) -> Result<(), String> {
        if self.failed {
            return Err("lote não persistido; recolha interrompida".into());
        }
        if self.records == 0 {
            return Ok(());
        }
        let result = if let Some(cursor) = &self.windows {
            let next = cursor.pending.as_deref().ok_or("lote sem bookmark")?;
            self.spool.enqueue_windows(
                Cursor::new(&self.body),
                &cursor.channel,
                cursor.committed.as_deref(),
                next,
            )
        } else {
            self.spool.enqueue(Cursor::new(&self.body))
        };
        match result {
            Ok(_) => {
                self.body.clear();
                self.records = 0;
                if let Some(cursor) = &mut self.windows {
                    cursor.committed = cursor.pending.take();
                }
                Ok(())
            }
            Err(error) => {
                self.failed = true;
                Err(format!(
                    "{} eventos no lote não persistidos: {error}",
                    self.records
                ))
            }
        }
    }

    /// Retain the already observed prefix even when the source reports a gap.
    /// A failed write is never silently treated as a successful capture.
    pub fn finish(mut self, capture: Result<(), String>) -> Result<QueueStatus, String> {
        if !self.failed {
            self.flush()?;
        }
        capture?;
        if self.failed {
            return Err("captura incompleta".into());
        }
        self.spool.status().map_err(|e| e.to_string())
    }
}

fn ensure_queue_scope(spool: &Spool, endpoint: &str) -> Result<(), String> {
    if spool
        .status()
        .map_err(|e| e.to_string())?
        .endpoint
        .as_deref()
        .is_some_and(|known| known != endpoint)
    {
        return Err("fila pertence a outro endpoint".into());
    }
    Ok(())
}

pub fn capture_files(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    queue_path: &Path,
) -> Result<QueueStatus, String> {
    capture_files_profile(
        endpoint,
        directory,
        seconds,
        queue_path,
        false,
        crate::ingest::files::FileProfile::Legacy,
    )
}

pub fn capture_files_context(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    queue_path: &Path,
) -> Result<QueueStatus, String> {
    capture_files_profile(
        endpoint,
        directory,
        seconds,
        queue_path,
        false,
        crate::ingest::files::FileProfile::Context,
    )
}

/// Monitor a selected directory and emit a periodic agent heartbeat while the
/// actual watcher is alive. No heartbeat is invented for failed starts.
pub fn monitor_files(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    queue_path: &Path,
) -> Result<QueueStatus, String> {
    capture_files_profile(
        endpoint,
        directory,
        seconds,
        queue_path,
        true,
        crate::ingest::files::FileProfile::Legacy,
    )
}

pub fn monitor_files_context(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    queue_path: &Path,
) -> Result<QueueStatus, String> {
    capture_files_profile(
        endpoint,
        directory,
        seconds,
        queue_path,
        true,
        crate::ingest::files::FileProfile::Context,
    )
}
fn capture_files_profile(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    queue_path: &Path,
    heartbeat: bool,
    profile: crate::ingest::files::FileProfile,
) -> Result<QueueStatus, String> {
    let dir = directory.canonicalize().map_err(|e| e.to_string())?;
    let parent = queue_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize().map_err(|e| e.to_string())?;
    if parent.starts_with(&dir)
        || queue_path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err("a fila deve estar fora da pasta observada e não ser um atalho".into());
    }
    let mut spool = Spool::open(queue_path).map_err(|e| e.to_string())?;
    ensure_queue_scope(&spool, endpoint)?;
    let mut batch = CaptureBatch::new(&mut spool);
    let session = chrono::Utc::now()
        .timestamp_nanos_opt()
        .ok_or("timestamp inválido")?;
    let mut last_beat: Option<Instant> = None;
    let mut sequence = 0u64;
    let mut sampler = crate::health::SystemSampler::default();
    let mut on_event = |event: Option<Event>| {
        batch.accept(event)?;
        if heartbeat && last_beat.is_none_or(|last| last.elapsed() >= Duration::from_secs(2)) {
            sequence += 1;
            batch.accept(Some(Event {
                schema_version: 1,
                event_id: format!("heartbeat:{session}:{sequence}"),
                endpoint_id: endpoint.to_owned(),
                source: "defender.agent".into(),
                timestamp_utc: chrono::Utc::now(),
                event_type: "agent.heartbeat".into(),
                health: sampler.sample(),
            }))?;
            batch.flush()?;
            last_beat = Some(Instant::now());
        }
        Ok(())
    };
    let result = crate::ingest::files::watch_profile_with_ticks(
        endpoint,
        directory,
        seconds,
        profile,
        &mut on_event,
    );
    batch.finish(result)
}

#[cfg(windows)]
pub fn capture_windows(
    endpoint: &str,
    channel: &str,
    seconds: u64,
    queue_path: &Path,
) -> Result<QueueStatus, String> {
    let mut spool = Spool::open(queue_path).map_err(|e| e.to_string())?;
    ensure_queue_scope(&spool, endpoint)?;
    let mut batch = CaptureBatch::new(&mut spool);
    let result =
        crate::ingest::windows::subscribe_with_ticks(endpoint, channel, seconds, |event| {
            batch.accept(event)
        });
    batch.finish(result)
}

#[cfg(windows)]
pub fn capture_windows_resume(
    endpoint: &str,
    channel: &str,
    seconds: u64,
    queue_path: &Path,
) -> Result<QueueStatus, String> {
    if !(1..=3600).contains(&seconds) {
        return Err("duração de 1 a 3600 segundos".into());
    }
    let mut spool = Spool::open(queue_path).map_err(|e| e.to_string())?;
    let mut batch = CaptureBatch::new_windows(&mut spool, endpoint, channel)?;
    let previous = batch.committed_bookmark().map(str::to_owned);
    let result = crate::ingest::windows::subscribe_resumable(
        endpoint,
        channel,
        seconds,
        previous.as_deref(),
        |event| batch.accept_windows(event),
    );
    batch.finish(result)
}

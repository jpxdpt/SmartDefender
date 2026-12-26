//! Event-driven observation of one explicitly selected directory, non-recursive.
//! No file content is opened, no path is stored in detector events, no file is changed.
use crate::Event;
use chrono::Utc;
use notify::{EventKind, RecursiveMode, Watcher, event::ModifyKind};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

pub fn watch<F>(endpoint: &str, directory: &Path, seconds: u64, on_event: F) -> Result<(), String>
where
    F: FnMut(Event) -> Result<(), String>,
{
    watch_profile(endpoint, directory, seconds, FileProfile::Legacy, on_event)
}

#[derive(Clone, Copy)]
pub enum FileProfile {
    Legacy,
    Context,
}

impl FileProfile {
    fn event_type(self, kind: EventKind) -> Option<&'static str> {
        let category = match kind {
            EventKind::Create(_) => "filesystem.created",
            EventKind::Modify(ModifyKind::Data(_)) => "filesystem.modified",
            // ReadDirectoryChangesW reports modification without a data/metadata subtype.
            EventKind::Modify(ModifyKind::Any) if matches!(self, Self::Context) => {
                "filesystem.modified"
            }
            EventKind::Modify(ModifyKind::Name(_)) => "filesystem.renamed",
            EventKind::Remove(_) => "filesystem.removed",
            _ => return None,
        };
        Some(match self {
            Self::Legacy => "filesystem.change",
            Self::Context => category,
        })
    }
}

pub fn watch_profile<F>(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    profile: FileProfile,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(Event) -> Result<(), String>,
{
    watch_ticks(endpoint, directory, seconds, profile, |event| {
        if let Some(event) = event {
            on_event(event)?;
        }
        Ok(())
    })
}

/// The callback receives None on idle ticks, so buffered consumers can durably
/// flush even during quiet periods.
pub fn watch_with_ticks<F>(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    on_event: F,
) -> Result<(), String>
where
    F: FnMut(Option<Event>) -> Result<(), String>,
{
    watch_ticks(endpoint, directory, seconds, FileProfile::Legacy, on_event)
}

pub fn watch_profile_with_ticks<F>(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    profile: FileProfile,
    on_event: F,
) -> Result<(), String>
where
    F: FnMut(Option<Event>) -> Result<(), String>,
{
    watch_ticks(endpoint, directory, seconds, profile, on_event)
}

fn watch_ticks<F>(
    endpoint: &str,
    directory: &Path,
    seconds: u64,
    profile: FileProfile,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(Option<Event>) -> Result<(), String>,
{
    if !(1..=3600).contains(&seconds) {
        return Err("duração de 1 a 3600 segundos".into());
    }
    if endpoint.trim().is_empty()
        || endpoint.len() > 256
        || endpoint.chars().any(|c| c.is_control())
    {
        return Err("endpoint inválido".into());
    }
    let meta = std::fs::symlink_metadata(directory).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("seleciona uma pasta real, não um atalho simbólico".into());
    }
    let (tx, rx) = mpsc::sync_channel::<Result<&'static str, String>>(1024);
    let lost = Arc::new(AtomicBool::new(false));
    let overflow = Arc::clone(&lost);
    let mut watcher = notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
        let signal = match result {
            Err(_) => Some(Err("falha na recolha do sistema de ficheiros".to_owned())),
            Ok(e) if e.need_rescan() => Some(Err(
                "sistema de ficheiros indica perda de eventos".to_owned()
            )),
            Ok(e) => profile.event_type(e.kind).map(Ok),
        };
        if let Some(record) = signal
            && tx.try_send(record).is_err()
        {
            overflow.store(true, Ordering::Release);
        }
    })
    .map_err(|e| e.to_string())?;
    watcher
        .watch(directory, RecursiveMode::NonRecursive)
        .map_err(|e| e.to_string())?;
    eprintln!("Observação de pasta ativa (sem alterações pelo Defender)");
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let session = Utc::now()
        .timestamp_nanos_opt()
        .ok_or("timestamp inválido")?;
    let mut seq = 0u64;
    while Instant::now() < deadline {
        if lost.load(Ordering::Acquire) {
            return Err("fila de recolha cheia; podem ter sido perdidos eventos".into());
        }
        match rx.recv_timeout(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250)),
        ) {
            Ok(Ok(event_type)) => {
                seq += 1;
                let event = Event {
                    schema_version: 1,
                    event_id: format!("filesystem:{session}:{seq}"),
                    endpoint_id: endpoint.to_owned(),
                    source: "filesystem.notify".into(),
                    timestamp_utc: Utc::now(),
                    event_type: event_type.into(),
                    health: None,
                };
                on_event(Some(event))?;
            }
            Ok(Err(err)) => return Err(err),
            Err(RecvTimeoutError::Disconnected) => {
                return Err("fonte de monitorização desligada".into());
            }
            Err(RecvTimeoutError::Timeout) => on_event(None)?,
        }
    }
    if lost.load(Ordering::Acquire) {
        return Err("fila de recolha cheia; podem ter sido perdidos eventos".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{CreateKind, DataChange, MetadataKind, RemoveKind, RenameMode};

    #[test]
    fn contextual_categories_preserve_legacy_filtering_and_handle_windows_modify() {
        let cases = [
            (EventKind::Create(CreateKind::Any), "filesystem.created"),
            (
                EventKind::Modify(ModifyKind::Data(DataChange::Any)),
                "filesystem.modified",
            ),
            (
                EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
                "filesystem.renamed",
            ),
            (EventKind::Remove(RemoveKind::Any), "filesystem.removed"),
        ];
        for (kind, category) in cases {
            assert_eq!(FileProfile::Context.event_type(kind), Some(category));
            assert_eq!(
                FileProfile::Legacy.event_type(kind),
                Some("filesystem.change")
            );
        }
        let unspecified = EventKind::Modify(ModifyKind::Any);
        assert_eq!(FileProfile::Legacy.event_type(unspecified), None);
        assert_eq!(
            FileProfile::Context.event_type(unspecified),
            Some("filesystem.modified")
        );
        let metadata = EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any));
        assert_eq!(FileProfile::Context.event_type(metadata), None);
    }
}

#![cfg(feature = "transport")]
use defender_detector::{
    Event,
    capture_queue::{CaptureBatch, capture_files},
    spool::Spool,
};
use std::{path::Path, time::Duration};

fn events() -> Vec<Event> {
    include_str!("../examples/events.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn batch_flushes_on_idle_and_preserves_prefix_on_capture_error() {
    let mut spool = Spool::open(Path::new(":memory:")).unwrap();
    let mut batch = CaptureBatch::new(&mut spool);
    let sample = events();
    batch.accept(Some(sample[0].clone())).unwrap();
    std::thread::sleep(Duration::from_millis(270));
    batch.accept(None).unwrap();
    batch.accept(Some(sample[1].clone())).unwrap();
    assert!(batch.finish(Err("source gap".into())).is_err());
    assert_eq!(spool.status().unwrap().events, 2);
    assert_eq!(spool.status().unwrap().batches, 2);
}

#[test]
fn mixed_endpoint_aborts_without_partial_batch() {
    let mut spool = Spool::open(Path::new(":memory:")).unwrap();
    let mut batch = CaptureBatch::new(&mut spool);
    let mut sample = events();
    sample[1].endpoint_id = "OTHER".into();
    batch.accept(Some(sample[0].clone())).unwrap();
    batch.accept(Some(sample[1].clone())).unwrap();
    assert!(batch.finish(Ok(())).is_err());
    assert_eq!(spool.status().unwrap().events, 0);
}

#[test]
fn context_and_legacy_events_are_persisted_without_rewriting_profile() {
    let mut sample = events()[0].clone();
    sample.event_type = "filesystem.created".into();
    let mut spool = Spool::open(Path::new(":memory:")).unwrap();
    let mut batch = CaptureBatch::new(&mut spool);
    batch.accept(Some(sample.clone())).unwrap();
    batch.finish(Ok(())).unwrap();
    assert_eq!(spool.status().unwrap().events, 1);

    sample.event_id = "legacy-distinct-id".into();
    sample.event_type = "filesystem.change".into();
    let mut legacy = CaptureBatch::new(&mut spool);
    legacy.accept(Some(sample)).unwrap();
    legacy.finish(Ok(())).unwrap();
    assert_eq!(spool.status().unwrap().events, 2);
}

#[test]
fn context_batch_survives_reopen_and_pending_retransmission_is_deduplicated() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "defender-context-spool-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("queue.db");
    let mut event = events()[0].clone();
    event.source = "filesystem.notify".into();
    event.event_type = "filesystem.modified".into();
    {
        let mut spool = Spool::open(&path).unwrap();
        let mut batch = CaptureBatch::new(&mut spool);
        batch.accept(Some(event.clone())).unwrap();
        batch.finish(Ok(())).unwrap();
    }
    {
        let mut spool = Spool::open(&path).unwrap();
        let body = format!("{}\n", serde_json::to_string(&event).unwrap());
        assert!(!spool.enqueue(body.as_bytes()).unwrap());
        assert_eq!(spool.status().unwrap().events, 1);
    }
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        let body: String = conn
            .query_row("SELECT body FROM spool_batches", [], |row| row.get(0))
            .unwrap();
        let restored: Event = serde_json::from_str(body.trim()).unwrap();
        assert_eq!(restored, event);
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn queue_must_be_outside_observed_directory() {
    let dir = std::env::temp_dir();
    let queue = dir.join(format!(
        "defender-test-queue-not-created-{}.db",
        std::process::id()
    ));
    assert!(capture_files("LAB-PC-01", &dir, 1, &queue).is_err());
    assert!(!queue.exists());
}

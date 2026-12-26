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
fn queue_must_be_outside_observed_directory() {
    let dir = std::env::temp_dir();
    let queue = dir.join(format!(
        "defender-test-queue-not-created-{}.db",
        std::process::id()
    ));
    assert!(capture_files("LAB-PC-01", &dir, 1, &queue).is_err());
    assert!(!queue.exists());
}

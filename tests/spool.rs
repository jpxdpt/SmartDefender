#![cfg(feature = "transport")]
use defender_detector::spool::Spool;
use std::{io::Cursor, path::Path};
#[test]
fn queue_scopes_endpoint_bounds_and_duplicate_pending_batch() {
    let mut queue = Spool::open(Path::new(":memory:")).unwrap();
    let original = include_str!("../examples/events.jsonl");
    assert!(queue.enqueue(Cursor::new(original)).unwrap());
    assert!(!queue.enqueue(Cursor::new(original)).unwrap());
    assert_eq!(queue.status().unwrap().events, 3);
    assert!(
        queue
            .enqueue(Cursor::new(original.replace("LAB-PC-01", "OTHER")))
            .is_err()
    );
    assert!(queue.enqueue(Cursor::new(vec![b'x'; 65537])).is_err());
    assert_eq!(queue.status().unwrap().batches, 1);
}
#[test]
fn queue_rejects_mixed_and_out_of_order_batches_without_partial_write() {
    let mut queue = Spool::open(Path::new(":memory:")).unwrap();
    let lines: Vec<&str> = include_str!("../examples/events.jsonl").lines().collect();
    let mixed = format!("{}\n{}\n", lines[0], lines[1].replace("LAB-PC-01", "OTHER"));
    assert!(queue.enqueue(Cursor::new(mixed)).is_err());
    let late = format!("{}\n{}\n", lines[2], lines[0]);
    assert!(queue.enqueue(Cursor::new(late)).is_err());
    assert_eq!(queue.status().unwrap().events, 0);
}

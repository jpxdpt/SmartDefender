#![cfg(feature = "transport")]
use defender_detector::{
    Event,
    capture_queue::CaptureBatch,
    ingest::{bookmark_record, normalize_windows_xml},
    spool::Spool,
};
use std::io::Cursor;
use std::path::Path;
fn xml(channel: &str, record: u64) -> String {
    format!(
        "<BookmarkList><Bookmark Channel=\"{channel}\" RecordId=\"{record}\" IsCurrent=\"True\"/></BookmarkList>"
    )
}
fn event(endpoint: &str, channel: &str, record: u64) -> Event {
    normalize_windows_xml(&format!("<Event><System><Provider Name=\"Test\"/><EventID>1</EventID><EventRecordID>{record}</EventRecordID><Channel>{channel}</Channel><TimeCreated SystemTime=\"2026-12-24T03:30:00Z\"/></System></Event>"),endpoint).unwrap()
}
fn line(evt: &Event) -> String {
    format!("{}\n", serde_json::to_string(evt).unwrap())
}
#[test]
fn bookmark_shape_and_single_channel_are_checked() {
    assert_eq!(
        bookmark_record(&xml("Application", 42), "application").unwrap(),
        42
    );
    for invalid in [xml("Security",42),xml("Application",0),
        xml("Application",42).replace("True","False"),
        "<BookmarkList><Bookmark Channel=\"Application\" RecordId=\"1\" IsCurrent=\"True\"/><Bookmark Channel=\"Security\" RecordId=\"2\" IsCurrent=\"False\"/></BookmarkList>".to_owned(),
        "<!DOCTYPE BookmarkList><BookmarkList/>".into(),
        format!("<Wrong>{}</Wrong>",xml("Application",42)),
        format!("{}{}",xml("Application",42),xml("Application",43)),
        "x".repeat(4097)] {
        assert!(bookmark_record(&invalid,"Application").is_err(),"{invalid}");
    }
}
#[test]
fn commit_is_atomic_and_scope_is_exclusive() {
    let mut spool = Spool::open(Path::new(":memory:")).unwrap();
    assert_eq!(
        spool.begin_windows_capture("LAB", "Application").unwrap(),
        None
    );
    let e = event("LAB", "Application", 1);
    assert!(spool.enqueue(Cursor::new(line(&e))).is_err());
    assert!(spool.begin_windows_capture("OTHER", "Application").is_err());
    assert!(spool.begin_windows_capture("LAB", "Security").is_err());
    assert!(
        spool
            .enqueue_windows(
                Cursor::new(line(&e)),
                "Application",
                None,
                &xml("Application", 2)
            )
            .is_err()
    );
    assert_eq!(spool.status().unwrap().events, 0);
    assert!(
        spool
            .enqueue_windows(
                Cursor::new(line(&e)),
                "Application",
                None,
                &xml("Application", 1)
            )
            .unwrap()
    );
    assert_eq!(spool.status().unwrap().bookmark_record_id, Some(1));
    let second = event("LAB", "Application", 2);
    assert!(
        spool
            .enqueue_windows(
                Cursor::new(line(&second)),
                "Application",
                None,
                &xml("Application", 2)
            )
            .is_err()
    );
    assert!(
        spool
            .enqueue_windows(
                Cursor::new(line(&event("LAB", "Security", 2))),
                "Application",
                Some(&xml("Application", 1)),
                &xml("Application", 2)
            )
            .is_err()
    );
    assert!(
        spool
            .enqueue_windows(
                Cursor::new(line(&event("OTHER", "Application", 2))),
                "Application",
                Some(&xml("Application", 1)),
                &xml("Application", 2)
            )
            .is_err()
    );
    assert_eq!(spool.status().unwrap().events, 1);
    assert_eq!(spool.status().unwrap().bookmark_record_id, Some(1));
    assert!(
        spool
            .enqueue_windows(
                Cursor::new(line(&second)),
                "Application",
                Some(&xml("Application", 1)),
                &xml("Application", 2)
            )
            .unwrap()
    );
    assert_eq!(spool.status().unwrap().bookmark_record_id, Some(2));
    assert_eq!(spool.status().unwrap().events, 2);
}
#[test]
fn restart_and_concurrent_writer_cas_and_rollback_on_db_failure() {
    let dir = std::env::temp_dir().join(format!("defender-bookmark-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("queue.db");
    {
        let mut a = Spool::open(&path).unwrap();
        let mut b = Spool::open(&path).unwrap();
        assert_eq!(a.begin_windows_capture("LAB", "Application").unwrap(), None);
        assert_eq!(b.begin_windows_capture("LAB", "Application").unwrap(), None);
        a.enqueue_windows(
            Cursor::new(line(&event("LAB", "Application", 1))),
            "Application",
            None,
            &xml("Application", 1),
        )
        .unwrap();
        assert!(
            b.enqueue_windows(
                Cursor::new(line(&event("LAB", "Application", 2))),
                "Application",
                None,
                &xml("Application", 2)
            )
            .is_err()
        );
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER reject_cursor BEFORE UPDATE ON spool_meta WHEN NEW.key='windows_bookmark' BEGIN SELECT RAISE(ABORT,'test rollback'); END;").unwrap();
        assert!(
            a.enqueue_windows(
                Cursor::new(line(&event("LAB", "Application", 2))),
                "Application",
                Some(&xml("Application", 1)),
                &xml("Application", 2)
            )
            .is_err()
        );
        assert_eq!(a.status().unwrap().events, 1);
        assert_eq!(a.status().unwrap().bookmark_record_id, Some(1));
        conn.execute_batch("DROP TRIGGER reject_cursor;").unwrap();
    }
    {
        let mut spool = Spool::open(&path).unwrap();
        assert_eq!(
            spool.begin_windows_capture("LAB", "Application").unwrap(),
            Some(xml("Application", 1))
        );
        spool
            .enqueue_windows(
                Cursor::new(line(&event("LAB", "Application", 2))),
                "Application",
                Some(&xml("Application", 1)),
                &xml("Application", 2),
            )
            .unwrap();
        assert_eq!(spool.status().unwrap().events, 2);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn full_queue_never_advances_bookmark_and_generic_queue_not_adopted() {
    let mut spool = Spool::open(Path::new(":memory:")).unwrap();
    let mut previous = None;
    spool.begin_windows_capture("LAB", "Application").unwrap();
    for record in 1..=256 {
        let next = xml("Application", record);
        spool
            .enqueue_windows(
                Cursor::new(line(&event("LAB", "Application", record))),
                "Application",
                previous.as_deref(),
                &next,
            )
            .unwrap();
        previous = Some(next);
    }
    assert!(
        spool
            .enqueue_windows(
                Cursor::new(line(&event("LAB", "Application", 257))),
                "Application",
                previous.as_deref(),
                &xml("Application", 257)
            )
            .is_err()
    );
    assert_eq!(spool.status().unwrap().bookmark_record_id, Some(256));
    assert_eq!(spool.status().unwrap().batches, 256);
    let mut generic = Spool::open(Path::new(":memory:")).unwrap();
    generic
        .enqueue(Cursor::new(line(&event("LAB", "Application", 1))))
        .unwrap();
    assert!(generic.begin_windows_capture("LAB", "Application").is_err());
}
#[test]
fn batch_preserves_committed_prefix_after_source_gap() {
    let mut spool = Spool::open(Path::new(":memory:")).unwrap();
    let mut batch = CaptureBatch::new_windows(&mut spool, "LAB", "Application").unwrap();
    batch
        .accept_windows(Some((
            event("LAB", "Application", 1),
            xml("Application", 1),
        )))
        .unwrap();
    batch
        .accept_windows(Some((
            event("LAB", "Application", 2),
            xml("Application", 2),
        )))
        .unwrap();
    assert!(batch.committed_bookmark().is_none());
    batch.flush().unwrap();
    assert_eq!(
        batch.committed_bookmark(),
        Some(xml("Application", 2).as_str())
    );
    batch
        .accept_windows(Some((
            event("LAB", "Application", 3),
            xml("Application", 3),
        )))
        .unwrap();
    assert!(
        batch
            .accept_windows(Some((
                event("LAB", "Application", 4),
                xml("Application", 5)
            )))
            .is_err()
    );
    assert!(batch.finish(Err("source gap".into())).is_err());
    assert_eq!(spool.status().unwrap().bookmark_record_id, Some(3));
    assert_eq!(spool.status().unwrap().events, 3);
}
#[test]
fn missing_bookmark_after_commit_is_not_treated_as_fresh_queue() {
    let dir =
        std::env::temp_dir().join(format!("defender-bookmark-corrupt-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("queue.db");
    {
        let mut spool = Spool::open(&path).unwrap();
        spool.begin_windows_capture("LAB", "Application").unwrap();
        spool
            .enqueue_windows(
                Cursor::new(line(&event("LAB", "Application", 1))),
                "Application",
                None,
                &xml("Application", 1),
            )
            .unwrap();
    }
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("DELETE FROM spool_meta WHERE key='windows_bookmark'", [])
        .unwrap();
    drop(conn);
    {
        let mut spool = Spool::open(&path).unwrap();
        assert!(spool.begin_windows_capture("LAB", "Application").is_err());
        assert!(
            spool
                .enqueue_windows(
                    Cursor::new(line(&event("LAB", "Application", 2))),
                    "Application",
                    None,
                    &xml("Application", 2)
                )
                .is_err()
        );
        assert_eq!(spool.status().unwrap().events, 1);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn ack_drains_batch_but_retains_checkpoint_for_restart() {
    use sha2::{Digest, Sha256};
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let mut spool = Spool::open(Path::new(":memory:")).unwrap();
    spool.begin_windows_capture("LAB", "Application").unwrap();
    let body = line(&event("LAB", "Application", 1));
    spool
        .enqueue_windows(
            Cursor::new(&body),
            "Application",
            None,
            &xml("Application", 1),
        )
        .unwrap();
    let digest = format!("{:x}", Sha256::digest(body.as_bytes()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = client.read(&mut buf).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
            if let Some(end) = request.windows(4).position(|x| x == b"\r\n\r\n")
                && request.len() >= end + 4 + body.len()
            {
                assert_eq!(&request[end + 4..end + 4 + body.len()], body.as_bytes());
                break;
            }
        }
        let response = format!(r#"{{"submitted":1,"new_alerts":0,"batch_sha256":"{digest}"}}"#);
        write!(client,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",response.len(),response).unwrap();
    });
    let count = spool.send_local(port, &"ab".repeat(32)).unwrap();
    server.join().unwrap();
    assert_eq!(count, 1);
    assert_eq!(spool.status().unwrap().events, 0);
    assert_eq!(spool.status().unwrap().bookmark_record_id, Some(1));
    assert_eq!(
        spool.begin_windows_capture("LAB", "Application").unwrap(),
        Some(xml("Application", 1))
    );
}

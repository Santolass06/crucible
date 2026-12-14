use std::fs;
use std::os::unix::fs::PermissionsExt;

use crucible_lib::jobs::{JobEvent, JobEventKind, JobEventSink, JobLogSink, export_job};
use crucible_lib::storage::{JobRecord, Store};

fn event(job_id: &str, seq: u64, kind: JobEventKind, stdout: Option<&str>) -> JobEvent {
    JobEvent {
        job_id: job_id.to_string(),
        seq,
        event: kind,
        stdout: stdout.map(str::to_string),
        stderr: None,
        exit: None,
    }
}

#[test]
fn text_export_contains_stdout_and_is_private() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let record = JobRecord::new("scratch", "nmap", vec!["-sn".to_string()], None);
    store.insert_job(&record).expect("insert job");
    let sink = JobLogSink::new(store.clone(), record.clone()).expect("log sink");
    sink.emit(event(&record.id, 0, JobEventKind::Started, None));
    sink.emit(event(
        &record.id,
        1,
        JobEventKind::Stdout,
        Some("nmap output"),
    ));
    let mut exit = event(&record.id, 2, JobEventKind::Exit, None);
    exit.exit = Some(0);
    sink.emit(exit);
    drop(sink);

    let path = export_job(&store, &record, "text").expect("export text");
    let text = fs::read_to_string(&path).expect("read export");
    assert!(text.contains("nmap output"));
    let mode = fs::metadata(&path)
        .expect("export metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);
}

#[test]
fn xml_export_copies_only_from_the_reports_directory() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let source = store.reports_dir().join("scan.xml");
    fs::write(&source, b"<nmaprun/>").expect("write xml");
    let record = JobRecord::new(
        "scratch",
        "nmap",
        vec!["-oX".to_string(), source.display().to_string()],
        None,
    );
    store.insert_job(&record).expect("insert job");

    let path = export_job(&store, &record, "xml").expect("export xml");
    assert_eq!(fs::read_to_string(path).expect("read export"), "<nmaprun/>");

    let outside = directory.path().join("outside.xml");
    fs::write(&outside, b"<nmaprun/>").expect("write outside");
    let outside_record = JobRecord::new(
        "scratch",
        "nmap",
        vec!["-oX".to_string(), outside.display().to_string()],
        None,
    );
    store
        .insert_job(&outside_record)
        .expect("insert outside job");
    assert!(export_job(&store, &outside_record, "xml").is_err());
}

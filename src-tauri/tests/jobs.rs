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

#[test]
fn tail_handles_a_multibyte_window_boundary() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let record = JobRecord::new("scratch", "nmap", vec!["-sn".to_string()], None);
    store.insert_job(&record).expect("insert job");
    let path = store.job_output_path(&record.id);
    let text = format!("{}\nline-1\nline-2\n", "é".repeat(40_000));
    fs::write(&path, text).expect("write log");

    let tail = crucible_lib::jobs::read_job_tail(&store, &record.id, Some(2)).expect("tail");
    assert_eq!(tail, "line-1\nline-2");
}

#[test]
fn tail_reads_only_the_end_of_a_large_log() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let record = JobRecord::new("scratch", "nmap", vec!["-sn".to_string()], None);
    store.insert_job(&record).expect("insert job");
    let path = store.job_output_path(&record.id);
    let mut text = String::new();
    for index in 0..100_000 {
        text.push_str(&format!("line-{index}\n"));
    }
    fs::write(&path, text).expect("write log");

    let tail = crucible_lib::jobs::read_job_tail(&store, &record.id, Some(3)).expect("tail");
    assert_eq!(tail, "line-99997\nline-99998\nline-99999");
    assert!(
        crucible_lib::jobs::read_job_tail(&store, &record.id, Some(0))
            .expect("empty tail")
            .is_empty()
    );
}

#[test]
fn job_history_indexes_are_present() {
    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("crucible.sqlite3");
    let _store = Store::open(&path).expect("store");
    let connection = rusqlite::Connection::open(&path).expect("connection");
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'jobs'")
        .expect("prepare indexes");
    let names: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .expect("query indexes")
        .collect::<Result<_, _>>()
        .expect("index names");
    assert!(names.iter().any(|name| name == "jobs_started_idx"));
    assert!(names.iter().any(|name| name == "jobs_project_started_idx"));
}

#[test]
#[ignore = "manual benchmark"]
fn bench_job_tail() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let record = JobRecord::new("scratch", "nmap", vec!["-sn".to_string()], None);
    store.insert_job(&record).expect("insert job");
    let path = store.job_output_path(&record.id);
    let mut text = String::new();
    while text.len() < 8 * 1024 * 1024 {
        text.push_str("stdout line with a bounded payload and a stable prefix\n");
    }
    fs::write(&path, &text).expect("write log");

    let start = std::time::Instant::now();
    let full = fs::read_to_string(&path).expect("full read");
    let full_ms = start.elapsed().as_secs_f64() * 1000.0;
    std::hint::black_box(&full);

    let start = std::time::Instant::now();
    let tail = crucible_lib::jobs::read_job_tail(&store, &record.id, Some(100)).expect("tail");
    let tail_ms = start.elapsed().as_secs_f64() * 1000.0;
    std::hint::black_box(&tail);

    println!("full_read {full_ms:.3} ms");
    println!("tail_100 {tail_ms:.3} ms");
}

#[test]
#[ignore = "manual benchmark"]
fn bench_job_history() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    for index in 0..10_000 {
        let record = JobRecord::with_id(
            format!("job-{index:05}"),
            "scratch",
            "nmap",
            vec!["-sn".to_string(), "127.0.0.1".to_string()],
            None,
        );
        store.insert_job(&record).expect("insert job");
    }

    let start = std::time::Instant::now();
    let jobs = store.list_jobs(None, 50).expect("list jobs");
    let list_ms = start.elapsed().as_secs_f64() * 1000.0;
    std::hint::black_box(&jobs);

    let start = std::time::Instant::now();
    let hits = store.search("nmap", None, 20).expect("search");
    let search_ms = start.elapsed().as_secs_f64() * 1000.0;
    std::hint::black_box(&hits);

    println!("list_50_of_10000 {list_ms:.3} ms");
    println!("search_nmap {search_ms:.3} ms");
}

#[test]
fn search_does_not_index_secret_arguments() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let record = JobRecord::new(
        "scratch",
        "hydra",
        vec![
            "-p".to_string(),
            "supersecret".to_string(),
            "10.0.0.1".to_string(),
        ],
        None,
    );
    store.insert_job(&record).expect("insert job");

    assert!(
        store
            .search("supersecret", None, 10)
            .expect("search secret")
            .is_empty()
    );
    let hits = store.search("hydra", None, 10).expect("search hydra");
    assert!(!hits.is_empty());
    assert!(hits.iter().all(|hit| !hit.snippet.contains("supersecret")));
}

#[test]
fn raw_job_stdout_survives_the_event_log() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let record = JobRecord::new("scratch", "nuclei", vec!["-jsonl".to_string()], None);
    store.insert_job(&record).expect("insert job");
    let sink = JobLogSink::new(store.clone(), record.clone()).expect("log sink");
    let payload = "x".repeat(20_000);
    sink.emit(event(&record.id, 0, JobEventKind::Started, None));
    sink.emit(event(&record.id, 1, JobEventKind::Stdout, Some(&payload)));
    let mut exit = event(&record.id, 2, JobEventKind::Exit, None);
    exit.exit = Some(0);
    sink.emit(exit);
    drop(sink);

    let stdout = crucible_lib::jobs::read_job_stdout(&store, &record.id, 8 * 1024 * 1024)
        .expect("job stdout");
    assert_eq!(stdout.trim_end(), payload);
}

#[test]
fn nuclei_findings_survive_a_long_stdout_line() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let record = JobRecord::new("scratch", "nuclei", vec!["-jsonl".to_string()], None);
    store.insert_job(&record).expect("insert job");
    let sink = JobLogSink::new(store.clone(), record.clone()).expect("log sink");
    let finding = serde_json::json!({
        "template-id": "long-finding",
        "info": { "name": "long", "severity": "high", "description": "x".repeat(10_000) },
        "host": "http://127.0.0.1",
        "matched-at": "http://127.0.0.1/",
        "timestamp": "2026-12-14T00:00:00Z"
    });
    sink.emit(event(
        &record.id,
        0,
        JobEventKind::Stdout,
        Some(&finding.to_string()),
    ));
    let mut exit = event(&record.id, 1, JobEventKind::Exit, None);
    exit.exit = Some(0);
    sink.emit(exit);
    drop(sink);

    let stdout = crucible_lib::jobs::read_job_stdout(&store, &record.id, 8 * 1024 * 1024)
        .expect("raw stdout");
    let findings = crucible_lib::nuclei::parse_jsonl(&stdout);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].template_id, "long-finding");
}

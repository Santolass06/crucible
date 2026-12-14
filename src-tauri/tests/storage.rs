use std::fs;
use std::os::unix::fs::PermissionsExt;

use crucible_lib::jobs::{
    JobEvent, JobEventKind, JobEventSink, JobLogSink, MAX_LOG_LINE_BYTES, output_path_from_args,
};
use crucible_lib::storage::{JobRecord, JobStatus, SearchKind, Store, ToolIndexRecord};

fn memory_store() -> Store {
    Store::open_in_memory().expect("in-memory store")
}

fn tool(id: &str, body: &str) -> ToolIndexRecord {
    ToolIndexRecord {
        id: id.to_string(),
        title: id.to_string(),
        body: body.to_string(),
    }
}

fn event(
    job_id: &str,
    seq: u64,
    kind: JobEventKind,
    stdout: Option<&str>,
    exit: Option<i32>,
) -> JobEvent {
    JobEvent {
        job_id: job_id.to_string(),
        seq,
        event: kind,
        stdout: stdout.map(str::to_string),
        stderr: None,
        exit,
    }
}

#[test]
fn scratch_is_seeded_and_projects_round_trip() {
    let store = memory_store();
    let projects = store.list_projects().expect("list projects");
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].id, "scratch");
    assert_eq!(projects[0].name, "Scratch");
    assert_eq!(projects[0].scope, "");
    assert!(projects[0].created_at > 0);

    let created = store
        .create_project("  Home Lab  ", "192.168.56.0/24")
        .expect("create project");
    assert_eq!(created.name, "Home Lab");
    assert_eq!(created.scope, "192.168.56.0/24");
    assert_eq!(created.created_at, created.updated_at);
    assert_eq!(
        store.get_project(&created.id).expect("get project"),
        Some(created.clone())
    );

    let projects = store.list_projects().expect("list projects");
    assert_eq!(projects.len(), 2);
    assert_eq!(projects[0].id, "scratch");
    assert_eq!(projects[1], created);
    assert_eq!(store.get_project("missing").expect("missing project"), None);
}

#[test]
fn project_names_and_scopes_are_validated() {
    let store = memory_store();

    assert!(store.create_project("", "").is_err());
    assert!(store.create_project("   ", "").is_err());
    assert!(store.create_project(&"a".repeat(81), "").is_err());
    assert!(store.create_project("bad\nname", "").is_err());
    assert!(store.create_project("bad\tname", "").is_err());
    assert!(store.create_project("ok", &"s".repeat(501)).is_err());

    let edge = store
        .create_project(&"a".repeat(80), &"s".repeat(500))
        .expect("edge lengths");
    assert_eq!(edge.name.chars().count(), 80);
    assert_eq!(edge.scope.chars().count(), 500);
}

#[test]
fn jobs_insert_list_filter_and_finish() {
    let store = memory_store();
    let lab = store
        .create_project("Lab", "10.10.0.0/16")
        .expect("project");

    let first = JobRecord::new(
        "scratch",
        "nmap",
        vec![
            "-sT".to_string(),
            "-oX".to_string(),
            "/tmp/one report.xml".to_string(),
            "127.0.0.1".to_string(),
        ],
        None,
    );
    let second = JobRecord::new(
        lab.id.clone(),
        "nmap",
        vec!["-sV".to_string(), "10.10.0.5".to_string()],
        Some("/tmp".to_string()),
    );
    assert_eq!(first.output_path.as_deref(), Some("/tmp/one report.xml"));
    assert_eq!(second.output_path, None);
    assert_eq!(first.status, JobStatus::Running);
    assert!(first.finished_at.is_none());

    store.insert_job(&first).expect("insert first");
    store.insert_job(&second).expect("insert second");
    assert_eq!(
        store.get_job(&first.id).expect("get first"),
        Some(first.clone())
    );

    let all = store.list_jobs(None, 10).expect("list all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, second.id);
    assert_eq!(all[1].id, first.id);
    assert_eq!(
        store.list_jobs(Some("scratch"), 10).expect("scratch jobs"),
        vec![first.clone()]
    );
    assert!(store.list_jobs(Some("missing"), 10).is_err());

    let clamped = store.list_jobs(None, 0).expect("clamped");
    assert_eq!(clamped.len(), 1);
    assert_eq!(store.list_jobs(None, 1000).expect("capped").len(), 2);

    let finished = store
        .finish_job(&first.id, JobStatus::Exited, Some(0))
        .expect("finish");
    assert_eq!(finished.status, JobStatus::Exited);
    assert_eq!(finished.exit_code, Some(0));
    assert!(finished.finished_at.is_some());
    assert_eq!(
        store.get_job(&first.id).expect("get finished"),
        Some(finished)
    );
    assert!(
        store
            .finish_job("missing", JobStatus::Exited, Some(0))
            .is_err()
    );

    let unknown_project = JobRecord::new("missing", "nmap", vec!["127.0.0.1".to_string()], None);
    assert!(store.insert_job(&unknown_project).is_err());
}

#[test]
fn cancelled_jobs_are_not_overwritten_by_exit() {
    let store = memory_store();
    let job = JobRecord::new(
        "scratch",
        "nmap",
        vec!["-sS".to_string(), "127.0.0.1".to_string()],
        None,
    );
    store.insert_job(&job).expect("insert");

    let cancelled = store.mark_cancelled(&job.id).expect("cancel");
    assert_eq!(cancelled.status, JobStatus::Cancelled);

    let finished = store
        .finish_job(&job.id, JobStatus::Exited, Some(0))
        .expect("finish after cancel");
    assert_eq!(finished.status, JobStatus::Cancelled);
    assert!(finished.finished_at.is_some());

    let failed = store
        .finish_job(&job.id, JobStatus::Failed, Some(130))
        .expect("failed after cancel");
    assert_eq!(failed.status, JobStatus::Cancelled);

    assert!(store.mark_cancelled("missing").is_err());
}

#[test]
fn search_finds_projects_tools_and_jobs() {
    let store = memory_store();
    let project = store
        .create_project("Acme Lab", "internal network")
        .expect("project");
    store
        .reindex_tool_records(&[tool("nmap", "installed /usr/bin/nmap version 7.95")])
        .expect("tools");
    let job = JobRecord::new(
        project.id.clone(),
        "nmap",
        vec!["-sT".to_string(), "127.0.0.1".to_string()],
        None,
    );
    store.insert_job(&job).expect("job");

    let project_hits = store.search("acme", None, 10).expect("project search");
    let project_hit = project_hits
        .iter()
        .find(|hit| hit.kind == SearchKind::Project && hit.id == project.id)
        .expect("project hit");
    assert!(
        project_hit.snippet.contains("[Acme]"),
        "snippet was {:?}",
        project_hit.snippet
    );

    let tool_hits = store.search("nmap", None, 10).expect("tool search");
    assert!(
        tool_hits
            .iter()
            .any(|hit| hit.kind == SearchKind::Tool && hit.id == "nmap")
    );
    assert!(
        tool_hits
            .iter()
            .any(|hit| hit.kind == SearchKind::Job && hit.id == job.id)
    );

    let job_hits = store.search("127.0.0.1", None, 10).expect("job search");
    let job_hit = job_hits
        .iter()
        .find(|hit| hit.kind == SearchKind::Job && hit.id == job.id)
        .expect("job hit");
    assert_eq!(job_hit.project_id.as_deref(), Some(project.id.as_str()));
    assert!(job_hit.title.contains("nmap"));

    for hit in store.search("acme", None, 10).expect("marker search") {
        assert!(!hit.snippet.contains("<mark>"));
        assert!(!hit.snippet.contains("<b>"));
    }

    let filtered = store.search("nmap", Some("scratch"), 10).expect("filtered");
    assert!(
        filtered
            .iter()
            .all(|hit| hit.project_id.as_deref() == Some("scratch"))
    );
    assert!(store.search("nmap", Some("missing"), 10).is_err());
    assert_eq!(
        store.search("nmap", None, 0).expect("clamped search").len(),
        1
    );
}

#[test]
fn punctuation_cannot_become_fts_syntax_and_empty_queries_are_empty() {
    let store = memory_store();
    store
        .reindex_tool_records(&[tool("nmap", "installed /usr/bin/nmap version 7.95")])
        .expect("tools");
    let job = JobRecord::new(
        "scratch",
        "nmap",
        vec![
            "-sT".to_string(),
            "127.0.0.1".to_string(),
            "-oX".to_string(),
            "/tmp/report.xml".to_string(),
        ],
        None,
    );
    store.insert_job(&job).expect("job");

    let hits = store
        .search("nmap -sT \"127.0.0.1\"", None, 10)
        .expect("punctuation query");
    assert!(
        hits.iter()
            .any(|hit| hit.kind == SearchKind::Job && hit.id == job.id)
    );

    for query in [
        "",
        "   ",
        "!!!",
        "\"'():*^",
        "AND OR NOT NEAR",
        "nmap AND (127.0.0.1) OR *",
    ] {
        assert!(
            store.search(query, None, 10).is_ok(),
            "query failed: {query:?}"
        );
    }
    assert!(store.search("", None, 10).expect("empty").is_empty());
    assert!(
        store
            .search("!!!", None, 10)
            .expect("punctuation")
            .is_empty()
    );
}

#[test]
fn reindex_tools_replaces_old_tool_rows() {
    let store = memory_store();
    let nmap = tool("nmap", "installed /usr/bin/nmap version 7.95");
    let hydra = tool("hydra", "missing hydra");
    assert_eq!(
        store
            .reindex_tool_records(&[nmap.clone(), hydra])
            .expect("reindex"),
        2
    );
    assert_eq!(store.count_indexed().expect("indexed"), 3);
    assert!(
        store
            .search("hydra", None, 10)
            .expect("hydra search")
            .iter()
            .any(|hit| hit.kind == SearchKind::Tool && hit.id == "hydra")
    );

    assert_eq!(store.reindex_tool_records(&[nmap]).expect("replace"), 1);
    assert_eq!(store.count_indexed().expect("indexed"), 2);
    assert!(
        store
            .search("hydra", None, 10)
            .expect("hydra search")
            .is_empty()
    );
    let tool_hits: Vec<_> = store
        .search("nmap", None, 10)
        .expect("nmap search")
        .into_iter()
        .filter(|hit| hit.kind == SearchKind::Tool)
        .collect();
    assert_eq!(tool_hits.len(), 1);
    assert_eq!(tool_hits[0].id, "nmap");
}

#[test]
fn job_log_jsonl_contains_started_stdout_exit_and_is_bounded() {
    let directory = tempfile::tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let job = JobRecord::new(
        "scratch",
        "nmap",
        vec!["-sT".to_string(), "127.0.0.1".to_string()],
        None,
    );
    store.insert_job(&job).expect("insert job");
    let path = store.job_output_path(&job.id);
    let sink = JobLogSink::new(store.clone(), job.clone()).expect("sink");

    let mode = fs::metadata(&path)
        .expect("log metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);

    sink.emit(event(&job.id, 0, JobEventKind::Started, None, None));
    sink.emit(event(
        &job.id,
        1,
        JobEventKind::Stdout,
        Some("Nmap scan report for localhost"),
        None,
    ));
    sink.emit(event(&job.id, 2, JobEventKind::Exit, None, Some(0)));

    let text = fs::read_to_string(&path).expect("log");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(
        lines.iter().all(|line| line.len() <= MAX_LOG_LINE_BYTES),
        "an unbounded line was written"
    );
    let recorded: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(recorded[0]["event"], "started");
    assert_eq!(recorded[1]["event"], "stdout");
    assert_eq!(recorded[1]["stdout"], "Nmap scan report for localhost");
    assert_eq!(recorded[2]["event"], "exit");
    assert_eq!(recorded[2]["exit"], 0);
    assert!(recorded.iter().all(|line| line["jobId"] == job.id));

    let finished = store.get_job(&job.id).expect("get job").expect("job");
    assert_eq!(finished.status, JobStatus::Exited);
    assert_eq!(finished.exit_code, Some(0));
    assert!(finished.finished_at.is_some());

    sink.emit(event(
        &job.id,
        3,
        JobEventKind::Stdout,
        Some(&"x".repeat(200_000)),
        None,
    ));
    sink.emit(event(
        &job.id,
        4,
        JobEventKind::Stdout,
        Some(&"\u{1}".repeat(50_000)),
        None,
    ));
    sink.emit(JobEvent {
        job_id: "j".repeat(100_000),
        seq: 5,
        event: JobEventKind::Stdout,
        stdout: Some("wide job id".to_string()),
        stderr: None,
        exit: None,
    });

    let text = fs::read_to_string(&path).expect("log after append");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 6);
    assert!(lines.iter().all(|line| line.len() <= MAX_LOG_LINE_BYTES));
    let control: serde_json::Value =
        serde_json::from_str(lines[lines.len() - 2]).expect("control json");
    assert!(
        control["stdout"]
            .as_str()
            .expect("stdout")
            .ends_with("[truncated]")
    );
    let wide_id: serde_json::Value =
        serde_json::from_str(lines[lines.len() - 1]).expect("wide id json");
    assert!(
        wide_id["jobId"]
            .as_str()
            .expect("job id")
            .ends_with("[truncated]")
    );
}

#[test]
fn store_creates_private_paths() {
    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("crucible/crucible.sqlite3");
    let store = Store::open(&path).expect("store");

    for private in [store.data_dir(), store.jobs_dir(), store.reports_dir()] {
        let mode = fs::metadata(private)
            .expect("directory metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{} is not private", private.display());
    }
    let mode = fs::metadata(&path)
        .expect("database metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);
    assert_eq!(store.reports_dir(), store.data_dir().join("reports"));
    assert!(store.jobs_dir().ends_with("jobs"));
}

#[test]
fn reopening_a_store_keeps_projects_and_the_index() {
    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("crucible.sqlite3");
    let store = Store::open(&path).expect("store");
    let project = store.create_project("Reopen", "scope").expect("project");
    drop(store);

    let reopened = Store::open(&path).expect("reopen");
    assert_eq!(reopened.list_projects().expect("projects").len(), 2);
    assert_eq!(
        reopened.get_project(&project.id).expect("project"),
        Some(project)
    );
    assert_eq!(reopened.count_indexed().expect("indexed"), 2);
    assert_eq!(
        reopened.search("scratch", None, 10).expect("search").len(),
        1
    );
}

#[test]
fn job_ids_are_unique_and_output_paths_are_derived_from_args() {
    let first = JobRecord::new("scratch", "nmap", Vec::new(), None);
    let second = JobRecord::new("scratch", "nmap", Vec::new(), None);
    assert_ne!(first.id, second.id);

    let xml = JobRecord::new(
        "scratch",
        "nmap",
        vec![
            "-oX".to_string(),
            "/tmp/{scope}/report.xml".to_string(),
            "127.0.0.1".to_string(),
        ],
        None,
    );
    assert_eq!(xml.output_path.as_deref(), Some("/tmp/{scope}/report.xml"));
    assert_eq!(
        output_path_from_args(&["-oN".to_string(), "normal.txt".to_string()]).as_deref(),
        Some("normal.txt")
    );
}

#[test]
fn store_and_log_sink_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();
    assert_send_sync::<JobLogSink>();
}

#[test]
fn search_rejects_oversized_queries() {
    let store = Store::open_in_memory().expect("store");
    let query = "a".repeat(513);
    assert!(store.search(&query, None, 20).is_err());
}

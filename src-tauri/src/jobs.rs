use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::error::AppError;
pub use crate::runner::{JobEvent, JobEventKind, JobEventSink};
use crate::storage::{JobRecord, JobStatus, Store, now_millis};

pub const MAX_LOG_LINE_BYTES: usize = 64 * 1024;
const MAX_LOG_FIELD_CHARS: usize = 8192;
const MAX_LOG_JOB_ID_CHARS: usize = 128;

impl JobRecord {
    pub fn new(
        project_id: impl Into<String>,
        tool: impl Into<String>,
        args: Vec<String>,
        cwd: Option<String>,
    ) -> Self {
        Self::with_id(new_job_id(), project_id, tool, args, cwd)
    }

    pub fn with_id(
        id: impl Into<String>,
        project_id: impl Into<String>,
        tool: impl Into<String>,
        args: Vec<String>,
        cwd: Option<String>,
    ) -> Self {
        Self {
            id: id.into(),
            project_id: project_id.into(),
            output_path: output_path_from_args(&args),
            tool: tool.into(),
            args,
            cwd,
            status: JobStatus::Running,
            exit_code: None,
            started_at: now_millis(),
            finished_at: None,
        }
    }
}

pub fn output_path_from_args(args: &[String]) -> Option<String> {
    value_after(args, "-oX").or_else(|| value_after(args, "-oN"))
}

fn value_after(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .enumerate()
        .find(|(_, argument)| argument.as_str() == flag)
        .and_then(|(index, _)| args.get(index + 1))
        .filter(|value| !value.is_empty())
        .cloned()
}

fn new_job_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let millis = now_millis();
    format!("job-{millis:x}-{}-{counter:x}", std::process::id())
}

pub fn export_job(store: &Store, record: &JobRecord, format: &str) -> Result<PathBuf, AppError> {
    match format {
        "xml" => {
            let source = record
                .output_path
                .as_deref()
                .ok_or_else(|| AppError::invalid("this job has no XML output"))?;
            let reports = store.reports_dir();
            let canonical_reports = fs::canonicalize(reports)?;
            let canonical_source = fs::canonicalize(source)
                .map_err(|error| AppError::new(format!("XML output is unavailable: {error}")))?;
            if !canonical_source.starts_with(&canonical_reports) {
                return Err(AppError::invalid(
                    "XML output is outside the reports directory",
                ));
            }
            let target = reports.join(format!("job-{}.xml", record.id));
            fs::copy(&canonical_source, &target)?;
            Ok(target)
        }
        "text" => {
            let log = fs::read_to_string(store.job_output_path(&record.id))?;
            let mut output = String::new();
            for line in log.lines() {
                let Ok(event) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                if let Some(stdout) = event.get("stdout").and_then(|value| value.as_str()) {
                    output.push_str(stdout);
                    output.push('\n');
                }
                if let Some(stderr) = event.get("stderr").and_then(|value| value.as_str()) {
                    output.push_str("stderr: ");
                    output.push_str(stderr);
                    output.push('\n');
                }
            }
            let target = store.reports_dir().join(format!("job-{}.txt", record.id));
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&target)?;
            file.write_all(output.as_bytes())?;
            file.sync_all()?;
            Ok(target)
        }
        _ => Err(AppError::invalid("export format must be xml or text")),
    }
}

pub struct JobLogSink {
    store: Store,
    record: JobRecord,
    log: Mutex<BufWriter<File>>,
}

impl JobLogSink {
    pub fn new(store: Store, record: JobRecord) -> Result<Self, AppError> {
        let file = store.open_job_log(&record.id)?;
        Ok(Self {
            store,
            record,
            log: Mutex::new(BufWriter::new(file)),
        })
    }

    fn write_line(&self, event: &JobEvent) -> Result<(), AppError> {
        let line = LogLine {
            job_id: truncate_text(&event.job_id, MAX_LOG_JOB_ID_CHARS),
            seq: event.seq,
            event: event.event,
            stdout: event
                .stdout
                .as_deref()
                .map(|text| truncate_text(text, MAX_LOG_FIELD_CHARS)),
            stderr: event
                .stderr
                .as_deref()
                .map(|text| truncate_text(text, MAX_LOG_FIELD_CHARS)),
            exit: event.exit,
        };
        let mut bytes = serde_json::to_vec(&line)?;
        bytes.push(b'\n');
        let mut log = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        log.write_all(&bytes)?;
        log.flush()?;
        Ok(())
    }
}

impl JobEventSink for JobLogSink {
    fn emit(&self, event: JobEvent) {
        if let Err(error) = self.write_line(&event) {
            eprintln!("failed to write job log for {}: {error}", self.record.id);
        }
        if event.event == JobEventKind::Exit {
            let status = if event.exit == Some(0) {
                JobStatus::Exited
            } else {
                JobStatus::Failed
            };
            if let Err(error) = self.store.finish_job(&self.record.id, status, event.exit) {
                eprintln!("failed to finish job {}: {error}", self.record.id);
            }
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogLine {
    job_id: String,
    seq: u64,
    event: JobEventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit: Option<i32>,
}

fn truncate_text(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((index, _)) => format!("{} [truncated]", &text[..index]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn event(
        job_id: &str,
        seq: u64,
        event: JobEventKind,
        stdout: Option<&str>,
        exit: Option<i32>,
    ) -> JobEvent {
        JobEvent {
            job_id: job_id.to_string(),
            seq,
            event,
            stdout: stdout.map(str::to_string),
            stderr: None,
            exit,
        }
    }

    #[test]
    fn output_path_from_args_prefers_xml_and_falls_back_to_normal() {
        let xml = [
            "-sT".to_string(),
            "-oX".to_string(),
            "/tmp/report with space.xml".to_string(),
            "127.0.0.1".to_string(),
        ];
        assert_eq!(
            output_path_from_args(&xml).as_deref(),
            Some("/tmp/report with space.xml")
        );

        let both = [
            "-oN".to_string(),
            "report.txt".to_string(),
            "-oX".to_string(),
            "report.xml".to_string(),
        ];
        assert_eq!(output_path_from_args(&both).as_deref(), Some("report.xml"));

        let empty = ["-oX".to_string()];
        assert_eq!(output_path_from_args(&empty), None);
        assert_eq!(
            output_path_from_args(&["-sT".to_string(), "127.0.0.1".to_string()]),
            None
        );
    }

    #[test]
    fn job_log_sink_writes_lifecycle_lines_and_finishes_the_job() {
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

        sink.emit(event(&job.id, 3, JobEventKind::Stdout, Some("late"), None));
        assert_eq!(fs::read_to_string(&path).expect("log").lines().count(), 4);
    }
}

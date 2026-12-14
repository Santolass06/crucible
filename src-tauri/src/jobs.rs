use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::error::AppError;
pub use crate::runner::{JobEvent, JobEventKind, JobEventSink};
use crate::storage::{JobRecord, JobStatus, Store, now_millis};

pub const MAX_LOG_LINE_BYTES: usize = 64 * 1024;
const MAX_LOG_FIELD_CHARS: usize = 8 * 1024;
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
            audit_id: None,
            audit_stage: None,
        }
    }

    pub fn in_audit(mut self, audit_id: impl Into<String>, stage: impl Into<String>) -> Self {
        self.audit_id = Some(audit_id.into());
        self.audit_stage = Some(stage.into());
        self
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
            write_private_file(&target, &fs::read(&canonical_source)?)?;
            Ok(target)
        }
        "text" => {
            let log_path = store.job_output_path(&record.id);
            let metadata = fs::metadata(&log_path)?;
            if metadata.len() > 8 * 1024 * 1024 {
                return Err(AppError::new("job log exceeds 8 MiB"));
            }
            let log = fs::read_to_string(log_path)?;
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
            write_private_file(&target, output.as_bytes())?;
            Ok(target)
        }
        _ => Err(AppError::invalid("export format must be xml or text")),
    }
}

fn write_private_file(target: &Path, bytes: &[u8]) -> Result<(), AppError> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".to_string());
    let temp = target.with_file_name(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, target)?;
        fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub fn read_job_stdout(store: &Store, job_id: &str, limit: usize) -> Result<String, AppError> {
    let path = store.job_stdout_path(job_id);
    if let Ok(metadata) = fs::metadata(&path) {
        if metadata.len() > 32 * 1024 * 1024 {
            return Err(AppError::new("job stdout exceeds 32 MiB"));
        }
        let text = fs::read_to_string(path)?;
        return Ok(text.chars().take(limit).collect());
    }
    let path = store.job_output_path(job_id);
    let metadata = fs::metadata(&path)
        .map_err(|error| AppError::new(format!("job output is unavailable: {error}")))?;
    if metadata.len() > 32 * 1024 * 1024 {
        return Err(AppError::new("job log exceeds 32 MiB"));
    }
    let log = fs::read_to_string(path)?;
    let mut output = String::new();
    for line in log.lines() {
        let Ok(event) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(stdout) = event.get("stdout").and_then(|value| value.as_str()) else {
            continue;
        };
        output.push_str(stdout);
        output.push('\n');
        if output.len() >= limit {
            break;
        }
    }
    Ok(output.chars().take(limit).collect())
}

pub fn read_job_tail(store: &Store, job_id: &str, tail: Option<usize>) -> Result<String, AppError> {
    let path = store.job_output_path(job_id);
    let mut file = File::open(&path)
        .map_err(|error| AppError::new(format!("job output is unavailable: {error}")))?;
    let length = file.metadata()?.len();
    let Some(tail) = tail else {
        if length > 8 * 1024 * 1024 {
            return Err(AppError::new("job output exceeds 8 MiB"));
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        return Ok(text);
    };
    if tail == 0 {
        return Ok(String::new());
    }
    let wanted = tail.clamp(1, 5_000);
    let mut window = 64 * 1024_u64;
    loop {
        let start = length.saturating_sub(window);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let slice = if start > 0 {
            match bytes.iter().position(|byte| *byte == b'\n') {
                Some(index) => &bytes[index + 1..],
                None => &[][..],
            }
        } else {
            &bytes[..]
        };
        let text = String::from_utf8_lossy(slice);
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() >= wanted || start == 0 || window >= 1024 * 1024 {
            let start_line = lines.len().saturating_sub(wanted);
            return Ok(lines[start_line..].join("\n"));
        }
        window = (window * 4).min(1024 * 1024);
    }
}

const LOG_FLUSH_BYTES: usize = 64 * 1024;
const MAX_LOG_BYTES: u64 = 32 * 1024 * 1024;

struct LogState {
    writer: BufWriter<File>,
    pending: usize,
    written: u64,
    limit: u64,
    finished: bool,
    truncated: bool,
}

struct StdoutState {
    writer: BufWriter<File>,
    pending: usize,
    written: u64,
    limit: u64,
    finished: bool,
}

pub struct JobLogSink {
    store: Store,
    record: JobRecord,
    log: Mutex<LogState>,
    stdout: Mutex<StdoutState>,
}

impl JobLogSink {
    pub fn new(store: Store, record: JobRecord) -> Result<Self, AppError> {
        Self::with_limit(store, record, MAX_LOG_BYTES)
    }

    fn with_limit(store: Store, record: JobRecord, limit: u64) -> Result<Self, AppError> {
        let file = store.open_job_log(&record.id)?;
        let stdout = store.open_job_stdout(&record.id)?;
        Ok(Self {
            store,
            record,
            log: Mutex::new(LogState {
                writer: BufWriter::new(file),
                pending: 0,
                written: 0,
                limit,
                finished: false,
                truncated: false,
            }),
            stdout: Mutex::new(StdoutState {
                writer: BufWriter::new(stdout),
                pending: 0,
                written: 0,
                limit,
                finished: false,
            }),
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
        if log.written.saturating_add(bytes.len() as u64) > log.limit {
            if !log.truncated {
                let marker = serde_json::json!({
                    "jobId": truncate_text(&event.job_id, MAX_LOG_JOB_ID_CHARS),
                    "seq": event.seq,
                    "event": "stderr",
                    "stderr": format!("[log truncated at {} MiB]", log.limit / (1024 * 1024))
                });
                let mut marker = serde_json::to_vec(&marker)?;
                marker.push(b'\n');
                log.writer.write_all(&marker)?;
                log.writer.flush()?;
                log.truncated = true;
            }
            return Ok(());
        }
        log.writer.write_all(&bytes)?;
        log.written = log.written.saturating_add(bytes.len() as u64);
        log.pending = log.pending.saturating_add(bytes.len());
        if event.event == JobEventKind::Exit {
            log.finished = true;
        }
        if log.finished || log.pending >= LOG_FLUSH_BYTES {
            log.writer.flush()?;
            log.pending = 0;
        }
        if let Some(text) = event.stdout.as_deref() {
            let mut out = self
                .stdout
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if out.written.saturating_add(text.len() as u64) <= out.limit {
                out.writer.write_all(text.as_bytes())?;
                out.writer.write_all(b"\n")?;
                out.written = out.written.saturating_add(text.len() as u64 + 1);
                out.pending = out.pending.saturating_add(text.len() + 1);
            }
            if event.event == JobEventKind::Exit {
                out.finished = true;
            }
            if out.finished || out.pending >= LOG_FLUSH_BYTES {
                out.writer.flush()?;
                out.pending = 0;
            }
        } else {
            let mut out = self
                .stdout
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if event.event == JobEventKind::Exit {
                out.finished = true;
            }
            if out.finished {
                out.writer.flush()?;
            }
        }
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
    fn job_log_sink_stops_at_its_byte_limit() {
        let directory = tempfile::tempdir().expect("temp dir");
        let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
        let job = JobRecord::new("scratch", "nmap", vec!["-sn".to_string()], None);
        store.insert_job(&job).expect("insert job");
        let sink = JobLogSink::with_limit(store.clone(), job.clone(), 256).expect("sink");
        sink.emit(event(
            &job.id,
            0,
            JobEventKind::Stdout,
            Some(&"x".repeat(200)),
            None,
        ));
        sink.emit(event(
            &job.id,
            1,
            JobEventKind::Stdout,
            Some(&"y".repeat(200)),
            None,
        ));
        let text = fs::read_to_string(store.job_output_path(&job.id)).expect("log");
        assert!(text.contains("[log truncated at 0 MiB]"));
        assert!(text.len() < 1024);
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

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nix::sys::signal::Signal;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::command::{sanitize_environment, signal_group, signal_process};
use crate::error::AppError;
use crate::tools;

pub const JOB_EVENT: &str = "job-event";

const DEFAULT_TIMEOUT_MS: u64 = 900_000;
const MAX_TIMEOUT_MS: u64 = 86_400_000;
const CANCEL_PATIENCE: Duration = Duration::from_secs(5);
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_ARGS: usize = 256;
const MAX_ARG_BYTES: usize = 4096;
const MAX_TOTAL_ARG_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_JOBS: usize = 4;
const TIMEOUT_EXIT_CODE: i32 = 124;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobSpec {
    pub tool: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

impl JobSpec {
    pub fn validate(&self) -> Result<(), AppError> {
        if tools::find_tool(&self.tool).is_none() {
            return Err(AppError::invalid(format!("unknown tool: {}", self.tool)));
        }
        if self.args.len() > MAX_ARGS {
            return Err(AppError::invalid(format!(
                "job argument count exceeds {MAX_ARGS}"
            )));
        }
        let mut total = 0usize;
        for argument in &self.args {
            if argument.contains('\0') {
                return Err(AppError::invalid(
                    "job arguments must not contain NUL bytes",
                ));
            }
            if argument.len() > MAX_ARG_BYTES {
                return Err(AppError::invalid(format!(
                    "job argument exceeds {MAX_ARG_BYTES} bytes"
                )));
            }
            total = total.saturating_add(argument.len());
        }
        if total > MAX_TOTAL_ARG_BYTES {
            return Err(AppError::invalid(format!(
                "job arguments exceed {MAX_TOTAL_ARG_BYTES} bytes"
            )));
        }
        if let Some(cwd) = &self.cwd {
            if !cwd.is_absolute() {
                return Err(AppError::invalid("job cwd must be an absolute path"));
            }
            if !cwd.is_dir() {
                return Err(AppError::invalid(format!(
                    "job cwd is not a directory: {}",
                    cwd.display()
                )));
            }
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_TIMEOUT_MS {
            return Err(AppError::invalid(format!(
                "job timeout must be between 1 and {MAX_TIMEOUT_MS} ms"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobEventKind {
    Started,
    Stdout,
    Stderr,
    Exit,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobEvent {
    pub job_id: String,
    pub seq: u64,
    pub event: JobEventKind,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub exit: Option<i32>,
}

pub trait JobEventSink: Send + Sync + 'static {
    fn emit(&self, event: JobEvent);
}

pub struct TauriJobEventSink {
    app: AppHandle,
}

impl TauriJobEventSink {
    pub fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl JobEventSink for TauriJobEventSink {
    fn emit(&self, event: JobEvent) {
        if let Err(error) = self.app.emit(JOB_EVENT, event) {
            eprintln!("failed to emit job event: {error}");
        }
    }
}

struct StreamState {
    seq: u64,
    sink: Arc<dyn JobEventSink>,
}

#[derive(Clone)]
struct JobStream {
    job_id: String,
    state: Arc<Mutex<StreamState>>,
}

impl JobStream {
    fn new(job_id: String, sink: Arc<dyn JobEventSink>) -> Self {
        Self {
            job_id,
            state: Arc::new(Mutex::new(StreamState { seq: 0, sink })),
        }
    }

    fn emit(
        &self,
        event: JobEventKind,
        stdout: Option<String>,
        stderr: Option<String>,
        exit: Option<i32>,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let event = JobEvent {
            job_id: self.job_id.clone(),
            seq: state.seq,
            event,
            stdout,
            stderr,
            exit,
        };
        state.seq += 1;
        state.sink.emit(event);
    }
}

#[derive(Clone)]
struct JobControl {
    pgid: u32,
    finished: watch::Sender<bool>,
}

pub struct JobRunner {
    jobs: Arc<Mutex<HashMap<String, JobControl>>>,
    permits: Arc<Semaphore>,
}

impl Default for JobRunner {
    fn default() -> Self {
        Self {
            jobs: Arc::new(Mutex::new(HashMap::new())),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)),
        }
    }
}

impl JobRunner {
    fn jobs(&self) -> std::sync::MutexGuard<'_, HashMap<String, JobControl>> {
        self.jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn control(&self, job_id: &str) -> Option<JobControl> {
        self.jobs().get(job_id).cloned()
    }

    fn spawn(
        &self,
        job_id: &str,
        binary: &Path,
        spec: &JobSpec,
        sink: Arc<dyn JobEventSink>,
    ) -> Result<(), AppError> {
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            AppError::new(format!(
                "at most {MAX_CONCURRENT_JOBS} jobs can run at the same time"
            ))
        })?;
        let mut command = Command::new(binary);
        command
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);
        sanitize_environment(&mut command);
        if let Some(cwd) = &spec.cwd {
            let cwd = std::fs::canonicalize(cwd).map_err(|error| {
                AppError::invalid(format!("job cwd could not be resolved: {error}"))
            })?;
            command.current_dir(cwd);
        }
        let mut child = command.spawn().map_err(|error| {
            AppError::new(format!("failed to start {}: {error}", binary.display()))
        })?;
        let pid = child
            .id()
            .ok_or_else(|| AppError::new("process id is unavailable"))?;
        let (finished, _) = watch::channel(false);
        self.jobs().insert(
            job_id.to_string(),
            JobControl {
                pgid: pid,
                finished: finished.clone(),
            },
        );
        let stream = JobStream::new(job_id.to_string(), sink);
        stream.emit(JobEventKind::Started, None, None, None);
        let stdout_task = child
            .stdout
            .take()
            .map(|stdout| tokio::spawn(stream_lines(stdout, stream.clone(), JobEventKind::Stdout)));
        let stderr_task = child
            .stderr
            .take()
            .map(|stderr| tokio::spawn(stream_lines(stderr, stream.clone(), JobEventKind::Stderr)));
        let jobs = Arc::clone(&self.jobs);
        let owned_job_id = job_id.to_string();
        let timeout_ms = spec.timeout_ms;
        tokio::spawn(async move {
            let _permit = permit;
            let waited = timeout(Duration::from_millis(timeout_ms), child.wait()).await;
            let (code, timed_out, wait_error) = match waited {
                Ok(Ok(status)) => (exit_code(status), false, None),
                Ok(Err(error)) => (1, false, Some(error.to_string())),
                Err(_) => {
                    let _ = signal_process(pid, Signal::SIGKILL);
                    let _ = signal_group(pid, Signal::SIGKILL);
                    let _ = child.wait().await;
                    (TIMEOUT_EXIT_CODE, true, None)
                }
            };
            jobs.lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&owned_job_id);
            if timed_out {
                stream.emit(
                    JobEventKind::Stderr,
                    None,
                    Some(format!("job timed out after {timeout_ms} ms")),
                    None,
                );
            }
            if let Some(error) = wait_error {
                stream.emit(
                    JobEventKind::Stderr,
                    None,
                    Some(format!("failed to wait for the process: {error}")),
                    None,
                );
            }
            finish_reader(stdout_task).await;
            finish_reader(stderr_task).await;
            stream.emit(JobEventKind::Exit, None, None, Some(code));
            finished.send_replace(true);
        });
        Ok(())
    }
}

async fn stream_lines<R>(mut reader: R, stream: JobStream, kind: JobEventKind)
where
    R: AsyncRead + Unpin,
{
    let mut line = Vec::with_capacity(1024);
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => {
                for byte in &chunk[..read] {
                    if *byte == b'\n' {
                        emit_line(&stream, kind, &mut line, &mut truncated);
                    } else if line.len() < MAX_LINE_BYTES {
                        line.push(*byte);
                    } else {
                        truncated = true;
                    }
                }
            }
            Err(error) => {
                stream.emit(
                    JobEventKind::Stderr,
                    None,
                    Some(format!("failed to read process output: {error}")),
                    None,
                );
                break;
            }
        }
    }
    if !line.is_empty() || truncated {
        emit_line(&stream, kind, &mut line, &mut truncated);
    }
}

fn emit_line(stream: &JobStream, kind: JobEventKind, line: &mut Vec<u8>, truncated: &mut bool) {
    while line.last().is_some_and(|byte| *byte == b'\r') {
        line.pop();
    }
    let text = String::from_utf8_lossy(line).into_owned();
    let text = if *truncated {
        format!("{text} [truncated]")
    } else {
        text
    };
    match kind {
        JobEventKind::Stdout => {
            stream.emit(JobEventKind::Stdout, Some(text), None, None);
        }
        JobEventKind::Stderr => {
            stream.emit(JobEventKind::Stderr, None, Some(text), None);
        }
        JobEventKind::Started | JobEventKind::Exit => {}
    }
    line.clear();
    *truncated = false;
}

async fn finish_reader(handle: Option<JoinHandle<()>>) {
    if let Some(mut handle) = handle
        && timeout(CANCEL_PATIENCE, &mut handle).await.is_err()
    {
        handle.abort();
        let _ = handle.await;
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| status.signal().map_or(1, |signal| 128 + signal))
}

async fn wait_finished(finished: &mut watch::Receiver<bool>) -> bool {
    if *finished.borrow() {
        return true;
    }
    matches!(
        timeout(CANCEL_PATIENCE, finished.changed()).await,
        Ok(Ok(())) | Ok(Err(_))
    )
}

async fn cancel_control(control: &JobControl) -> Result<(), AppError> {
    let mut finished = control.finished.subscribe();
    if *finished.borrow() {
        return Ok(());
    }
    signal_process(control.pgid, Signal::SIGINT)?;
    signal_group(control.pgid, Signal::SIGINT)?;
    if wait_finished(&mut finished).await {
        return Ok(());
    }
    signal_process(control.pgid, Signal::SIGKILL)?;
    signal_group(control.pgid, Signal::SIGKILL)?;
    if wait_finished(&mut finished).await {
        Ok(())
    } else {
        Err(AppError::new("job did not stop after SIGINT and SIGKILL"))
    }
}

fn next_job_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or_default();
    format!("{millis:x}-{}-{counter}", std::process::id())
}

#[tauri::command]
pub async fn run_job(
    app: AppHandle,
    runner: State<'_, JobRunner>,
    spec: JobSpec,
) -> Result<String, AppError> {
    spec.validate()?;
    let binary = tools::resolve_binary(&spec.tool)?;
    let job_id = next_job_id();
    let sink: Arc<dyn JobEventSink> = Arc::new(TauriJobEventSink::new(app));
    runner.spawn(&job_id, &binary, &spec, sink)?;
    Ok(job_id)
}

#[tauri::command]
pub async fn cancel_job(runner: State<'_, JobRunner>, job_id: String) -> Result<(), AppError> {
    let control = runner
        .control(&job_id)
        .ok_or_else(|| AppError::new(format!("unknown job: {job_id}")))?;
    cancel_control(&control).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingSink {
        events: Mutex<Vec<JobEvent>>,
    }

    impl RecordingSink {
        fn events(&self) -> Vec<JobEvent> {
            self.events
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        }
    }

    impl JobEventSink for RecordingSink {
        fn emit(&self, event: JobEvent) {
            self.events
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(event);
        }
    }

    async fn await_finish(runner: &JobRunner, job_id: &str) {
        let control = runner.control(job_id).expect("registered job");
        let mut finished = control.finished.subscribe();
        let already_finished = *finished.borrow();
        if !already_finished {
            timeout(Duration::from_secs(10), finished.changed())
                .await
                .expect("job finished before timeout")
                .expect("job finished signal");
        }
    }

    fn spec(tool: &str, timeout_ms: u64) -> JobSpec {
        JobSpec {
            tool: tool.to_string(),
            args: Vec::new(),
            cwd: None,
            timeout_ms,
        }
    }

    #[test]
    fn job_spec_validation_rejects_unknown_tools_bad_timeouts_and_bad_cwd() {
        let unknown = spec("not-a-tool", 1000);
        assert!(unknown.validate().is_err());

        let mut nul_argument = spec("nmap", 1000);
        nul_argument.args.push("a\0b".to_string());
        assert!(nul_argument.validate().is_err());

        let mut too_many = spec("nmap", 1000);
        too_many.args = vec!["a".to_string(); MAX_ARGS + 1];
        assert!(too_many.validate().is_err());

        let mut oversized = spec("nmap", 1000);
        oversized.args = vec!["a".repeat(MAX_ARG_BYTES + 1)];
        assert!(oversized.validate().is_err());

        let mut zero_timeout = spec("nmap", 0);
        assert!(zero_timeout.validate().is_err());
        zero_timeout.timeout_ms = MAX_TIMEOUT_MS + 1;
        assert!(zero_timeout.validate().is_err());

        let mut relative_cwd = spec("nmap", 1000);
        relative_cwd.cwd = Some(PathBuf::from("relative"));
        assert!(relative_cwd.validate().is_err());

        let mut missing_cwd = spec("nmap", 1000);
        missing_cwd.cwd = Some(PathBuf::from("/definitely/not/a/crucible/directory"));
        assert!(missing_cwd.validate().is_err());

        let directory = tempfile::tempdir().expect("temp dir");
        let mut valid = spec("nmap", 1000);
        valid.cwd = Some(directory.path().to_path_buf());
        valid.validate().expect("valid spec");
    }

    #[tokio::test]
    async fn runner_streams_argv_output_and_exit_without_a_shell() {
        let runner = JobRunner::default();
        let sink = Arc::new(RecordingSink::default());
        let binary = which::which("echo").expect("echo binary");
        let mut job = spec("echo", 10_000);
        job.args = vec!["hello; rm -rf /tmp/crucible-argument-test".to_string()];

        runner
            .spawn("job-stream", &binary, &job, sink.clone())
            .expect("spawn job");
        await_finish(&runner, "job-stream").await;

        let events = sink.events();
        assert_eq!(
            events.first().map(|event| event.event),
            Some(JobEventKind::Started)
        );
        assert!(events.iter().any(|event| {
            event.event == JobEventKind::Stdout
                && event.stdout.as_deref() == Some("hello; rm -rf /tmp/crucible-argument-test")
        }));
        let last = events.last().expect("exit event");
        assert_eq!(last.event, JobEventKind::Exit);
        assert_eq!(last.exit, Some(0));
        assert!(events.windows(2).all(|pair| pair[1].seq == pair[0].seq + 1));
        assert!(runner.control("job-stream").is_none());
    }

    #[tokio::test]
    async fn cancellation_signals_the_process_group_and_reaps_the_child() {
        let runner = JobRunner::default();
        let sink = Arc::new(RecordingSink::default());
        let binary = which::which("sleep").expect("sleep binary");
        let mut job = spec("sleep", 30_000);
        job.args = vec!["30".to_string()];

        runner
            .spawn("job-cancel", &binary, &job, sink.clone())
            .expect("spawn job");
        let control = runner.control("job-cancel").expect("job control");
        cancel_control(&control).await.expect("cancel job");

        let events = sink.events();
        let last = events.last().expect("exit event");
        assert_eq!(last.event, JobEventKind::Exit);
        assert_ne!(last.exit, Some(0));
    }

    #[tokio::test]
    async fn long_output_lines_are_capped_and_marked() {
        let runner = JobRunner::default();
        let sink = Arc::new(RecordingSink::default());
        let binary = which::which("python3").expect("python3 binary");
        let mut job = spec("python3", 10_000);
        job.args = vec![
            "-c".to_string(),
            "import sys; sys.stdout.write('x' * 200000)".to_string(),
        ];

        runner
            .spawn("job-long-line", &binary, &job, sink.clone())
            .expect("spawn job");
        await_finish(&runner, "job-long-line").await;

        let events = sink.events();
        let line = events
            .iter()
            .find(|event| event.event == JobEventKind::Stdout)
            .and_then(|event| event.stdout.as_deref())
            .expect("stdout line");
        assert!(
            line.len() <= MAX_LINE_BYTES + 16,
            "line was {} bytes",
            line.len()
        );
        assert!(line.ends_with("[truncated]"));
    }

    #[tokio::test]
    async fn runner_rejects_more_than_the_concurrency_limit() {
        let runner = JobRunner::default();
        let sink = Arc::new(RecordingSink::default());
        let binary = which::which("sleep").expect("sleep binary");
        let mut job = spec("sleep", 30_000);
        job.args = vec!["30".to_string()];

        for index in 0..MAX_CONCURRENT_JOBS {
            runner
                .spawn(&format!("job-cap-{index}"), &binary, &job, sink.clone())
                .expect("spawn within the limit");
        }
        assert!(
            runner
                .spawn("job-cap-over", &binary, &job, sink.clone())
                .is_err()
        );

        for index in 0..MAX_CONCURRENT_JOBS {
            let control = runner
                .control(&format!("job-cap-{index}"))
                .expect("job control");
            cancel_control(&control).await.expect("cancel job");
        }
    }
}

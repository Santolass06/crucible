use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::Serialize;

use crate::error::AppError;

const MAX_SESSIONS: usize = 4;
const MIN_DIMENSION: u16 = 1;
const MAX_DIMENSION: u16 = 1000;
const MAX_WRITE_BYTES: usize = 64 * 1024;
const READ_BUFFER_BYTES: usize = 8192;
const DEFAULT_SHELL: &str = "/bin/bash";
const TERM_VALUE: &str = "xterm-256color";
const READER_PATIENCE: Duration = Duration::from_secs(2);
const MAX_TRANSCRIPT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TerminalEventKind {
    Data,
    Exit,
    Error,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalEvent {
    pub session_id: String,
    pub kind: TerminalEventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub trait TerminalEventSink: Send + Sync + 'static {
    fn emit(&self, event: TerminalEvent);
}

pub fn shell_path(configured: Option<&OsStr>) -> PathBuf {
    configured
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SHELL))
}

struct ChildGuard(Option<Box<dyn Child + Send + Sync>>);

impl ChildGuard {
    fn new(child: Box<dyn Child + Send + Sync>) -> Self {
        Self(Some(child))
    }

    fn wait(mut self) -> std::io::Result<portable_pty::ExitStatus> {
        let Some(mut child) = self.0.take() else {
            return Err(std::io::Error::other("terminal child is unavailable"));
        };
        child.wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        if let Some(pid) = child
            .process_id()
            .and_then(|value| i32::try_from(value).ok())
        {
            kill_tree(pid);
        }
        let _ = child.wait();
    }
}

struct Session {
    master: Box<dyn MasterPty>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    pid: Arc<Mutex<Option<i32>>>,
    transcript: Arc<Mutex<String>>,
    reader: JoinHandle<()>,
    reader_done: mpsc::Receiver<()>,
    waiter: JoinHandle<()>,
}

pub struct TerminalManager {
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    next_id: AtomicU64,
}

impl Default for TerminalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
        }
    }

    pub fn open(
        &self,
        cols: u16,
        rows: u16,
        sink: Arc<dyn TerminalEventSink>,
    ) -> Result<String, AppError> {
        let configured = std::env::var_os("SHELL");
        let shell = shell_path(configured.as_deref());
        self.open_with_shell(&shell, cols, rows, sink)
    }

    #[doc(hidden)]
    pub fn open_with_shell(
        &self,
        shell: &Path,
        cols: u16,
        rows: u16,
        sink: Arc<dyn TerminalEventSink>,
    ) -> Result<String, AppError> {
        let shell = shell_path(Some(shell.as_os_str()));
        let mut command = CommandBuilder::new(&shell);
        command.arg("-l");
        command.env("TERM", TERM_VALUE);
        if let Some(home) = home_dir() {
            command.cwd(home);
        }
        self.open_builder(command, cols, rows, sink)
    }

    #[doc(hidden)]
    pub fn open_program(
        &self,
        program: &Path,
        args: &[String],
        cols: u16,
        rows: u16,
        sink: Arc<dyn TerminalEventSink>,
    ) -> Result<String, AppError> {
        if !program.is_absolute() {
            return Err(AppError::invalid("terminal program path must be absolute"));
        }
        for argument in args {
            if argument.chars().any(char::is_control) {
                return Err(AppError::invalid(
                    "terminal program arguments must be printable",
                ));
            }
        }
        let mut command = CommandBuilder::new(program);
        for argument in args {
            command.arg(argument);
        }
        command.env_clear();
        command.env("PATH", crate::command::TRUSTED_PATH);
        command.env("LC_ALL", "C.UTF-8");
        command.env("TERM", TERM_VALUE);
        if let Some(home) = home_dir() {
            command.env("HOME", &home);
            command.cwd(home);
        }
        self.open_builder(command, cols, rows, sink)
    }

    fn open_builder(
        &self,
        command: CommandBuilder,
        cols: u16,
        rows: u16,
        sink: Arc<dyn TerminalEventSink>,
    ) -> Result<String, AppError> {
        validate_size(cols, rows)?;
        let mut sessions = self.sessions();
        if sessions.len() >= MAX_SESSIONS {
            return Err(AppError::invalid(format!(
                "at most {MAX_SESSIONS} terminal sessions can be open"
            )));
        }

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(pty_size(cols, rows))
            .map_err(|error| AppError::new(format!("failed to open a terminal: {error}")))?;
        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|error| AppError::new(format!("failed to read the terminal: {error}")))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|error| AppError::new(format!("failed to write to the terminal: {error}")))?;

        let display = command.get_argv().first().cloned();
        let child = pair.slave.spawn_command(command).map_err(|error| {
            AppError::new(format!(
                "failed to start {}: {error}",
                display
                    .as_deref()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "program".to_string())
            ))
        })?;
        drop(pair.slave);

        let pid = child.process_id();
        let child = ChildGuard::new(child);
        let id = format!("terminal-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let pid_state = Arc::new(Mutex::new(pid.and_then(|value| i32::try_from(value).ok())));
        let transcript = Arc::new(Mutex::new(String::new()));
        let sessions_weak = Arc::downgrade(&self.sessions);

        let (reader_done_tx, reader_done_rx) = mpsc::channel();
        let reader_id = id.clone();
        let reader_sink = Arc::clone(&sink);
        let reader_transcript = Arc::clone(&transcript);
        let reader = match thread::Builder::new()
            .name(format!("crucible-terminal-reader-{id}"))
            .spawn(move || {
                reader_loop(
                    reader,
                    reader_id,
                    reader_sink,
                    reader_transcript,
                    reader_done_tx,
                )
            }) {
            Ok(handle) => handle,
            Err(error) => {
                return Err(AppError::new(format!(
                    "failed to start the terminal reader: {error}"
                )));
            }
        };

        let waiter_sink = Arc::clone(&sink);
        let waiter_id = id.clone();
        let waiter_pid = Arc::clone(&pid_state);
        let waiter = match thread::Builder::new()
            .name(format!("crucible-terminal-waiter-{id}"))
            .spawn(move || waiter_loop(child, waiter_id, waiter_sink, sessions_weak, waiter_pid))
        {
            Ok(handle) => handle,
            Err(error) => {
                return Err(AppError::new(format!(
                    "failed to start the terminal waiter: {error}"
                )));
            }
        };

        sessions.insert(
            id.clone(),
            Session {
                master: pair.master,
                writer: Arc::new(Mutex::new(writer)),
                pid: pid_state,
                transcript,
                reader,
                reader_done: reader_done_rx,
                waiter,
            },
        );
        Ok(id)
    }

    pub fn transcript(&self, session_id: &str) -> Result<String, AppError> {
        let sessions = self.sessions();
        let session = sessions
            .get(session_id)
            .ok_or_else(|| unknown_session(session_id))?;
        let transcript = session
            .transcript
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(transcript.clone())
    }

    pub fn write(&self, session_id: &str, data: &str) -> Result<(), AppError> {
        if data.len() > MAX_WRITE_BYTES {
            return Err(AppError::invalid(format!(
                "terminal input exceeds {MAX_WRITE_BYTES} bytes"
            )));
        }
        let writer = {
            let sessions = self.sessions();
            let session = sessions
                .get(session_id)
                .ok_or_else(|| unknown_session(session_id))?;
            Arc::clone(&session.writer)
        };
        let mut writer = writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        writer
            .write_all(data.as_bytes())
            .map_err(|error| AppError::new(format!("failed to write to the terminal: {error}")))?;
        writer
            .flush()
            .map_err(|error| AppError::new(format!("failed to write to the terminal: {error}")))
    }

    pub fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), AppError> {
        validate_size(cols, rows)?;
        let sessions = self.sessions();
        let session = sessions
            .get(session_id)
            .ok_or_else(|| unknown_session(session_id))?;
        session
            .master
            .resize(pty_size(cols, rows))
            .map_err(|error| AppError::new(format!("failed to resize the terminal: {error}")))
    }

    pub fn close(&self, session_id: &str) -> Result<(), AppError> {
        let session = {
            let mut sessions = self.sessions();
            sessions
                .remove(session_id)
                .ok_or_else(|| unknown_session(session_id))?
        };
        terminate_session(session);
        Ok(())
    }

    pub fn close_all(&self) {
        let sessions: Vec<Session> = {
            let mut sessions = self.sessions();
            sessions.drain().map(|(_, session)| session).collect()
        };
        for session in sessions {
            terminate_session(session);
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions().len()
    }

    fn sessions(&self) -> MutexGuard<'_, HashMap<String, Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn kill_tree(pid: i32) {
    let mut stack = vec![pid];
    let mut seen = Vec::new();
    while let Some(parent) = stack.pop() {
        let path = format!("/proc/{parent}/task/{parent}/children");
        let Ok(children) = fs::read_to_string(path) else {
            continue;
        };
        for child in children
            .split_whitespace()
            .filter_map(|value| value.parse().ok())
        {
            if !seen.contains(&child) {
                seen.push(child);
                stack.push(child);
            }
        }
    }
    for child in seen.into_iter().rev() {
        let _ = killpg(Pid::from_raw(child), Signal::SIGKILL);
        let _ = kill(Pid::from_raw(child), Signal::SIGKILL);
    }
    let _ = killpg(Pid::from_raw(pid), Signal::SIGKILL);
    let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
}

fn terminate_session(session: Session) {
    let Session {
        master,
        writer,
        pid,
        transcript: _transcript,
        reader,
        reader_done,
        waiter,
    } = session;

    let pid = pid.lock().map(|mut state| state.take()).unwrap_or(None);
    if let Some(pid) = pid {
        kill_tree(pid);
    }

    drop(writer);
    drop(master);
    let _ = waiter.join();
    match reader_done.recv_timeout(READER_PATIENCE) {
        Ok(()) | Err(RecvTimeoutError::Disconnected) => {
            let _ = reader.join();
        }
        Err(RecvTimeoutError::Timeout) => {}
    }
}

fn reader_loop(
    mut reader: Box<dyn Read + Send>,
    session_id: String,
    sink: Arc<dyn TerminalEventSink>,
    transcript: Arc<Mutex<String>>,
    done: mpsc::Sender<()>,
) {
    let mut buffer = [0u8; READ_BUFFER_BYTES];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if let Ok(mut text) = transcript.lock() {
                    text.push_str(&String::from_utf8_lossy(&buffer[..read]));
                    if text.len() > MAX_TRANSCRIPT_BYTES {
                        let mut cut = text.len() - MAX_TRANSCRIPT_BYTES;
                        while cut < text.len() && !text.is_char_boundary(cut) {
                            cut += 1;
                        }
                        text.drain(..cut);
                    }
                }
                sink.emit(TerminalEvent {
                    session_id: session_id.clone(),
                    kind: TerminalEventKind::Data,
                    data: Some(STANDARD.encode(&buffer[..read])),
                    code: None,
                    message: None,
                });
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                sink.emit(TerminalEvent {
                    session_id: session_id.clone(),
                    kind: TerminalEventKind::Error,
                    data: None,
                    code: None,
                    message: Some(format!("failed to read terminal output: {error}")),
                });
                break;
            }
        }
    }
    let _ = done.send(());
}

fn waiter_loop(
    child: ChildGuard,
    session_id: String,
    sink: Arc<dyn TerminalEventSink>,
    sessions: Weak<Mutex<HashMap<String, Session>>>,
    pid: Arc<Mutex<Option<i32>>>,
) {
    let waited = child.wait();
    if let Ok(mut state) = pid.lock() {
        *state = None;
    }
    if let Some(sessions) = sessions.upgrade()
        && let Ok(mut sessions) = sessions.lock()
    {
        sessions.remove(&session_id);
    }
    match waited {
        Ok(status) => sink.emit(TerminalEvent {
            session_id,
            kind: TerminalEventKind::Exit,
            data: None,
            code: Some(i32::try_from(status.exit_code()).unwrap_or(i32::MAX)),
            message: status.signal().map(str::to_string),
        }),
        Err(error) => sink.emit(TerminalEvent {
            session_id,
            kind: TerminalEventKind::Error,
            data: None,
            code: None,
            message: Some(format!("failed to wait for the terminal: {error}")),
        }),
    }
}

fn validate_size(cols: u16, rows: u16) -> Result<(), AppError> {
    if !(MIN_DIMENSION..=MAX_DIMENSION).contains(&cols)
        || !(MIN_DIMENSION..=MAX_DIMENSION).contains(&rows)
    {
        return Err(AppError::invalid(format!(
            "terminal dimensions must be between {MIN_DIMENSION} and {MAX_DIMENSION}"
        )));
    }
    Ok(())
}

fn pty_size(cols: u16, rows: u16) -> PtySize {
    PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn unknown_session(session_id: &str) -> AppError {
    AppError::invalid(format!("unknown terminal session: {session_id}"))
}

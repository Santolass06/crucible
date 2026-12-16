use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Serialize;
use tauri::State;

use crate::error::AppError;
use crate::msf::{MsfLabExercise, MsfLabStep, find_exercise};
use crate::storage::{
    MsfLabSessionRecord, SCRATCH_PROJECT_ID, Store, create_private_dir, now_millis,
};

const MAX_LAB_TRANSCRIPT_BYTES: usize = 256 * 1024;
const MAX_INPUT_TRANSCRIPT_BYTES: usize = 512 * 1024;
const MAX_REQUEST_BYTES: usize = 8 * 1024;
const MAX_EVENT_LINES: usize = 256;
const TARGET_READ_TIMEOUT: Duration = Duration::from_secs(2);
const TARGET_HOST: &str = "127.0.0.1";
const LAB_GUARD_MESSAGE: &str = "the MSF lab profile only accepts the managed loopback target; public addresses and host interfaces are refused";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfLabSessionView {
    pub id: String,
    pub project_id: String,
    pub exercise_id: String,
    pub run_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub status: String,
    pub transcript: String,
    pub code: Vec<MsfLabStep>,
    pub created_at: i64,
    pub updated_at: i64,
    pub reset_at: Option<i64>,
}

fn view_from_record(record: MsfLabSessionRecord) -> MsfLabSessionView {
    let code = serde_json::from_str::<Vec<MsfLabStep>>(&record.code_json).unwrap_or_default();
    MsfLabSessionView {
        id: record.id,
        project_id: record.project_id,
        exercise_id: record.exercise_id,
        run_id: record.run_id,
        target_host: record.target_host,
        target_port: record.target_port,
        status: record.status,
        transcript: record.transcript,
        code,
        created_at: record.created_at,
        updated_at: record.updated_at,
        reset_at: record.reset_at,
    }
}

#[derive(Default)]
struct TargetState {
    requests: u64,
    events: Vec<String>,
}

struct LabTarget {
    host: String,
    port: u16,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<TargetState>>,
    state_path: PathBuf,
    handle: Option<JoinHandle<()>>,
}

impl LabTarget {
    pub fn start(state_path: PathBuf) -> Result<Self, AppError> {
        if let Some(parent) = state_path.parent() {
            create_private_dir(parent)?;
        }
        let listener = TcpListener::bind((TARGET_HOST, 0))
            .map_err(|error| AppError::new(format!("failed to start the lab target: {error}")))?;
        let port = listener
            .local_addr()
            .map_err(|error| AppError::new(format!("lab target address is unavailable: {error}")))?
            .port();
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(TargetState::default()));
        let thread_stop = Arc::clone(&stop);
        let thread_state = Arc::clone(&state);
        let thread_path = state_path.clone();
        let handle = thread::Builder::new()
            .name("crucible-msf-lab-target".to_string())
            .spawn(move || {
                for stream in listener.incoming() {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = stream else {
                        break;
                    };
                    serve_connection(stream, &thread_state, &thread_path);
                }
            })
            .map_err(|error| {
                AppError::new(format!("failed to start the lab target thread: {error}"))
            })?;
        Ok(Self {
            host: TARGET_HOST.to_string(),
            port,
            stop,
            state,
            state_path,
            handle: Some(handle),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn reset_state(&self) -> Result<(), AppError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.requests = 0;
        state.events.clear();
        match fs::symlink_metadata(&self.state_path) {
            Ok(_) => fs::remove_file(&self.state_path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

impl Drop for LabTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((TARGET_HOST, self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn persist_state(path: &Path, state: &TargetState) -> Result<(), AppError> {
    let mut content = format!("requests={}\n", state.requests);
    for event in &state.events {
        content.push_str(event);
        content.push('\n');
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn serve_connection(mut stream: TcpStream, state: &Arc<Mutex<TargetState>>, state_path: &Path) {
    let _ = stream.set_read_timeout(Some(TARGET_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(TARGET_READ_TIMEOUT));
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while request.len() < MAX_REQUEST_BYTES
        && !request.windows(4).any(|window| window == b"\r\n\r\n")
    {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let room = MAX_REQUEST_BYTES.saturating_sub(request.len());
                request.extend_from_slice(&chunk[..read.min(room)]);
            }
        }
    }
    let text = String::from_utf8_lossy(&request);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let event = format!(
        "{} {}",
        method.chars().take(16).collect::<String>(),
        path.chars().take(200).collect::<String>()
    );
    let requests = {
        let mut guard = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.requests = guard.requests.saturating_add(1);
        if guard.events.len() >= MAX_EVENT_LINES {
            guard.events.remove(0);
        }
        guard.events.push(event);
        let _ = persist_state(state_path, &guard);
        guard.requests
    };
    let body = format!("Crucible disposable lab target\nrequests: {requests}\n");
    let response = format!(
        "HTTP/1.1 200 OK\r\nServer: CrucibleLab/1.0\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

pub struct MsfLabState {
    target: Mutex<Option<LabTarget>>,
}

impl Default for MsfLabState {
    fn default() -> Self {
        Self::new()
    }
}

impl MsfLabState {
    pub fn new() -> Self {
        Self {
            target: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<LabTarget>> {
        self.target
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn ensure(&self, state_path: &Path) -> Result<(String, u16), AppError> {
        let mut target = self.lock();
        if let Some(existing) = target.as_ref() {
            return Ok((existing.host().to_string(), existing.port()));
        }
        let started = LabTarget::start(state_path.to_path_buf())?;
        let address = (started.host().to_string(), started.port());
        *target = Some(started);
        Ok(address)
    }

    pub fn reset(&self, state_path: &Path) -> Result<(), AppError> {
        let target = self.lock();
        if let Some(existing) = target.as_ref() {
            existing.reset_state()?;
        } else {
            match fs::symlink_metadata(state_path) {
                Ok(_) => fs::remove_file(state_path)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

pub fn validate_lab_host(host: &str) -> Result<String, AppError> {
    if host.is_empty()
        || host.chars().count() > 253
        || host
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(AppError::invalid(LAB_GUARD_MESSAGE));
    }
    if host != TARGET_HOST {
        return Err(AppError::invalid(LAB_GUARD_MESSAGE));
    }
    Ok(TARGET_HOST.to_string())
}

pub fn validate_lab_target(
    host: &str,
    port: Option<u16>,
    active_host: &str,
    active_port: u16,
) -> Result<(String, u16), AppError> {
    let host = validate_lab_host(host)?;
    let active_host = validate_lab_host(active_host)?;
    if host != active_host {
        return Err(AppError::invalid(LAB_GUARD_MESSAGE));
    }
    let port = match port {
        Some(port) if port == active_port => port,
        Some(0) | Some(_) => {
            return Err(AppError::invalid(
                "the MSF lab profile only accepts the managed loopback target port",
            ));
        }
        None => active_port,
    };
    Ok((host, port))
}

static LAB_SESSION_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn next_lab_session_id(at: i64) -> String {
    format!(
        "msf-lab-{at:x}-{:x}",
        LAB_SESSION_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn next_run_id(at: i64) -> String {
    format!(
        "msf-run-{at:x}-{:x}",
        LAB_SESSION_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn exercise_code_json(exercise: &MsfLabExercise) -> Result<String, AppError> {
    serde_json::to_string(&exercise.steps)
        .map_err(|error| AppError::new(format!("failed to snapshot exercise steps: {error}")))
}

fn ensure_target(store: &Store, lab: &MsfLabState) -> Result<(String, u16), AppError> {
    create_private_dir(&store.msf_lab_dir())?;
    let state_path = store.msf_lab_dir().join("target-state.log");
    lab.ensure(&state_path)
}

#[tauri::command]
pub fn msf_lab_exercises() -> Result<Vec<MsfLabExercise>, AppError> {
    Ok(crate::msf::exercises()?.to_vec())
}

pub fn start_lab_session(
    store: &Store,
    lab: &MsfLabState,
    exercise_id: &str,
    project_id: Option<&str>,
    target_host: Option<&str>,
    target_port: Option<u16>,
) -> Result<MsfLabSessionView, AppError> {
    let exercise = find_exercise(exercise_id)?;
    let project_id = project_id.unwrap_or(SCRATCH_PROJECT_ID).to_string();
    store
        .get_project(&project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
    if let Some(host) = target_host {
        validate_lab_host(host)?;
    }
    if target_port == Some(0) {
        return Err(AppError::invalid(
            "the MSF lab profile only accepts the managed loopback target port",
        ));
    }
    let (active_host, active_port) = ensure_target(store, lab)?;
    let requested_host = target_host.unwrap_or(&active_host);
    let (host, port) = validate_lab_target(requested_host, target_port, &active_host, active_port)?;
    let now = now_millis();
    let record = MsfLabSessionRecord {
        id: next_lab_session_id(now),
        project_id,
        exercise_id: exercise.id.clone(),
        run_id: next_run_id(now),
        target_host: host,
        target_port: port,
        status: "active".to_string(),
        transcript: String::new(),
        code_json: exercise_code_json(exercise)?,
        created_at: now,
        updated_at: now,
        reset_at: None,
    };
    store.insert_msf_lab_session(&record)?;
    Ok(view_from_record(record))
}

#[tauri::command]
pub fn msf_lab_start(
    store: State<'_, Store>,
    lab: State<'_, MsfLabState>,
    exercise_id: String,
    project_id: Option<String>,
    target_host: Option<String>,
    target_port: Option<u16>,
) -> Result<MsfLabSessionView, AppError> {
    start_lab_session(
        store.inner(),
        lab.inner(),
        &exercise_id,
        project_id.as_deref(),
        target_host.as_deref(),
        target_port,
    )
}

pub fn list_lab_sessions(
    store: &Store,
    project_id: Option<&str>,
    limit: usize,
) -> Result<Vec<MsfLabSessionView>, AppError> {
    Ok(store
        .list_msf_lab_sessions(project_id, limit)?
        .into_iter()
        .map(view_from_record)
        .collect())
}

#[tauri::command]
pub fn msf_lab_sessions(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<MsfLabSessionView>, AppError> {
    list_lab_sessions(store.inner(), project_id.as_deref(), limit.unwrap_or(50))
}

fn bounded_transcript(existing: &str, addition: &str) -> Result<String, AppError> {
    if addition.len() > MAX_INPUT_TRANSCRIPT_BYTES || addition.contains('\0') {
        return Err(AppError::invalid(
            "lab transcript is too large or contains NUL",
        ));
    }
    let mut combined = existing.to_string();
    if !combined.is_empty() && !addition.is_empty() {
        combined.push('\n');
    }
    combined.push_str(addition);
    if combined.len() > MAX_LAB_TRANSCRIPT_BYTES {
        let mut cut = combined.len() - MAX_LAB_TRANSCRIPT_BYTES;
        while cut < combined.len() && !combined.is_char_boundary(cut) {
            cut += 1;
        }
        combined.drain(..cut);
    }
    Ok(combined)
}

pub fn save_lab_transcript(
    store: &Store,
    session_id: &str,
    transcript: &str,
) -> Result<MsfLabSessionView, AppError> {
    let mut record = store
        .get_msf_lab_session(session_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown lab session: {session_id}")))?;
    record.transcript = bounded_transcript(&record.transcript, transcript)?;
    let now = now_millis();
    record.updated_at = now.max(record.created_at);
    store.update_msf_lab_session(&record)?;
    Ok(view_from_record(record))
}

#[tauri::command]
pub fn msf_lab_save_transcript(
    store: State<'_, Store>,
    session_id: String,
    transcript: String,
) -> Result<MsfLabSessionView, AppError> {
    save_lab_transcript(store.inner(), &session_id, &transcript)
}

pub fn reset_lab_session(
    store: &Store,
    lab: &MsfLabState,
    session_id: &str,
) -> Result<MsfLabSessionView, AppError> {
    let mut record = store
        .get_msf_lab_session(session_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown lab session: {session_id}")))?;
    create_private_dir(&store.msf_lab_dir())?;
    lab.reset(&store.msf_lab_dir().join("target-state.log"))?;
    let now = now_millis();
    record.status = "reset".to_string();
    record.reset_at = Some(now);
    record.updated_at = now.max(record.created_at);
    store.update_msf_lab_session(&record)?;
    Ok(view_from_record(record))
}

#[tauri::command]
pub fn msf_lab_reset(
    store: State<'_, Store>,
    lab: State<'_, MsfLabState>,
    session_id: String,
) -> Result<MsfLabSessionView, AppError> {
    reset_lab_session(store.inner(), lab.inner(), &session_id)
}

pub fn replay_lab_session(
    store: &Store,
    lab: &MsfLabState,
    session_id: &str,
) -> Result<MsfLabSessionView, AppError> {
    let mut previous = store
        .get_msf_lab_session(session_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown lab session: {session_id}")))?;
    let exercise = find_exercise(&previous.exercise_id)?;
    let (host, port) = ensure_target(store, lab)?;
    let now = now_millis();
    previous.status = "replayed".to_string();
    previous.updated_at = now.max(previous.created_at);
    store.update_msf_lab_session(&previous)?;
    let record = MsfLabSessionRecord {
        id: next_lab_session_id(now),
        project_id: previous.project_id,
        exercise_id: exercise.id.clone(),
        run_id: next_run_id(now),
        target_host: host,
        target_port: port,
        status: "active".to_string(),
        transcript: String::new(),
        code_json: exercise_code_json(exercise)?,
        created_at: now,
        updated_at: now,
        reset_at: None,
    };
    store.insert_msf_lab_session(&record)?;
    Ok(view_from_record(record))
}

#[tauri::command]
pub fn msf_lab_replay(
    store: State<'_, Store>,
    lab: State<'_, MsfLabState>,
    session_id: String,
) -> Result<MsfLabSessionView, AppError> {
    replay_lab_session(store.inner(), lab.inner(), &session_id)
}

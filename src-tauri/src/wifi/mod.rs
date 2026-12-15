pub mod ops;
pub mod policy;

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as BlockingCommand, Stdio as BlockingStdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::sys::signal::Signal;
use serde::{Deserialize, Serialize};
use tauri::State;
use tokio::sync::Notify;

use crate::command::{capture_argv, sanitize_environment, signal_group};
use crate::error::AppError;
use crate::helper::Request;
use crate::settings::{SafetyMode, SettingsStore};
use crate::storage::{
    CrackRunRecord, HandshakeRecord, JobRecord, JobStatus, Store, WordlistRecord, now_millis,
};
use crate::tools;
use policy::{
    AdapterIdentity, AirodumpSnapshot, MAX_HANDSHAKE_BYTES, ProbeRecord, SavedAdapter, WifiAdapter,
    WifiAp, WifiConfig, WpsEvent, crack_plan, detect_hash_type, generate_wordlist, normalize_mac,
    normalize_wordlist, parse_aircrack_handshake_output, parse_aircrack_key, parse_airodump_csv,
    parse_hashcat_outfile, parse_iw_scan, sha256_hex, validate_bssid, validate_capture_prefix,
    validate_channel, validate_deauth, validate_duration, validate_handshake_name, wps_event_line,
    wps_events_from_output,
};

const HELPER_PATH: &str = "/usr/lib/crucible/crucible-helper";
const HELPER_CALL_MARGIN: Duration = Duration::from_secs(15);
const HELPER_OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;
const CAPTURE_VERIFY_TIMEOUT: Duration = Duration::from_secs(8);
const CRACK_TIMEOUT: Duration = Duration::from_secs(900);
const MAX_CRACK_OUTPUT: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HelperReply {
    ok: bool,
    #[serde(default)]
    verb: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    timed_out: Option<bool>,
    #[serde(default)]
    data: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct HelperResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub data: serde_json::Value,
}

pub trait HelperBackend: Send + Sync {
    fn installed(&self) -> bool;
    fn call(&self, request: &Request, timeout: Duration) -> Result<HelperResult, AppError>;
}

pub struct ProcessHelperBackend;

impl ProcessHelperBackend {
    fn trusted_helper(&self) -> bool {
        fs::symlink_metadata(HELPER_PATH)
            .map(|metadata| {
                metadata.is_file()
                    && metadata.uid() == 0
                    && metadata.permissions().mode() & 0o111 != 0
                    && metadata.permissions().mode() & 0o022 == 0
            })
            .unwrap_or(false)
    }

    fn candidates(&self) -> Vec<(&'static str, Vec<String>)> {
        let helper = HELPER_PATH.to_string();
        if std::env::var("CRUCIBLE_HELPER_VIA_SUDO").as_deref() == Ok("1") {
            return vec![("sudo", vec!["-n".to_string(), helper])];
        }
        vec![
            ("pkexec", vec![helper.clone()]),
            ("sudo", vec!["-n".to_string(), helper]),
        ]
    }

    fn call_once(
        &self,
        program: &str,
        prefix: &[String],
        input: &[u8],
        timeout: Duration,
    ) -> Result<HelperResult, AppError> {
        let program_path = tools::locate_binary(program)
            .ok_or_else(|| AppError::new(format!("{program} is not available")))?;
        let mut command = BlockingCommand::new(program_path);
        command
            .args(prefix)
            .stdin(BlockingStdio::piped())
            .stdout(BlockingStdio::piped())
            .stderr(BlockingStdio::piped())
            .process_group(0);
        let mut child = command
            .spawn()
            .map_err(|error| AppError::new(format!("failed to start {program}: {error}")))?;
        let pid = child.id();
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| AppError::new("helper stdin pipe is unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::new("helper stdout pipe is unavailable"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| AppError::new("helper stderr pipe is unavailable"))?;
        let input_owned = input.to_vec();
        let writer = std::thread::spawn(move || {
            let mut stdin = stdin;
            let _ = stdin.write_all(&input_owned);
            let _ = stdin.flush();
        });
        let stdout_reader =
            std::thread::spawn(move || read_capped_blocking(stdout, HELPER_OUTPUT_LIMIT));
        let stderr_reader =
            std::thread::spawn(move || read_capped_blocking(stderr, HELPER_OUTPUT_LIMIT));
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut waiter_child = child;
        let waiter = std::thread::spawn(move || {
            let status = waiter_child.wait();
            let _ = sender.send(status);
        });
        let status = match receiver.recv_timeout(timeout) {
            Ok(Ok(status)) => status,
            Ok(Err(error)) => {
                let _ = writer.join();
                let _ = waiter.join();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(AppError::new(format!("failed to wait for helper: {error}")));
            }
            Err(_) => {
                let _ = signal_group(pid, Signal::SIGINT);
                let _ = signal_group(pid, Signal::SIGKILL);
                let _ = waiter.join();
                let _ = writer.join();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(AppError::new(format!(
                    "helper {program} did not finish within {} ms",
                    timeout.as_millis()
                )));
            }
        };
        let _ = writer.join();
        let _ = waiter.join();
        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        let stdout_text = String::from_utf8_lossy(&stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&stderr).into_owned();
        let line = stdout_text
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| {
                AppError::new(format!(
                    "helper returned no response (exit {:?}): {}",
                    status.code(),
                    stderr_text.trim().chars().take(300).collect::<String>()
                ))
            })?;
        let reply: HelperReply = serde_json::from_str(line.trim()).map_err(|error| {
            AppError::new(format!(
                "helper returned an invalid response: {error}: {}",
                line.chars().take(200).collect::<String>()
            ))
        })?;
        if !reply.ok {
            return Err(AppError::new(
                reply
                    .error
                    .unwrap_or_else(|| format!("helper {} failed", reply.verb)),
            ));
        }
        Ok(HelperResult {
            stdout: reply.stdout.unwrap_or_default(),
            stderr: reply.stderr.unwrap_or_default(),
            exit_code: reply.exit_code,
            timed_out: reply.timed_out.unwrap_or(false),
            data: reply.data.unwrap_or(serde_json::Value::Null),
        })
    }
}

impl HelperBackend for ProcessHelperBackend {
    fn installed(&self) -> bool {
        self.trusted_helper()
    }

    fn call(&self, request: &Request, timeout: Duration) -> Result<HelperResult, AppError> {
        if !self.trusted_helper() {
            return Err(AppError::new(format!(
                "crucible-helper is not installed as a root-owned executable at {HELPER_PATH}"
            )));
        }
        let input = serde_json::to_vec(request)?;
        let mut errors = Vec::new();
        for (program, prefix) in self.candidates() {
            match self.call_once(program, &prefix, &input, timeout + HELPER_CALL_MARGIN) {
                Ok(result) => return Ok(result),
                Err(error) => errors.push(format!("{program}: {}", error.message)),
            }
        }
        Err(AppError::new(format!(
            "crucible-helper could not be invoked ({})",
            errors.join("; ")
        )))
    }
}

fn read_capped_blocking<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let room = limit.saturating_sub(bytes.len());
                if room > 0 {
                    bytes.extend_from_slice(&chunk[..read.min(room)]);
                }
            }
            Err(_) => break,
        }
    }
    bytes
}

#[derive(Clone)]
struct ActiveJob {
    id: u64,
    kind: String,
    cancelled: Arc<AtomicBool>,
    cancel: Arc<Notify>,
}

pub struct WifiState {
    backend: Arc<dyn HelperBackend>,
    radio: tokio::sync::Mutex<()>,
    active: Mutex<Option<ActiveJob>>,
}

impl Default for WifiState {
    fn default() -> Self {
        Self::with_backend(Arc::new(ProcessHelperBackend))
    }
}

impl WifiState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_backend(backend: Arc<dyn HelperBackend>) -> Self {
        Self {
            backend,
            radio: tokio::sync::Mutex::new(()),
            active: Mutex::new(None),
        }
    }

    fn backend(&self) -> Arc<dyn HelperBackend> {
        Arc::clone(&self.backend)
    }

    fn begin_job(&self, kind: &str) -> ActiveJob {
        static JOB_COUNTER: AtomicU64 = AtomicU64::new(0);
        let job = ActiveJob {
            id: JOB_COUNTER.fetch_add(1, Ordering::Relaxed) + 1,
            kind: kind.to_string(),
            cancelled: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(Notify::new()),
        };
        *self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(job.clone());
        job
    }

    fn finish_job(&self, job: &ActiveJob) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if active.as_ref().is_some_and(|current| current.id == job.id) {
            *active = None;
        }
    }

    fn cancel_active(&self) -> Option<String> {
        let active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let job = active.as_ref()?;
        job.cancelled.store(true, Ordering::SeqCst);
        job.cancel.notify_one();
        Some(job.kind.clone())
    }
}

fn with_state_error(error: tokio::task::JoinError) -> AppError {
    AppError::new(format!("wifi task failed: {error}"))
}

async fn call_backend(
    backend: Arc<dyn HelperBackend>,
    request: Request,
    timeout: Duration,
) -> Result<HelperResult, AppError> {
    tokio::task::spawn_blocking(move || backend.call(&request, timeout))
        .await
        .map_err(with_state_error)?
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct SessionData {
    active: bool,
    shared: bool,
    phase: String,
    adapter: Option<AdapterIdentity>,
    monitor: bool,
    monitor_available: bool,
    channel: Option<u32>,
    injection_proven: bool,
    namespace_exists: bool,
    recovered: Option<bool>,
    internal_default_intact: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiSessionView {
    pub helper_installed: bool,
    pub active: bool,
    pub shared: bool,
    pub phase: String,
    pub adapter: Option<AdapterIdentity>,
    pub monitor: bool,
    pub monitor_available: bool,
    pub channel: Option<u32>,
    pub injection_proven: bool,
    pub namespace_exists: bool,
    pub stale: bool,
    pub recovered: Option<bool>,
    pub internal_default_intact: Option<bool>,
}

impl WifiSessionView {
    fn host(helper_installed: bool) -> Self {
        Self {
            helper_installed,
            active: false,
            shared: false,
            phase: "host".to_string(),
            adapter: None,
            monitor: false,
            monitor_available: false,
            channel: None,
            injection_proven: false,
            namespace_exists: false,
            stale: false,
            recovered: None,
            internal_default_intact: None,
        }
    }

    fn from_data(helper_installed: bool, data: serde_json::Value) -> Self {
        let data: SessionData = serde_json::from_value(data).unwrap_or_default();
        let active = data.active;
        let namespace_exists = data.namespace_exists;
        Self {
            helper_installed,
            active,
            shared: data.shared,
            phase: if data.phase.is_empty() {
                "host".to_string()
            } else {
                data.phase
            },
            adapter: data.adapter,
            monitor: data.monitor,
            monitor_available: data.monitor_available,
            channel: data.channel,
            injection_proven: data.injection_proven,
            namespace_exists,
            stale: namespace_exists && !active,
            recovered: data.recovered,
            internal_default_intact: data.internal_default_intact,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiInventory {
    pub adapters: Vec<WifiAdapter>,
    pub selection: Option<SavedAdapter>,
    pub probe: Option<ProbeRecord>,
    pub helper_installed: bool,
    pub stale_netns: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiScanResult {
    pub aps: Vec<WifiAp>,
    pub scanned_at: i64,
    pub job_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiCaptureResult {
    pub handshake: HandshakeRecord,
    pub snapshot: AirodumpSnapshot,
    pub job_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiCommandResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub job_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WpsRunResult {
    pub events: Vec<WpsEvent>,
    pub event_lines: Vec<String>,
    pub status: String,
    pub detail: String,
    pub job_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrackResult {
    pub handshake: HandshakeRecord,
    pub run: CrackRunRecord,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WordlistPreview {
    pub id: String,
    pub lines: Vec<String>,
    pub truncated: bool,
}

fn wifi_config_path(store: &Store) -> PathBuf {
    store.data_dir().join("wifi.json")
}

fn load_config(store: &Store) -> Result<WifiConfig, AppError> {
    let path = wifi_config_path(store);
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(WifiConfig::default());
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(AppError::new("wifi config is too large"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(AppError::new("wifi config is too large"));
    }
    let config: WifiConfig = serde_json::from_slice(&bytes)
        .map_err(|error| AppError::new(format!("wifi config is unreadable: {error}")))?;
    if let Some(selection) = &config.adapter {
        selection.identity.validate().map_err(AppError::invalid)?;
    }
    if let Some(probe) = &config.probe {
        probe.identity.validate().map_err(AppError::invalid)?;
    }
    Ok(config)
}

fn save_config(store: &Store, config: &WifiConfig) -> Result<(), AppError> {
    let path = wifi_config_path(store);
    let directory = path
        .parent()
        .ok_or_else(|| AppError::new("wifi config has no directory"))?;
    crate::storage::create_private_dir(directory)?;
    let mut data = serde_json::to_vec_pretty(config)?;
    data.push(b'\n');
    let temporary = directory.join(format!(".wifi.json.tmp-{}", std::process::id()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&data)?;
        file.sync_all()?;
        fs::rename(&temporary, &path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(AppError::from)
}

async fn live_inventory() -> Result<Vec<WifiAdapter>, AppError> {
    tokio::task::spawn_blocking(|| ops::inventory(&ops::RealHost))
        .await
        .map_err(with_state_error)?
}

fn stale_netns_exists() -> bool {
    Path::new("/run/netns/crucible-attack").exists()
}

async fn build_inventory(
    store: &Store,
    backend: &Arc<dyn HelperBackend>,
) -> Result<WifiInventory, AppError> {
    let config = load_config(store)?;
    let adapters = live_inventory().await?;
    let installed = backend.installed();
    let stale_netns = if installed {
        match status_impl(Arc::clone(backend)).await {
            Ok(status) => status.stale,
            Err(_) => stale_netns_exists(),
        }
    } else {
        false
    };
    Ok(WifiInventory {
        adapters,
        selection: config.adapter,
        probe: config.probe,
        helper_installed: installed,
        stale_netns,
    })
}

#[tauri::command]
pub async fn wifi_inventory(
    store: State<'_, Store>,
    state: State<'_, WifiState>,
) -> Result<WifiInventory, AppError> {
    build_inventory(store.inner(), &state.backend()).await
}

async fn select_adapter_impl(
    store: &Store,
    backend: &Arc<dyn HelperBackend>,
    mac: String,
    phy: String,
    shared: bool,
    shared_ack: bool,
) -> Result<WifiInventory, AppError> {
    let normalized =
        normalize_mac(&mac).ok_or_else(|| AppError::invalid("adapter MAC is invalid"))?;
    if phy.is_empty()
        || phy
            .chars()
            .any(|value| !(value.is_ascii_alphanumeric() || matches!(value, '_' | '-')))
    {
        return Err(AppError::invalid("adapter phy is invalid"));
    }
    let adapters = live_inventory().await?;
    let adapter = adapters
        .iter()
        .find(|adapter| {
            adapter.phy == phy && (adapter.mac == normalized || adapter.permanent_mac == normalized)
        })
        .ok_or_else(|| AppError::invalid("adapter is no longer present with that fingerprint"))?;
    if shared {
        if !shared_ack {
            return Err(AppError::invalid(
                "shared adapter mode requires explicit acknowledgement that connectivity may drop",
            ));
        }
        if !adapter.eligible_shared {
            return Err(AppError::invalid(adapter.reason.clone().unwrap_or_else(
                || "adapter cannot be used in shared mode".to_string(),
            )));
        }
    } else {
        if adapter.internal || adapter.bus != "usb" {
            return Err(AppError::invalid(
                "the internal or non-USB adapter cannot be isolated; choose Shared adapter with explicit opt-in",
            ));
        }
        if !adapter.eligible_isolated {
            return Err(AppError::invalid(adapter.reason.clone().unwrap_or_else(
                || "adapter is not eligible for isolated mode".to_string(),
            )));
        }
    }
    let identity = AdapterIdentity {
        mac: if adapter.permanent_mac != "00:00:00:00:00:00" {
            adapter.permanent_mac.clone()
        } else {
            adapter.mac.clone()
        },
        phy: adapter.phy.clone(),
        usb_path: adapter.usb_path.clone(),
    };
    identity.validate().map_err(AppError::invalid)?;
    let mut config = load_config(store)?;
    let changed = config
        .adapter
        .as_ref()
        .is_none_or(|saved| saved.identity != identity || saved.shared != shared);
    config.adapter = Some(SavedAdapter {
        identity: identity.clone(),
        shared,
        saved_at: now_millis(),
    });
    if changed {
        config.probe = None;
    }
    save_config(store, &config)?;
    let installed = backend.installed();
    let stale_netns = if installed {
        match status_impl(Arc::clone(backend)).await {
            Ok(status) => status.stale,
            Err(_) => stale_netns_exists(),
        }
    } else {
        false
    };
    Ok(WifiInventory {
        adapters,
        selection: config.adapter,
        probe: config.probe,
        helper_installed: installed,
        stale_netns,
    })
}

#[tauri::command]
pub async fn wifi_select_adapter(
    store: State<'_, Store>,
    state: State<'_, WifiState>,
    mac: String,
    phy: String,
    shared: bool,
    shared_ack: bool,
) -> Result<WifiInventory, AppError> {
    select_adapter_impl(
        store.inner(),
        &state.backend(),
        mac,
        phy,
        shared,
        shared_ack,
    )
    .await
}

async fn status_impl(backend: Arc<dyn HelperBackend>) -> Result<WifiSessionView, AppError> {
    if !backend.installed() {
        return Ok(WifiSessionView::host(false));
    }
    let result = call_backend(
        backend.clone(),
        Request::NetnsState,
        Duration::from_secs(10),
    )
    .await?;
    Ok(WifiSessionView::from_data(true, result.data))
}

#[tauri::command]
pub async fn wifi_status(state: State<'_, WifiState>) -> Result<WifiSessionView, AppError> {
    status_impl(state.backend()).await
}

async fn start_impl(
    store: &Store,
    backend: Arc<dyn HelperBackend>,
    state: &WifiState,
) -> Result<WifiSessionView, AppError> {
    let config = load_config(store)?;
    let selection = config
        .adapter
        .ok_or_else(|| AppError::invalid("select a WiFi adapter before starting a session"))?;
    selection.identity.validate().map_err(AppError::invalid)?;
    let adapters = live_inventory().await?;
    let live = adapters
        .iter()
        .find(|adapter| {
            adapter.phy == selection.identity.phy
                && adapter.usb_path == selection.identity.usb_path
                && (adapter.permanent_mac == selection.identity.mac
                    || adapter.mac == selection.identity.mac)
        })
        .ok_or_else(|| {
            AppError::invalid("enrolled adapter fingerprint no longer matches a live adapter")
        })?;
    if selection.shared {
        if !live.eligible_shared {
            return Err(AppError::invalid(
                "adapter is no longer eligible for shared mode",
            ));
        }
    } else if !live.eligible_isolated {
        return Err(AppError::invalid(
            "adapter is no longer eligible for isolated mode",
        ));
    }
    let _lease = state.radio.lock().await;
    let result = call_backend(
        backend.clone(),
        Request::NetnsStart {
            adapter: selection.identity,
            shared: selection.shared,
            shared_ack: selection.shared,
        },
        Duration::from_secs(30),
    )
    .await?;
    Ok(WifiSessionView::from_data(backend.installed(), result.data))
}

#[tauri::command]
pub async fn wifi_start(
    store: State<'_, Store>,
    state: State<'_, WifiState>,
) -> Result<WifiSessionView, AppError> {
    start_impl(store.inner(), state.backend(), state.inner()).await
}

#[tauri::command]
pub async fn wifi_monitor(
    state: State<'_, WifiState>,
    channel: u32,
) -> Result<WifiSessionView, AppError> {
    let backend = state.backend();
    let _lease = state.radio.lock().await;
    let result = call_backend(
        backend.clone(),
        Request::NetnsMonitor { channel },
        Duration::from_secs(20),
    )
    .await?;
    Ok(WifiSessionView::from_data(backend.installed(), result.data))
}

#[tauri::command]
pub async fn wifi_probe(
    store: State<'_, Store>,
    state: State<'_, WifiState>,
) -> Result<WifiSessionView, AppError> {
    let backend = state.backend();
    let _lease = state.radio.lock().await;
    let result = call_backend(
        backend.clone(),
        Request::NetnsProbe,
        Duration::from_secs(25),
    )
    .await?;
    let view = WifiSessionView::from_data(backend.installed(), result.data);
    let mut config = load_config(store.inner())?;
    if let Some(selection) = &config.adapter {
        let detail: String = format!("{}\n{}", result.stdout, result.stderr)
            .trim()
            .chars()
            .filter(|character| !character.is_control() || *character == '\n')
            .take(300)
            .collect();
        config.probe = Some(ProbeRecord {
            identity: selection.identity.clone(),
            shared: selection.shared,
            monitor_proven: view.monitor,
            injection_proven: view.injection_proven,
            detail: if detail.is_empty() {
                "probe finished".to_string()
            } else {
                detail
            },
            checked_at: now_millis(),
        });
        save_config(store.inner(), &config)?;
    }
    Ok(view)
}

#[allow(clippy::too_many_arguments)]
async fn record_wifi_job(
    store: &Store,
    project_id: &str,
    stage: &str,
    args: Vec<String>,
    status: JobStatus,
    stdout: &str,
    started_at: i64,
    finished_at: i64,
) -> Result<String, AppError> {
    store
        .get_project(project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
    let job_id = new_id("job");
    let mut full_args = vec![stage.to_string()];
    full_args.extend(args);
    let mut job = JobRecord::with_id(job_id.clone(), project_id, "crucible-wifi", full_args, None);
    job.status = status;
    job.exit_code = (status == JobStatus::Exited).then_some(0);
    job.started_at = started_at;
    job.finished_at = Some(finished_at.max(started_at));
    store.insert_job(&job)?;
    if let Ok(mut log) = store.open_job_log(&job_id) {
        let event = serde_json::json!({
            "jobId": job_id,
            "seq": 1,
            "event": "stdout",
            "stdout": stdout,
        });
        let mut line = serde_json::to_vec(&event)?;
        line.push(b'\n');
        let _ = log.write_all(&line);
        let _ = log.flush();
        let exit = serde_json::json!({
            "jobId": job_id,
            "seq": 2,
            "event": "exit",
            "exit": job.exit_code,
        });
        let mut line = serde_json::to_vec(&exit)?;
        line.push(b'\n');
        let _ = log.write_all(&line);
        let _ = log.flush();
    }
    if let Ok(mut raw) = store.open_job_stdout(&job_id) {
        let _ = raw.write_all(stdout.as_bytes());
        let _ = raw.flush();
    }
    Ok(job_id)
}

fn new_id(prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{:x}-{:x}", now_millis(), counter)
}

fn resolve_project(store: &Store, requested: Option<String>) -> Result<String, AppError> {
    if let Some(project_id) = requested {
        store
            .get_project(&project_id)?
            .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
        return Ok(project_id);
    }
    Ok(crate::storage::SCRATCH_PROJECT_ID.to_string())
}

#[tauri::command]
pub async fn wifi_scan(
    store: State<'_, Store>,
    state: State<'_, WifiState>,
    project_id: Option<String>,
) -> Result<WifiScanResult, AppError> {
    let stage = "scan";
    let started_at = now_millis();
    let project = resolve_project(store.inner(), project_id)?;
    let backend = state.backend();
    let _lease = state.radio.lock().await;
    let result = call_backend(backend, Request::NetnsScan, Duration::from_secs(30)).await;
    let finished_at = now_millis();
    match result {
        Ok(result) => {
            let aps = parse_iw_scan(&result.stdout);
            let summary = format!(
                "wifi scan\naccess points: {}\n{}",
                aps.len(),
                aps.iter()
                    .take(50)
                    .map(|ap| format!(
                        "{} ch {} {} {} dBm",
                        ap.bssid, ap.channel, ap.security, ap.signal_dbm
                    ))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            let job_id = record_wifi_job(
                store.inner(),
                &project,
                stage,
                vec!["scan".to_string()],
                JobStatus::Exited,
                &summary,
                started_at,
                finished_at,
            )
            .await?;
            Ok(WifiScanResult {
                aps,
                scanned_at: finished_at,
                job_id,
            })
        }
        Err(error) => {
            let _ = record_wifi_job(
                store.inner(),
                &project,
                stage,
                vec!["scan".to_string()],
                JobStatus::Failed,
                &error.message,
                started_at,
                finished_at,
            )
            .await;
            Err(error)
        }
    }
}

async fn verify_handshake_file(path: &str, bssid: Option<&str>) -> policy::HandshakeVerification {
    let binary = match tools::resolve_binary("aircrack-ng") {
        Ok(binary) => binary,
        Err(error) => {
            return policy::HandshakeVerification {
                verified: false,
                detail: format!("aircrack-ng unavailable: {}", error.message),
            };
        }
    };
    static VERIFY_COUNTER: AtomicU64 = AtomicU64::new(0);
    let source = Path::new(path);
    let directory = source.parent().unwrap_or_else(|| Path::new("/tmp"));
    let prefix = directory.join(format!(
        ".crucible-verify-{}-{}",
        std::process::id(),
        VERIFY_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let prefix_text = prefix.display().to_string();
    let mut args: Vec<String> = vec!["-j".to_string(), prefix_text.clone()];
    if let Some(bssid) = bssid {
        args.push("-b".to_string());
        args.push(bssid.to_string());
    }
    args.push(path.to_string());
    let outcome = capture_argv(&binary, &args, CAPTURE_VERIFY_TIMEOUT, MAX_CRACK_OUTPUT).await;
    let hccapx = format!("{prefix_text}.hccapx");
    let hccap = format!("{prefix_text}.hccap");
    let written = fs::metadata(&hccapx)
        .map(|metadata| metadata.len() > 0)
        .unwrap_or(false);
    let written = written
        || fs::metadata(&hccap)
            .map(|metadata| metadata.len() > 0)
            .unwrap_or(false);
    let detail = match &outcome {
        Ok(captured) => {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&captured.stdout),
                String::from_utf8_lossy(&captured.stderr)
            );
            let lower = combined.to_ascii_lowercase();
            if written || lower.contains("successfully written") {
                policy::HandshakeVerification {
                    verified: true,
                    detail: "1 handshake".to_string(),
                }
            } else if lower.contains("no valid wpa handshakes") || lower.contains("0 handshake") {
                policy::HandshakeVerification {
                    verified: false,
                    detail: "no WPA handshake found".to_string(),
                }
            } else {
                let parsed = parse_aircrack_handshake_output(&combined);
                if parsed.verified {
                    parsed
                } else {
                    policy::HandshakeVerification {
                        verified: false,
                        detail: "no handshake evidence".to_string(),
                    }
                }
            }
        }
        Err(error) => policy::HandshakeVerification {
            verified: false,
            detail: format!(
                "verification failed: {}",
                error.message.chars().take(200).collect::<String>()
            ),
        },
    };
    let _ = fs::remove_file(&hccapx);
    let _ = fs::remove_file(&hccap);
    detail
}

fn find_capture_files(directory: &Path, id: &str) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut cap = None;
    let mut csv = None;
    if let Ok(entries) = fs::read_dir(directory) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with(&format!("{id}-")) && !name.starts_with(&format!("{id}.")) {
                continue;
            }
            let path = entry.path();
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".cap") || lower.ends_with(".pcap") || lower.ends_with(".pcapng") {
                cap = Some(path);
            } else if lower.ends_with(".csv") {
                csv = Some(path);
            }
        }
    }
    (cap, csv)
}

fn clean_capture_files(directory: &Path, id: &str) {
    if let Ok(entries) = fs::read_dir(directory) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!("{id}-")) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn capture_impl(
    store: &Store,
    backend: Arc<dyn HelperBackend>,
    state: &WifiState,
    project_id: Option<String>,
    channel: u32,
    bssid: Option<String>,
    duration_ms: u64,
) -> Result<WifiCaptureResult, AppError> {
    validate_channel(channel).map_err(AppError::invalid)?;
    validate_duration(duration_ms).map_err(AppError::invalid)?;
    let bssid = bssid
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|value| validate_bssid(&value).map_err(AppError::invalid))
        .transpose()?;
    let project = resolve_project(store, project_id)?;
    let started_at = now_millis();
    let handshakes_dir = store.handshakes_dir();
    crate::storage::create_private_dir(&handshakes_dir)?;
    let id = new_id("hs");
    let prefix = handshakes_dir.join(&id);
    validate_capture_prefix(&prefix.display().to_string()).map_err(AppError::invalid)?;
    let _lease = state.radio.lock().await;
    let monitored = call_backend(
        backend.clone(),
        Request::NetnsMonitor { channel },
        Duration::from_secs(20),
    )
    .await;
    monitored?;
    let job = state.begin_job("capture");
    let capture_result = call_backend(
        backend,
        Request::NetnsCapture {
            prefix: prefix.display().to_string(),
            bssid: bssid.clone(),
            duration_ms,
        },
        Duration::from_millis(duration_ms) + HELPER_CALL_MARGIN,
    )
    .await;
    state.finish_job(&job);
    let cancelled = job.cancelled.load(Ordering::SeqCst);
    let finished_at = now_millis();
    if cancelled {
        clean_capture_files(&handshakes_dir, &id);
        return Err(AppError::new("capture was stopped"));
    }
    match capture_result {
        Ok(_) => {}
        Err(error) => {
            clean_capture_files(&handshakes_dir, &id);
            let _ = record_wifi_job(
                store,
                &project,
                "capture",
                vec!["capture".to_string(), format!("channel={channel}")],
                JobStatus::Failed,
                &error.message,
                started_at,
                finished_at,
            )
            .await;
            return Err(error);
        }
    }
    let (cap_path, csv_path) = find_capture_files(&handshakes_dir, &id);
    let Some(cap_path) = cap_path else {
        clean_capture_files(&handshakes_dir, &id);
        return Err(AppError::new("capture finished without a PCAP file"));
    };
    let cap_metadata = fs::metadata(&cap_path)?;
    if cap_metadata.len() > MAX_IMPORT_BYTES {
        clean_capture_files(&handshakes_dir, &id);
        return Err(AppError::new("capture exceeds the 64 MiB handshake cap"));
    }
    fs::set_permissions(&cap_path, fs::Permissions::from_mode(0o600))?;
    if let Some(csv_path) = &csv_path {
        let _ = fs::set_permissions(csv_path, fs::Permissions::from_mode(0o600));
    }
    let snapshot = csv_path
        .as_ref()
        .and_then(|path| fs::read_to_string(path).ok())
        .map(|content| parse_airodump_csv(&content))
        .unwrap_or(AirodumpSnapshot {
            aps: Vec::new(),
            clients: Vec::new(),
        });
    let cap_bytes = fs::read(&cap_path)?;
    let hash_type = detect_hash_type(
        &cap_path.display().to_string(),
        &cap_bytes[..cap_bytes.len().min(16)],
    );
    let effective_bssid = bssid
        .clone()
        .or_else(|| snapshot.aps.first().map(|ap| ap.bssid.clone()));
    let ssid = effective_bssid.as_ref().and_then(|bssid| {
        snapshot
            .aps
            .iter()
            .find(|ap| &ap.bssid == bssid)
            .map(|ap| ap.ssid.clone())
    });
    let verification =
        verify_handshake_file(&cap_path.display().to_string(), effective_bssid.as_deref()).await;
    let status = if verification.verified {
        "verified"
    } else {
        "no-handshake"
    };
    let name = match &ssid {
        Some(ssid) if !ssid.trim().is_empty() => format!("{} capture", ssid.trim()),
        _ => format!("Capture {}", id),
    };
    let name: String = name.chars().take(120).collect();
    let record = HandshakeRecord {
        id: id.clone(),
        project_id: project.clone(),
        name,
        bssid: effective_bssid,
        ssid,
        channel: Some(u8::try_from(channel).unwrap_or(255)),
        kind: path_extension_kind(&cap_path),
        hash_type,
        source: "capture".to_string(),
        path: cap_path.display().to_string(),
        sha256: sha256_hex(&cap_bytes),
        size_bytes: cap_metadata.len(),
        status: status.to_string(),
        verify_detail: verification.detail,
        cracked: false,
        passphrase: None,
        crack_status: "idle".to_string(),
        crack_tool: None,
        crack_message: None,
        created_at: finished_at,
        updated_at: finished_at,
        cracked_at: None,
    };
    store.insert_handshake(&record)?;
    let summary = format!(
        "wifi capture\nhandshake: {}\nstatus: {}\naps: {}\nclients: {}\nbytes: {}\n",
        record.id,
        record.status,
        snapshot.aps.len(),
        snapshot.clients.len(),
        record.size_bytes
    );
    let job_id = record_wifi_job(
        store,
        &project,
        "capture",
        vec![
            "capture".to_string(),
            format!("channel={channel}"),
            format!("duration_ms={duration_ms}"),
        ],
        JobStatus::Exited,
        &summary,
        started_at,
        finished_at,
    )
    .await?;
    Ok(WifiCaptureResult {
        handshake: record,
        snapshot,
        job_id,
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn wifi_capture(
    store: State<'_, Store>,
    state: State<'_, WifiState>,
    project_id: Option<String>,
    channel: u32,
    bssid: Option<String>,
    duration_ms: u64,
) -> Result<WifiCaptureResult, AppError> {
    capture_impl(
        store.inner(),
        state.backend(),
        state.inner(),
        project_id,
        channel,
        bssid,
        duration_ms,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn deauth_impl(
    store: &Store,
    settings: &SettingsStore,
    backend: Arc<dyn HelperBackend>,
    state: &WifiState,
    project_id: Option<String>,
    bssid: String,
    client: Option<String>,
    count: u32,
    broadcast: bool,
    channel: u32,
) -> Result<WifiCommandResult, AppError> {
    let mode = settings.get()?.safety_mode;
    if mode != SafetyMode::Destructive {
        return Err(AppError::invalid(
            "deauth requires the global Safety Mode to be Destructive",
        ));
    }
    let (bssid, client) =
        validate_deauth(&bssid, client.as_deref(), count, broadcast).map_err(AppError::invalid)?;
    validate_channel(channel).map_err(AppError::invalid)?;
    let project = resolve_project(store, project_id)?;
    let started_at = now_millis();
    let _lease = state.radio.lock().await;
    call_backend(
        backend.clone(),
        Request::NetnsMonitor { channel },
        Duration::from_secs(20),
    )
    .await?;
    let result = call_backend(
        backend,
        Request::NetnsDeauth {
            bssid: bssid.clone(),
            client: client.clone(),
            count,
            broadcast,
            channel,
        },
        Duration::from_secs(35),
    )
    .await;
    let finished_at = now_millis();
    match result {
        Ok(result) => {
            let summary = format!(
                "wifi deauth\nbssid: {bssid}\nclient: {}\nbroadcast: {broadcast}\ncount: {count}\nchannel: {channel}\n",
                client.as_deref().unwrap_or("broadcast")
            );
            let job_id = record_wifi_job(
                store,
                &project,
                "deauth",
                vec![
                    "deauth".to_string(),
                    bssid.clone(),
                    format!("count={count}"),
                    format!("channel={channel}"),
                ],
                JobStatus::Exited,
                &summary,
                started_at,
                finished_at,
            )
            .await?;
            Ok(WifiCommandResult {
                stdout: result.stdout,
                stderr: result.stderr,
                exit_code: result.exit_code,
                job_id: Some(job_id),
            })
        }
        Err(error) => {
            let _ = record_wifi_job(
                store,
                &project,
                "deauth",
                vec!["deauth".to_string(), bssid],
                JobStatus::Failed,
                &error.message,
                started_at,
                finished_at,
            )
            .await;
            Err(error)
        }
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn wifi_deauth(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    state: State<'_, WifiState>,
    project_id: Option<String>,
    bssid: String,
    client: Option<String>,
    count: u32,
    broadcast: bool,
    channel: u32,
) -> Result<WifiCommandResult, AppError> {
    deauth_impl(
        store.inner(),
        settings.inner(),
        state.backend(),
        state.inner(),
        project_id,
        bssid,
        client,
        count,
        broadcast,
        channel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn wps_impl(
    store: &Store,
    settings: &SettingsStore,
    backend: Arc<dyn HelperBackend>,
    state: &WifiState,
    project_id: Option<String>,
    bssid: String,
    channel: u32,
    duration_ms: u64,
) -> Result<WpsRunResult, AppError> {
    let mode = settings.get()?.safety_mode;
    if mode != SafetyMode::Destructive {
        return Err(AppError::invalid(
            "WPS requires the global Safety Mode to be Destructive",
        ));
    }
    let bssid = validate_bssid(&bssid).map_err(AppError::invalid)?;
    validate_channel(channel).map_err(AppError::invalid)?;
    validate_duration(duration_ms).map_err(AppError::invalid)?;
    let project = resolve_project(store, project_id)?;
    let started_at = now_millis();
    let _lease = state.radio.lock().await;
    call_backend(
        backend.clone(),
        Request::NetnsMonitor { channel },
        Duration::from_secs(20),
    )
    .await?;
    let result = call_backend(
        backend,
        Request::NetnsWps {
            bssid: bssid.clone(),
            channel,
            duration_ms,
        },
        Duration::from_millis(duration_ms) + HELPER_CALL_MARGIN,
    )
    .await;
    let finished_at = now_millis();
    match result {
        Ok(result) => {
            let combined = format!("{}\n{}", result.stdout, result.stderr);
            let (events, status, detail) = wps_events_from_output(&bssid, &combined);
            let event_lines: Vec<String> = events.iter().map(wps_event_line).collect();
            let summary = format!(
                "wifi wps\nbssid: {bssid}\nchannel: {channel}\nstatus: {status}\ndetail: {detail}\n{}\n",
                event_lines.join("\n")
            );
            let job_id = record_wifi_job(
                store,
                &project,
                "wps",
                vec![
                    "wps".to_string(),
                    bssid,
                    format!("channel={channel}"),
                    format!("duration_ms={duration_ms}"),
                ],
                JobStatus::Exited,
                &summary,
                started_at,
                finished_at,
            )
            .await?;
            Ok(WpsRunResult {
                events,
                event_lines,
                status,
                detail,
                job_id,
            })
        }
        Err(error) => {
            let _ = record_wifi_job(
                store,
                &project,
                "wps",
                vec!["wps".to_string(), bssid],
                JobStatus::Failed,
                &error.message,
                started_at,
                finished_at,
            )
            .await;
            Err(error)
        }
    }
}

#[tauri::command]
pub async fn wifi_wps(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    state: State<'_, WifiState>,
    project_id: Option<String>,
    bssid: String,
    channel: u32,
    duration_ms: u64,
) -> Result<WpsRunResult, AppError> {
    wps_impl(
        store.inner(),
        settings.inner(),
        state.backend(),
        state.inner(),
        project_id,
        bssid,
        channel,
        duration_ms,
    )
    .await
}

#[tauri::command]
pub async fn wifi_mac(
    state: State<'_, WifiState>,
    mac: String,
) -> Result<WifiSessionView, AppError> {
    let backend = state.backend();
    let _lease = state.radio.lock().await;
    let result = call_backend(
        backend.clone(),
        Request::NetnsMac { mac },
        Duration::from_secs(20),
    )
    .await?;
    Ok(WifiSessionView::from_data(backend.installed(), result.data))
}

#[tauri::command]
pub async fn wifi_stop(state: State<'_, WifiState>) -> Result<WifiSessionView, AppError> {
    let _ = state.cancel_active();
    let backend = state.backend();
    let result = call_backend(backend.clone(), Request::NetnsStop, Duration::from_secs(25)).await?;
    Ok(WifiSessionView::from_data(backend.installed(), result.data))
}

pub async fn stop_for_safety_drop(state: &WifiState) {
    let _ = state.cancel_active();
    let backend = state.backend();
    if !backend.installed() {
        return;
    }
    let _ = call_backend(backend, Request::NetnsStop, Duration::from_secs(25)).await;
}

#[tauri::command]
pub async fn wifi_recover(state: State<'_, WifiState>) -> Result<WifiSessionView, AppError> {
    let _ = state.cancel_active();
    let backend = state.backend();
    let result = call_backend(
        backend.clone(),
        Request::NetnsRecover,
        Duration::from_secs(25),
    )
    .await?;
    Ok(WifiSessionView::from_data(backend.installed(), result.data))
}

fn validate_absolute_path(label: &str, path: &str) -> Result<PathBuf, AppError> {
    if path.is_empty()
        || path.len() > 4096
        || !path.starts_with('/')
        || path
            .chars()
            .any(|character| character.is_control() || character == '\0')
    {
        return Err(AppError::invalid(format!(
            "{label} must be an absolute printable path"
        )));
    }
    Ok(PathBuf::from(path))
}

fn path_extension_kind(path: &Path) -> String {
    match path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
        .as_deref()
    {
        Some("cap") => "pcap".to_string(),
        Some("pcap") => "pcap".to_string(),
        Some("pcapng") => "pcapng".to_string(),
        Some("hccapx") => "hccapx".to_string(),
        Some("22000") | Some("hc22000") => "hc22000".to_string(),
        Some("ivs") => "ivs".to_string(),
        _ => "hash".to_string(),
    }
}

fn safe_extension(path: &Path, hash_type: &str) -> String {
    match path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
        .as_deref()
    {
        Some("cap") => "cap".to_string(),
        Some("pcap") => "pcap".to_string(),
        Some("pcapng") => "pcapng".to_string(),
        Some("hccapx") => "hccapx".to_string(),
        Some("22000") => "22000".to_string(),
        Some("hc22000") => "hc22000".to_string(),
        Some("ivs") => "ivs".to_string(),
        _ if hash_type == "wpa-pmkid" => "22000".to_string(),
        _ => "bin".to_string(),
    }
}

fn file_sha256(path: &Path) -> Result<(Vec<u8>, String, u64), AppError> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(AppError::invalid("handshake source must be a regular file"));
    }
    if metadata.len() == 0 || metadata.len() > MAX_HANDSHAKE_BYTES {
        return Err(AppError::invalid(
            "handshake file is empty or exceeds 64 MiB",
        ));
    }
    let bytes = fs::read(path)?;
    let digest = sha256_hex(&bytes);
    Ok((bytes, digest, metadata.len()))
}

async fn import_handshake_impl(
    store: &Store,
    project_id: Option<String>,
    path: String,
    bssid: Option<String>,
    ssid: Option<String>,
) -> Result<HandshakeRecord, AppError> {
    let source = validate_absolute_path("handshake path", &path)?;
    let project = resolve_project(store, project_id)?;
    let (bytes, digest, size) = file_sha256(&source)?;
    let hash_type = detect_hash_type(&source.display().to_string(), &bytes[..bytes.len().min(16)]);
    if hash_type == "unknown" {
        return Err(AppError::invalid(
            "unsupported handshake file; use cap, pcap, pcapng, hccapx, hc22000 or WPA* hash",
        ));
    }
    let bssid = bssid
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|value| validate_bssid(&value).map_err(AppError::invalid))
        .transpose()?;
    let ssid = ssid
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if ssid
        .as_ref()
        .is_some_and(|value| value.chars().count() > 128 || value.chars().any(char::is_control))
    {
        return Err(AppError::invalid("SSID is invalid"));
    }
    let id = new_id("hs");
    let directory = store.handshakes_dir();
    crate::storage::create_private_dir(&directory)?;
    let extension = safe_extension(&source, &hash_type);
    let target = directory.join(format!("{id}.{extension}"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&target)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    let verification = if hash_type == "wpa-handshake" {
        verify_handshake_file(&target.display().to_string(), bssid.as_deref()).await
    } else {
        policy::HandshakeVerification {
            verified: true,
            detail: "hash file ready for offline cracking".to_string(),
        }
    };
    let status = if verification.verified {
        "verified"
    } else if hash_type == "wpa-handshake" {
        "no-handshake"
    } else {
        "unverified"
    };
    let now = now_millis();
    let stem = source
        .file_stem()
        .and_then(|value| value.to_str())
        .map(|value| value.chars().take(100).collect::<String>())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("Handshake {id}"));
    let name: String = stem.chars().take(120).collect();
    validate_handshake_name(&name).map_err(AppError::invalid)?;
    let record = HandshakeRecord {
        id,
        project_id: project,
        name,
        bssid,
        ssid,
        channel: None,
        kind: path_extension_kind(&target),
        hash_type,
        source: "import".to_string(),
        path: target.display().to_string(),
        sha256: digest,
        size_bytes: size,
        status: status.to_string(),
        verify_detail: verification.detail,
        cracked: false,
        passphrase: None,
        crack_status: "idle".to_string(),
        crack_tool: None,
        crack_message: None,
        created_at: now,
        updated_at: now,
        cracked_at: None,
    };
    store.insert_handshake(&record)?;
    Ok(record)
}

#[tauri::command]
pub async fn handshake_import(
    store: State<'_, Store>,
    project_id: Option<String>,
    path: String,
    bssid: Option<String>,
    ssid: Option<String>,
) -> Result<HandshakeRecord, AppError> {
    import_handshake_impl(store.inner(), project_id, path, bssid, ssid).await
}

#[tauri::command]
pub fn handshake_list(
    store: State<'_, Store>,
    project_id: Option<String>,
) -> Result<Vec<HandshakeRecord>, AppError> {
    if let Some(project_id) = &project_id {
        store
            .get_project(project_id)?
            .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
    }
    store.list_handshakes(project_id.as_deref())
}

#[tauri::command]
pub async fn handshake_verify(
    store: State<'_, Store>,
    handshake_id: String,
) -> Result<HandshakeRecord, AppError> {
    let mut record = store
        .get_handshake(&handshake_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown handshake: {handshake_id}")))?;
    if record.hash_type != "wpa-handshake" {
        record.status = "verified".to_string();
        record.verify_detail = "hash file ready for offline cracking".to_string();
    } else {
        let verification = verify_handshake_file(&record.path, record.bssid.as_deref()).await;
        record.status = if verification.verified {
            "verified".to_string()
        } else {
            "no-handshake".to_string()
        };
        record.verify_detail = verification.detail;
    }
    record.updated_at = now_millis().max(record.created_at);
    store.update_handshake(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn handshake_rename(
    store: State<'_, Store>,
    handshake_id: String,
    name: String,
) -> Result<HandshakeRecord, AppError> {
    let trimmed = name.trim();
    validate_handshake_name(trimmed).map_err(AppError::invalid)?;
    let mut record = store
        .get_handshake(&handshake_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown handshake: {handshake_id}")))?;
    record.name = trimmed.to_string();
    record.updated_at = now_millis().max(record.created_at);
    store.update_handshake(&record)?;
    Ok(record)
}

fn export_handshake_impl(
    store: &Store,
    handshake_id: &str,
    destination: String,
) -> Result<String, AppError> {
    let record = store
        .get_handshake(handshake_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown handshake: {handshake_id}")))?;
    let destination = validate_absolute_path("export destination", &destination)?;
    let parent = destination
        .parent()
        .ok_or_else(|| AppError::invalid("export destination needs a parent directory"))?;
    if !parent.is_dir() {
        return Err(AppError::invalid(
            "export destination directory does not exist",
        ));
    }
    let source = fs::read(&record.path)
        .map_err(|error| AppError::new(format!("handshake file is unavailable: {error}")))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&destination).map_err(|error| {
        AppError::new(format!("export destination could not be created: {error}"))
    })?;
    file.write_all(&source)?;
    file.sync_all()?;
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))?;
    Ok(destination.display().to_string())
}

#[tauri::command]
pub fn handshake_export(
    store: State<'_, Store>,
    handshake_id: String,
    destination: String,
) -> Result<String, AppError> {
    export_handshake_impl(store.inner(), &handshake_id, destination)
}

fn delete_handshake_impl(store: &Store, handshake_id: &str) -> Result<(), AppError> {
    let record = store
        .delete_handshake(handshake_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown handshake: {handshake_id}")))?;
    let directory = store.handshakes_dir();
    let path = PathBuf::from(&record.path);
    if let (Ok(canonical_dir), Ok(canonical_file)) =
        (fs::canonicalize(&directory), fs::canonicalize(&path))
        && canonical_file.starts_with(&canonical_dir)
    {
        let _ = fs::remove_file(canonical_file);
    }
    Ok(())
}

#[tauri::command]
pub fn handshake_delete(store: State<'_, Store>, handshake_id: String) -> Result<(), AppError> {
    delete_handshake_impl(store.inner(), &handshake_id)
}

#[tauri::command]
pub fn wordlist_list(store: State<'_, Store>) -> Result<Vec<WordlistRecord>, AppError> {
    store.list_wordlists()
}

fn write_wordlist_file(store: &Store, id: &str, content: &str) -> Result<(PathBuf, u64), AppError> {
    let directory = store.wordlists_dir();
    crate::storage::create_private_dir(&directory)?;
    let target = directory.join(format!("{id}.txt"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&target)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    Ok((target, content.len() as u64))
}

fn validate_wordlist_name(name: &str) -> Result<String, AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 120 || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::invalid(
            "wordlist name must be 1 to 120 printable characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn wordlist_import_impl(
    store: &Store,
    path: String,
    name: String,
) -> Result<WordlistRecord, AppError> {
    let source = validate_absolute_path("wordlist path", &path)?;
    let name = validate_wordlist_name(&name)?;
    let metadata = fs::metadata(&source)
        .map_err(|error| AppError::new(format!("wordlist is unavailable: {error}")))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > policy::MAX_WORDLIST_BYTES {
        return Err(AppError::invalid("wordlist must be a file up to 64 MiB"));
    }
    let bytes = fs::read(&source)?;
    let (normalized, line_count, digest) = normalize_wordlist(&bytes).map_err(AppError::invalid)?;
    let id = new_id("wl");
    let (target, size_bytes) = write_wordlist_file(store, &id, &normalized)?;
    let record = WordlistRecord {
        id,
        name,
        path: target.display().to_string(),
        source: "import".to_string(),
        sha256: digest,
        size_bytes,
        line_count,
        created_at: now_millis(),
    };
    store.insert_wordlist(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn wordlist_import(
    store: State<'_, Store>,
    path: String,
    name: String,
) -> Result<WordlistRecord, AppError> {
    wordlist_import_impl(store.inner(), path, name)
}

fn wordlist_generate_impl(
    store: &Store,
    name: String,
    seeds: Vec<String>,
    digits: bool,
) -> Result<WordlistRecord, AppError> {
    let name = validate_wordlist_name(&name)?;
    let (content, line_count, digest) =
        generate_wordlist(&seeds, digits).map_err(AppError::invalid)?;
    let id = new_id("wl");
    let (target, size_bytes) = write_wordlist_file(store, &id, &content)?;
    let record = WordlistRecord {
        id,
        name,
        path: target.display().to_string(),
        source: "generated".to_string(),
        sha256: digest,
        size_bytes,
        line_count,
        created_at: now_millis(),
    };
    store.insert_wordlist(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn wordlist_generate(
    store: State<'_, Store>,
    name: String,
    seeds: Vec<String>,
    digits: bool,
) -> Result<WordlistRecord, AppError> {
    wordlist_generate_impl(store.inner(), name, seeds, digits)
}

fn wordlist_preview_impl(
    store: &Store,
    wordlist_id: String,
    limit: Option<usize>,
) -> Result<WordlistPreview, AppError> {
    let record = store
        .get_wordlist(&wordlist_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown wordlist: {wordlist_id}")))?;
    let limit = limit.unwrap_or(50).clamp(1, 200);
    let mut file = fs::File::open(&record.path)?;
    let mut buffer = vec![0u8; 64 * 1024];
    let read = file.read(&mut buffer)?;
    buffer.truncate(read);
    let text = String::from_utf8_lossy(&buffer);
    let mut lines = Vec::new();
    let mut truncated = false;
    for line in text.lines() {
        if lines.len() >= limit {
            truncated = true;
            break;
        }
        lines.push(line.to_string());
    }
    if read == buffer.capacity() && lines.len() >= limit {
        truncated = true;
    }
    Ok(WordlistPreview {
        id: wordlist_id,
        lines,
        truncated,
    })
}

#[tauri::command]
pub fn wordlist_preview(
    store: State<'_, Store>,
    wordlist_id: String,
    limit: Option<usize>,
) -> Result<WordlistPreview, AppError> {
    wordlist_preview_impl(store.inner(), wordlist_id, limit)
}

fn wordlist_delete_impl(store: &Store, wordlist_id: &str) -> Result<(), AppError> {
    let record = store
        .delete_wordlist(wordlist_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown wordlist: {wordlist_id}")))?;
    let directory = store.wordlists_dir();
    let path = PathBuf::from(&record.path);
    if let (Ok(canonical_dir), Ok(canonical_file)) =
        (fs::canonicalize(&directory), fs::canonicalize(&path))
        && canonical_file.starts_with(&canonical_dir)
    {
        let _ = fs::remove_file(canonical_file);
    }
    Ok(())
}

#[tauri::command]
pub fn wordlist_delete(store: State<'_, Store>, wordlist_id: String) -> Result<(), AppError> {
    wordlist_delete_impl(store.inner(), &wordlist_id)
}

struct ProcessRun {
    stdout: String,
    stderr: String,
    exit_code: Option<i32>,
    cancelled: bool,
    timed_out: bool,
}

async fn run_cracker(
    binary: PathBuf,
    args: Vec<String>,
    timeout: Duration,
    cancel: Arc<Notify>,
) -> Result<ProcessRun, AppError> {
    let mut command = tokio::process::Command::new(&binary);
    command
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    sanitize_environment(&mut command);
    let mut child = command
        .spawn()
        .map_err(|error| AppError::new(format!("failed to start {}: {error}", binary.display())))?;
    let pid = child
        .id()
        .ok_or_else(|| AppError::new("process id is unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::new("cracker stdout is unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::new("cracker stderr is unavailable"))?;
    let stdout_task = tokio::spawn(crate::command::read_capped(stdout, MAX_CRACK_OUTPUT));
    let stderr_task = tokio::spawn(crate::command::read_capped(stderr, MAX_CRACK_OUTPUT));
    enum Outcome {
        Exited(Option<i32>),
        Cancelled,
        TimedOut,
    }
    let wait = async {
        tokio::select! {
            _ = cancel.notified() => Outcome::Cancelled,
            status = child.wait() => Outcome::Exited(status.ok().and_then(|status| status.code())),
        }
    };
    let outcome = match tokio::time::timeout(timeout, wait).await {
        Ok(outcome) => outcome,
        Err(_) => Outcome::TimedOut,
    };
    let (cancelled, timed_out, exit_code) = match outcome {
        Outcome::Exited(code) => (false, false, code),
        Outcome::Cancelled | Outcome::TimedOut => {
            let _ = signal_group(pid, Signal::SIGINT);
            let _ = signal_group(pid, Signal::SIGKILL);
            let _ = child.wait().await;
            (
                matches!(outcome, Outcome::Cancelled),
                matches!(outcome, Outcome::TimedOut),
                None,
            )
        }
    };
    let finish = |mut handle: tokio::task::JoinHandle<Vec<u8>>| async move {
        match tokio::time::timeout(Duration::from_secs(2), &mut handle).await {
            Ok(Ok(bytes)) => bytes,
            _ => {
                handle.abort();
                Vec::new()
            }
        }
    };
    let stdout = finish(stdout_task).await;
    let stderr = finish(stderr_task).await;
    Ok(ProcessRun {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code,
        cancelled,
        timed_out,
    })
}

async fn crack_impl(
    store: &Store,
    state: &WifiState,
    handshake_id: String,
    wordlist_id: String,
    tool_name: String,
) -> Result<CrackResult, AppError> {
    let mut handshake = store
        .get_handshake(&handshake_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown handshake: {handshake_id}")))?;
    let wordlist = store
        .get_wordlist(&wordlist_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown wordlist: {wordlist_id}")))?;
    if !Path::new(&handshake.path).is_file() {
        return Err(AppError::invalid("handshake file is unavailable"));
    }
    if !Path::new(&wordlist.path).is_file() {
        return Err(AppError::invalid("wordlist file is unavailable"));
    }
    if tool_name != "aircrack-ng" && tool_name != "hashcat" {
        return Err(AppError::invalid(
            "crack tool must be aircrack-ng or hashcat",
        ));
    }
    let outfile = (tool_name == "hashcat").then(|| {
        store
            .handshakes_dir()
            .join(format!("{handshake_id}.out"))
            .display()
            .to_string()
    });
    if let Some(outfile) = &outfile {
        let _ = fs::remove_file(outfile);
    }
    let plan = crack_plan(
        &tool_name,
        &handshake.path,
        &handshake.hash_type,
        handshake.bssid.as_deref(),
        &wordlist.path,
        outfile.as_deref(),
    )
    .map_err(AppError::invalid)?;
    let binary = tools::resolve_binary(&plan.tool)?;
    let started_at = now_millis();
    let job = state.begin_job("crack");
    let run = run_cracker(
        binary,
        plan.args.clone(),
        CRACK_TIMEOUT,
        Arc::clone(&job.cancel),
    )
    .await;
    state.finish_job(&job);
    let finished_at = now_millis();
    let process = match run {
        Ok(process) => process,
        Err(error) => {
            let failed = CrackRunRecord {
                id: new_id("crack"),
                handshake_id: handshake_id.clone(),
                wordlist_id: Some(wordlist_id),
                tool: plan.tool.clone(),
                hash_type: plan.hash_type.clone(),
                status: "failed".to_string(),
                message: error.message.chars().take(300).collect(),
                started_at,
                finished_at: finished_at.max(started_at),
            };
            store.insert_crack_run(&failed)?;
            return Err(error);
        }
    };
    let mut passphrase = if process.cancelled {
        None
    } else if plan.tool == "aircrack-ng" {
        parse_aircrack_key(&format!("{}\n{}", process.stdout, process.stderr))
    } else {
        plan.outfile
            .as_deref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|content| parse_hashcat_outfile(&content))
    };
    if let Some(outfile) = &plan.outfile {
        let _ = fs::remove_file(outfile);
    }
    let status = if passphrase.is_some() {
        "found"
    } else if job.cancelled.load(Ordering::SeqCst) || process.cancelled {
        passphrase = None;
        "cancelled"
    } else if process.timed_out {
        "failed"
    } else if matches!(process.exit_code, Some(0) | Some(1)) {
        "exhausted"
    } else {
        "failed"
    };
    let message = match status {
        "found" => "key recovered from the wordlist".to_string(),
        "cancelled" => "cracking was cancelled".to_string(),
        "exhausted" => "wordlist exhausted without a match".to_string(),
        "failed" if process.timed_out => "cracking timed out".to_string(),
        _ => format!(
            "cracker exited with code {}",
            process.exit_code.unwrap_or(-1)
        ),
    };
    let run_record = CrackRunRecord {
        id: new_id("crack"),
        handshake_id: handshake_id.clone(),
        wordlist_id: Some(wordlist_id),
        tool: plan.tool.clone(),
        hash_type: plan.hash_type.clone(),
        status: status.to_string(),
        message: message.clone(),
        started_at,
        finished_at: finished_at.max(started_at),
    };
    store.insert_crack_run(&run_record)?;
    handshake.crack_status = status.to_string();
    handshake.crack_tool = Some(plan.tool.clone());
    handshake.crack_message = Some(message);
    handshake.updated_at = finished_at.max(handshake.created_at);
    if let Some(found) = passphrase {
        if found.chars().count() < 8 || found.chars().count() > 63 {
            handshake.crack_status = "failed".to_string();
            handshake.crack_message =
                Some("recovered key length is outside WPA passphrase bounds".to_string());
        } else {
            handshake.cracked = true;
            handshake.passphrase = Some(found);
            handshake.cracked_at = Some(finished_at.max(handshake.created_at));
        }
    }
    store.update_handshake(&handshake)?;
    Ok(CrackResult {
        handshake,
        run: run_record,
    })
}

#[tauri::command]
pub async fn crack_start(
    store: State<'_, Store>,
    state: State<'_, WifiState>,
    handshake_id: String,
    wordlist_id: String,
    tool: String,
) -> Result<CrackResult, AppError> {
    crack_impl(
        store.inner(),
        state.inner(),
        handshake_id,
        wordlist_id,
        tool,
    )
    .await
}

#[tauri::command]
pub fn crack_cancel(state: State<'_, WifiState>) -> Result<(), AppError> {
    let _ = state.cancel_active();
    Ok(())
}

#[tauri::command]
pub fn crack_runs(
    store: State<'_, Store>,
    handshake_id: String,
) -> Result<Vec<CrackRunRecord>, AppError> {
    store.list_crack_runs(&handshake_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct FakeBackend {
        responses: Mutex<VecDeque<Result<HelperResult, AppError>>>,
        calls: Mutex<Vec<String>>,
    }

    impl FakeBackend {
        fn new(responses: Vec<Result<HelperResult, AppError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            }
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    impl HelperBackend for FakeBackend {
        fn installed(&self) -> bool {
            true
        }
        fn call(&self, request: &Request, _timeout: Duration) -> Result<HelperResult, AppError> {
            self.calls
                .lock()
                .expect("calls")
                .push(request.verb_name().to_string());
            self.responses
                .lock()
                .expect("responses")
                .pop_front()
                .unwrap_or_else(|| {
                    Ok(ok_result(
                        serde_json::json!({"active": false, "phase": "host"}),
                    ))
                })
        }
    }

    fn ok_result(data: serde_json::Value) -> HelperResult {
        HelperResult {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: Some(0),
            timed_out: false,
            data,
        }
    }

    fn state_data(phase: &str) -> serde_json::Value {
        serde_json::json!({
            "active": true,
            "shared": false,
            "phase": phase,
            "adapter": {"mac":"00:c0:ca:00:00:01","phy":"phy0","usbPath":"usb2/2-1/2-1:1.0"},
            "monitor": phase == "monitor",
            "monitorAvailable": phase == "monitor",
            "channel": if phase == "monitor" { Some(6) } else { None },
            "injectionProven": true,
            "namespaceExists": true
        })
    }

    #[test]
    fn wifi_config_round_trips_privately_and_rejects_bad_identity() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let config = WifiConfig {
            adapter: Some(SavedAdapter {
                identity: AdapterIdentity {
                    mac: "00:c0:ca:00:00:01".to_string(),
                    phy: "phy0".to_string(),
                    usb_path: "usb2/2-1/2-1:1.0".to_string(),
                },
                shared: false,
                saved_at: 123,
            }),
            probe: None,
        };
        save_config(&store, &config).expect("save");
        let loaded = load_config(&store).expect("load");
        assert_eq!(loaded, config);
        let mode = fs::metadata(wifi_config_path(&store))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        let bad = WifiConfig {
            adapter: Some(SavedAdapter {
                identity: AdapterIdentity {
                    mac: "not-a-mac".to_string(),
                    phy: "phy0".to_string(),
                    usb_path: "usb2/2-1".to_string(),
                },
                shared: false,
                saved_at: 1,
            }),
            probe: None,
        };
        fs::write(
            wifi_config_path(&store),
            serde_json::to_vec(&bad).expect("json"),
        )
        .expect("write");
        assert!(load_config(&store).is_err());
    }

    #[test]
    fn handshake_import_export_rename_delete_are_private_and_non_overwriting() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let source = directory.path().join("lab capture 01.hc22000");
        fs::write(&source, "WPA*01*abc*def*001122334455*Lab\n").expect("write hash");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let record = runtime
            .block_on(import_handshake_impl(
                &store,
                None,
                source.display().to_string(),
                Some("02:00:00:00:00:01".to_string()),
                Some("Lab".to_string()),
            ))
            .expect("import");
        assert_eq!(record.hash_type, "wpa-pmkid");
        assert_eq!(record.status, "verified");
        assert!(
            record
                .path
                .starts_with(&store.handshakes_dir().display().to_string())
        );
        let mode = fs::metadata(&record.path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        let source_again = directory.path().join("bad.txt");
        fs::write(&source_again, "not a hash").expect("write");
        assert!(
            runtime
                .block_on(import_handshake_impl(
                    &store,
                    None,
                    source_again.display().to_string(),
                    None,
                    None
                ))
                .is_err()
        );
        let destination = directory.path().join("exported.hc22000");
        let exported = export_handshake_impl(&store, &record.id, destination.display().to_string())
            .expect("export");
        assert_eq!(exported, destination.display().to_string());
        assert!(
            export_handshake_impl(&store, &record.id, destination.display().to_string()).is_err()
        );
        let mode = fs::metadata(&destination)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        let mut renamed = record.clone();
        renamed.name = "Renamed lab capture".to_string();
        renamed.updated_at = record.created_at + 1;
        store.update_handshake(&renamed).expect("rename");
        assert_eq!(
            store
                .get_handshake(&renamed.id)
                .expect("get")
                .expect("present")
                .name,
            "Renamed lab capture"
        );
        delete_handshake_impl(&store, &renamed.id).expect("delete");
        assert!(store.list_handshakes(None).expect("list").is_empty());
        assert!(!Path::new(&renamed.path).exists());
    }

    #[test]
    fn wordlist_import_generate_preview_and_delete_caps_and_normalizes() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let source = directory.path().join("words with space.txt");
        fs::write(&source, "alpha\r\n beta \n\nalpha\n").expect("write");
        let import = wordlist_import_impl(
            &store,
            source.display().to_string(),
            "Lab words".to_string(),
        )
        .expect("import");
        assert_eq!(import.line_count, 2);
        assert_eq!(import.sha256.len(), 64);
        let mode = fs::metadata(&import.path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        let preview = wordlist_preview_impl(&store, import.id.clone(), Some(10)).expect("preview");
        assert_eq!(preview.lines, vec!["alpha".to_string(), "beta".to_string()]);
        let generated = wordlist_generate_impl(
            &store,
            "Generated".to_string(),
            vec!["Lab".to_string()],
            false,
        )
        .expect("generate");
        assert_eq!(generated.line_count, 3);
        assert_eq!(store.list_wordlists().expect("list").len(), 2);
        wordlist_delete_impl(&store, &generated.id).expect("delete");
        assert_eq!(store.list_wordlists().expect("list").len(), 1);
        assert!(validate_wordlist_name("   ").is_err());
        assert!(validate_absolute_path("bad", "relative/path").is_err());
    }

    #[test]
    fn wps_engine_emits_crucible_events_against_a_fake_radio_and_needs_destructive_mode() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let fake = Arc::new(FakeBackend::new(vec![
            Ok(ok_result(state_data("monitor"))),
            Ok(HelperResult {
                stdout: "WPS M1/M2 received\nM3 received\nWPS pin 12345670 found\nPixie Dust succeeded: vulnerable\n".to_string(),
                stderr: String::new(),
                exit_code: Some(0),
                timed_out: false,
                data: serde_json::json!({"timedOut": false}),
            }),
        ]));
        let state = WifiState::with_backend(fake.clone());
        let safe_settings = SettingsStore::for_test(SafetyMode::Safe);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let blocked = runtime.block_on(wps_impl(
            &store,
            &safe_settings,
            fake.clone(),
            &state,
            None,
            "02:00:00:00:00:01".to_string(),
            6,
            5_000,
        ));
        assert!(blocked.is_err());
        assert!(fake.calls().is_empty());

        let destructive = SettingsStore::for_test(SafetyMode::Destructive);
        let result = runtime
            .block_on(wps_impl(
                &store,
                &destructive,
                fake.clone(),
                &state,
                None,
                "02:00:00:00:00:01".to_string(),
                6,
                5_000,
            ))
            .expect("wps run");
        assert_eq!(result.status, "vulnerable");
        assert!(
            result
                .event_lines
                .iter()
                .all(|line| line.starts_with("CRUCIBLE:{"))
        );
        assert!(!result.event_lines.join("\n").contains("12345670"));
        assert_eq!(
            fake.calls(),
            vec!["netns.monitor".to_string(), "netns.wps".to_string()]
        );
        let calls = fake.calls().join(" ");
        assert!(
            !calls.contains("pkill") && !calls.contains("killall") && !calls.contains("airmon-ng")
        );
    }

    #[test]
    fn deauth_refuses_in_safe_mode_before_any_helper_call() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let fake = Arc::new(FakeBackend::new(Vec::new()));
        let state = WifiState::with_backend(fake.clone());
        let safe_settings = SettingsStore::for_test(SafetyMode::Safe);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(deauth_impl(
            &store,
            &safe_settings,
            fake.clone(),
            &state,
            None,
            "02:00:00:00:00:01".to_string(),
            Some("02:00:00:00:00:02".to_string()),
            3,
            false,
            6,
        ));
        assert!(result.is_err());
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn inventory_does_not_mark_an_active_session_namespace_as_stale() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let active: Arc<dyn HelperBackend> =
            Arc::new(FakeBackend::new(vec![Ok(ok_result(serde_json::json!({
                "active": true,
                "shared": false,
                "phase": "isolated",
                "adapter": null,
                "monitor": false,
                "monitorAvailable": false,
                "channel": null,
                "injectionProven": false,
                "namespaceExists": true
            })))]));
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let inventory = runtime
            .block_on(build_inventory(&store, &active))
            .expect("inventory");
        assert!(!inventory.stale_netns);

        let orphaned: Arc<dyn HelperBackend> =
            Arc::new(FakeBackend::new(vec![Ok(ok_result(serde_json::json!({
                "active": false,
                "shared": false,
                "phase": "host",
                "adapter": null,
                "monitor": false,
                "monitorAvailable": false,
                "channel": null,
                "injectionProven": false,
                "namespaceExists": true
            })))]));
        let inventory = runtime
            .block_on(build_inventory(&store, &orphaned))
            .expect("inventory");
        assert!(inventory.stale_netns);
    }

    #[test]
    fn status_view_reports_stale_namespace_and_host_state() {
        let helper = WifiSessionView::from_data(
            true,
            serde_json::json!({"active": false, "phase": "host", "namespaceExists": true}),
        );
        assert!(helper.stale);
        let host = WifiSessionView::host(false);
        assert!(!host.active);
        assert_eq!(host.phase, "host");
        assert!(!host.helper_installed);
        let started = WifiSessionView::from_data(true, state_data("isolated"));
        assert!(started.active);
        assert!(!started.monitor);
        assert_eq!(started.phase, "isolated");
    }

    #[tokio::test]
    async fn radio_lock_serializes_requests_and_cancellation_releases_the_job() {
        let state = Arc::new(WifiState::with_backend(Arc::new(FakeBackend::new(
            Vec::new(),
        ))));
        let order = Arc::new(Mutex::new(Vec::<String>::new()));
        let first = {
            let state = Arc::clone(&state);
            let order = Arc::clone(&order);
            tokio::spawn(async move {
                let _guard = state.radio.lock().await;
                order.lock().expect("order").push("first-start".to_string());
                tokio::task::yield_now().await;
                order.lock().expect("order").push("first-end".to_string());
            })
        };
        let second = {
            let state = Arc::clone(&state);
            let order = Arc::clone(&order);
            tokio::spawn(async move {
                let _guard = state.radio.lock().await;
                order.lock().expect("order").push("second".to_string());
            })
        };
        first.await.expect("first");
        second.await.expect("second");
        assert_eq!(
            *order.lock().expect("order"),
            vec!["first-start", "first-end", "second"]
        );

        let job = state.begin_job("capture");
        assert!(!job.cancelled.load(Ordering::SeqCst));
        let kind = state.cancel_active();
        assert_eq!(kind.as_deref(), Some("capture"));
        assert!(job.cancelled.load(Ordering::SeqCst));
        state.finish_job(&job);
        assert!(state.cancel_active().is_none());
    }

    #[test]
    fn lab_capture_verifies_and_cracks_with_a_known_wordlist() {
        if tools::resolve_binary("aircrack-ng").is_err() {
            println!("aircrack-ng unavailable; skipping lab capture verification test");
            return;
        }
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("root")
            .join("content/fixtures/wifi/crucible-lab-handshake.cap");
        let capture = directory.path().join("lab handshake.cap");
        fs::copy(&fixture, &capture).expect("copy fixture");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let handshake = runtime
            .block_on(import_handshake_impl(
                &store,
                None,
                capture.display().to_string(),
                Some("d6:8e:9a:96:2b:93".to_string()),
                Some("Crucible-Lab".to_string()),
            ))
            .expect("import lab capture");
        assert_eq!(handshake.status, "verified", "{}", handshake.verify_detail);
        assert_eq!(handshake.verify_detail, "1 handshake");
        let wordlist = wordlist_generate_impl(
            &store,
            "Known lab list".to_string(),
            vec![
                "wrongpassword".to_string(),
                "anotherguess".to_string(),
                "cruciblelabpass".to_string(),
            ],
            false,
        )
        .expect("wordlist");
        let fake = Arc::new(FakeBackend::new(Vec::new()));
        let state = WifiState::with_backend(fake);
        let result = runtime
            .block_on(crack_impl(
                &store,
                &state,
                handshake.id.clone(),
                wordlist.id.clone(),
                "aircrack-ng".to_string(),
            ))
            .expect("crack");
        assert_eq!(result.run.status, "found");
        assert_eq!(
            result.handshake.passphrase.as_deref(),
            Some("cruciblelabpass")
        );
        assert!(result.handshake.cracked);
        let persisted = store
            .get_handshake(&handshake.id)
            .expect("get")
            .expect("present");
        assert_eq!(persisted.passphrase.as_deref(), Some("cruciblelabpass"));
        assert_eq!(store.list_crack_runs(&handshake.id).expect("runs").len(), 1);
    }

    #[test]
    fn crack_plan_and_run_cancel_are_bounded() {
        let plan = crack_plan(
            "aircrack-ng",
            "/tmp/capture.cap",
            "wpa-handshake",
            Some("02:00:00:00:00:01"),
            "/tmp/words.txt",
            None,
        )
        .expect("plan");
        assert_eq!(plan.tool, "aircrack-ng");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let sleep = which::which("sleep").expect("sleep");
        let cancel = Arc::new(Notify::new());
        let cancel_clone = Arc::clone(&cancel);
        let result = runtime.block_on(async move {
            let task = tokio::spawn(async move {
                run_cracker(
                    sleep,
                    vec!["10".to_string()],
                    Duration::from_secs(5),
                    cancel_clone,
                )
                .await
            });
            tokio::task::yield_now().await;
            cancel.notify_one();
            task.await.expect("join")
        });
        let run = result.expect("run");
        assert!(run.cancelled || run.exit_code.is_some());
    }
}

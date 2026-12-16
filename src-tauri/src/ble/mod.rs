pub mod adv;
pub mod bluez;
pub mod crypto;
pub mod engine;
pub mod hfp;
pub mod models;
pub mod observation;
pub mod pairing;
pub mod sim;
pub mod transport;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tauri::State;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::ble::adv::{
    FastPairPayload, bloom_may_contain, hex_decode, parse_account_key_hex, parse_salt_hex,
};
use crate::ble::bluez::{BluezAdapterInfo, BluezGattTransport, BluezStatus, ScanMode};
use crate::ble::crypto::{bytes_to_mac, mac_to_bytes};
use crate::ble::engine::{
    CancelFlag, EngineInput, EngineOutcome, EngineTimeouts, ModelMaterial, RunEvidence, RunKind,
    TargetInfo, mask_mac, run_engine, simulated_model_material,
};
use crate::ble::hfp::{
    HfpBackend, HfpCaptureParams, HfpCaptureView, HfpDiagnosticsView, HfpRecordingView,
    HfpUploadView, SystemHfpBackend, check_capture_scope as check_hfp_capture_scope,
    decode_recording_for_upload, mask_node_address, next_hfp_id, precreate_temp_capture,
    recording_path, recording_view, run_capture_session, upload_file, upload_host,
    validate_capture_duration, validate_upload_request, write_private_new,
};
use crate::ble::models::{
    FastPairModelCatalog, FastPairModelView, catalog_info, lookup_model, public_key_xy,
    search_models,
};
use crate::ble::sim::{SimMode, SimulatorHandle, start_simulator};
use crate::ble::transport::{GattTransport, LabScope, TcpGattTransport};
use crate::error::AppError;
use crate::settings::{SafetyMode, SettingsStore};
use crate::storage::{
    BleAdvertisementRecord, BleDeviceRecord, BleRunRecord, SCRATCH_PROJECT_ID, Store,
    create_private_dir, now_millis,
};

const LAB_FOCUS_TTL_MS: i64 = 10 * 60 * 1000;
const EXPLORE_TIMEOUT: Duration = Duration::from_secs(20);
const EXPLORE_OP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_EXPLORE_SERVICES: usize = 32;
const MAX_EXPLORE_CHARACTERISTICS: usize = 64;
const MAX_EXPLORE_VALUE_BYTES: usize = 512;
const FILTER_CAVEAT: &str = "A Bloom filter match is probabilistic (false positives are possible) and is not proof of a stored key. The key is never stored or logged.";

static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleSimView {
    pub session_id: String,
    pub mode: String,
    pub address: String,
    pub address_type: String,
    pub model_id: u32,
    pub model_id_hex: String,
    pub socket: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleLabView {
    pub address: String,
    pub address_type: String,
    pub started_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleStatusView {
    pub available: bool,
    pub bluez_version: Option<String>,
    pub adapters: Vec<BluezAdapterInfo>,
    pub bluez_error: Option<String>,
    pub scanning: bool,
    pub scan_mode: Option<String>,
    pub scan_error: Option<String>,
    pub scanned: usize,
    pub device_count: usize,
    pub simulator: Option<BleSimView>,
    pub lab: Option<BleLabView>,
    pub operation_running: bool,
    pub operation_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleDeviceView {
    pub address: String,
    pub address_type: String,
    pub name: Option<String>,
    pub model_id: Option<u32>,
    pub model_id_hex: Option<String>,
    pub model_name: Option<String>,
    pub model_known: bool,
    pub model_has_public_key: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    pub rssi: Option<i16>,
    pub tx_power: Option<i16>,
    pub connectable: Option<bool>,
    pub scannable: Option<bool>,
    pub fast_pair: Option<FastPairPayload>,
    pub uuids: Vec<String>,
    pub service_data: BTreeMap<String, String>,
    pub manufacturer_data: BTreeMap<String, String>,
    pub raw_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleAdvertisementView {
    pub id: i64,
    pub address: String,
    pub ts: i64,
    pub rssi: Option<i16>,
    pub connectable: Option<bool>,
    pub payload_hash: String,
    pub fast_pair: Option<FastPairPayload>,
    pub uuids: Vec<String>,
    pub service_data: BTreeMap<String, String>,
    pub manufacturer_data: BTreeMap<String, String>,
    pub raw_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleDeviceDetailView {
    pub device: BleDeviceView,
    pub advertisements: Vec<BleAdvertisementView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleRunView {
    pub id: String,
    pub project_id: String,
    pub address: String,
    pub address_masked: String,
    pub address_type: String,
    pub kind: String,
    pub mode: String,
    pub verdict: String,
    pub reason: String,
    pub evidence: RunEvidence,
    pub adapter: Option<String>,
    pub bluez_version: Option<String>,
    pub model_id: Option<u32>,
    pub model_name: Option<String>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GattCharacteristicView {
    pub uuid: String,
    pub properties: Vec<String>,
    pub value_hex: Option<String>,
    pub value_ascii: Option<String>,
    pub read_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GattServiceView {
    pub uuid: String,
    pub primary: bool,
    pub characteristics: Vec<GattCharacteristicView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GattExploreView {
    pub transport: String,
    pub address: String,
    pub services: Vec<GattServiceView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BleFilterCheckView {
    pub matched: bool,
    pub filter_bytes: usize,
    pub caveat: String,
}

#[derive(Default)]
struct ScanRuntime {
    scanning: bool,
    mode: Option<String>,
    error: Option<String>,
    scanned: usize,
}

#[derive(Default)]
struct OperationRuntime {
    running: bool,
    kind: Option<String>,
    cancel: Option<CancelFlag>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HfpStateView {
    pub active: Option<HfpCaptureView>,
    pub last: Option<HfpRecordingView>,
    pub error: Option<String>,
}

struct HfpActive {
    view: HfpCaptureView,
    stop_tx: watch::Sender<Option<bool>>,
    done_rx: watch::Receiver<bool>,
    result: Arc<Mutex<Option<Result<HfpRecordingView, String>>>>,
}

#[derive(Default)]
struct HfpRuntime {
    active: Option<HfpActive>,
    last: Option<HfpRecordingView>,
    error: Option<String>,
}

struct SimSession {
    view: BleSimView,
    public_key_xy: [u8; 64],
    handle: Option<SimulatorHandle>,
}

struct LabFocus {
    target: TargetInfo,
    started_at: i64,
    expires_at: i64,
}

pub struct BleState {
    scan_runtime: Arc<Mutex<ScanRuntime>>,
    scan_handle: Mutex<Option<(watch::Sender<bool>, JoinHandle<()>)>>,
    operation: Mutex<OperationRuntime>,
    sim: Mutex<Option<SimSession>>,
    lab: Mutex<Option<LabFocus>>,
    hfp_backend: Arc<dyn HfpBackend>,
    hfp: Arc<Mutex<HfpRuntime>>,
}

impl Default for BleState {
    fn default() -> Self {
        Self::new()
    }
}

impl BleState {
    pub fn new() -> Self {
        Self {
            scan_runtime: Arc::new(Mutex::new(ScanRuntime::default())),
            scan_handle: Mutex::new(None),
            operation: Mutex::new(OperationRuntime::default()),
            sim: Mutex::new(None),
            lab: Mutex::new(None),
            hfp_backend: Arc::new(SystemHfpBackend::new()),
            hfp: Arc::new(Mutex::new(HfpRuntime::default())),
        }
    }

    pub fn cancel_operation(&self) {
        let guard = self
            .operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cancel) = &guard.cancel {
            cancel.cancel();
        }
    }

    pub fn clear_lab(&self) {
        self.lab
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }

    pub fn stop_scan(&self) {
        if let Some((sender, _handle)) = self
            .scan_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            let _ = sender.send(true);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn parse_json_or_default<T: DeserializeOwned + Default>(text: &str) -> T {
    serde_json::from_str(text).unwrap_or_default()
}

fn parse_fast_pair_json(text: Option<&str>) -> Option<FastPairPayload> {
    text.and_then(|value| serde_json::from_str::<FastPairPayload>(value).ok())
}

fn decode_hex_map(text: &str) -> BTreeMap<String, String> {
    parse_json_or_default(text)
}

fn format_ascii(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > MAX_EXPLORE_VALUE_BYTES {
        return None;
    }
    if bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        None
    }
}

fn model_metadata(model_id: Option<u32>) -> (Option<String>, Option<String>, bool, bool) {
    let Some(model_id) = model_id else {
        return (None, None, false, false);
    };
    match lookup_model(model_id) {
        Ok(view) => (
            Some(view.model_id_hex),
            view.name.clone(),
            view.known,
            view.has_public_key,
        ),
        Err(_) => {
            let hex = format!("0x{model_id:06X}");
            (Some(hex), None, false, false)
        }
    }
}

fn device_view(record: &BleDeviceRecord) -> BleDeviceView {
    let (model_id_hex, model_name, model_known, model_has_public_key) =
        model_metadata(record.model_id);
    BleDeviceView {
        address: record.address.clone(),
        address_type: record.address_type.clone(),
        name: record.name.clone(),
        model_id: record.model_id,
        model_id_hex,
        model_name,
        model_known,
        model_has_public_key,
        first_seen: record.first_seen,
        last_seen: record.last_seen,
        rssi: record.rssi,
        tx_power: record.tx_power,
        connectable: record.connectable,
        scannable: record.scannable,
        fast_pair: parse_fast_pair_json(record.fast_pair_json.as_deref()),
        uuids: parse_json_or_default(&record.uuids_json),
        service_data: decode_hex_map(&record.service_data_json),
        manufacturer_data: decode_hex_map(&record.manufacturer_data_json),
        raw_hex: record.raw_hex.clone(),
    }
}

fn advertisement_view(record: &BleAdvertisementRecord) -> BleAdvertisementView {
    BleAdvertisementView {
        id: record.id,
        address: record.address.clone(),
        ts: record.ts,
        rssi: record.rssi,
        connectable: record.connectable,
        payload_hash: record.payload_hash.clone(),
        fast_pair: parse_fast_pair_json(record.fast_pair_json.as_deref()),
        uuids: parse_json_or_default(&record.uuids_json),
        service_data: decode_hex_map(&record.service_data_json),
        manufacturer_data: decode_hex_map(&record.manufacturer_data_json),
        raw_hex: record.raw_hex.clone(),
    }
}

fn run_view(record: &BleRunRecord) -> BleRunView {
    BleRunView {
        id: record.id.clone(),
        project_id: record.project_id.clone(),
        address: record.address.clone(),
        address_masked: mask_mac(&record.address),
        address_type: record.address_type.clone(),
        kind: record.kind.clone(),
        mode: record.mode.clone(),
        verdict: record.verdict.clone(),
        reason: record.reason.clone(),
        evidence: parse_json_or_default(&record.evidence_json),
        adapter: record.adapter.clone(),
        bluez_version: record.bluez_version.clone(),
        model_id: record.model_id,
        model_name: record.model_name.clone(),
        started_at: record.started_at,
        finished_at: record.finished_at,
    }
}

fn lab_view(focus: &LabFocus) -> BleLabView {
    BleLabView {
        address: focus.target.address.clone(),
        address_type: focus.target.address_type.clone(),
        started_at: focus.started_at,
        expires_at: focus.expires_at,
    }
}

fn active_lab(state: &BleState) -> Option<BleLabView> {
    let now = now_millis();
    let mut guard = lock(&state.lab);
    if let Some(focus) = guard.as_ref() {
        if focus.expires_at <= now {
            guard.take();
            return None;
        }
        return Some(lab_view(focus));
    }
    None
}

fn reap_finished_hfp(runtime: &mut HfpRuntime) {
    let finished = runtime
        .active
        .as_ref()
        .is_some_and(|active| *active.done_rx.borrow());
    if !finished {
        return;
    }
    let Some(active) = runtime.active.take() else {
        return;
    };
    let outcome = lock(&active.result).take();
    match outcome {
        Some(Ok(recording)) => {
            runtime.last = Some(recording);
            runtime.error = None;
        }
        Some(Err(error)) => {
            runtime.error = Some(error);
        }
        None => {
            runtime.error = Some("HFP capture finished without a result".to_string());
        }
    }
}

pub fn drop_for_safety(state: &BleState) {
    if let Some(cancel) = lock(&state.operation).cancel.clone() {
        cancel.cancel();
    }
    lock(&state.lab).take();
    if let Some(active) = lock(&state.hfp).active.as_ref() {
        let _ = active.stop_tx.send(Some(false));
    }
}

pub fn on_privacy_level_change(state: &BleState) {
    if let Some(active) = lock(&state.hfp).active.as_ref() {
        let _ = active.stop_tx.send(Some(false));
    }
}

pub fn required_mode_for_kind(kind: RunKind) -> SafetyMode {
    match kind {
        RunKind::Passive => SafetyMode::Safe,
        RunKind::Probe => SafetyMode::Intrusive,
        RunKind::LabChain => SafetyMode::Destructive,
    }
}

pub fn check_safety_for_kind(kind: RunKind, mode: SafetyMode) -> Result<(), AppError> {
    let required = required_mode_for_kind(kind);
    if mode.allows(required) {
        return Ok(());
    }
    let message = match kind {
        RunKind::Passive => "passive verification is blocked".to_string(),
        RunKind::Probe => {
            "the active WhisperPair probe (one public-key KBP write) requires Intrusive or Destructive Safety Mode; passive verification is available in Safe mode".to_string()
        }
        RunKind::LabChain => {
            "the WhisperPair lab chain (bond, passkey exchange, account-key write) requires Destructive Safety Mode".to_string()
        }
    };
    Err(AppError::invalid(message))
}

fn require_lab_focus(state: &BleState, target: &TargetInfo) -> Result<(), AppError> {
    let now = now_millis();
    let mut guard = lock(&state.lab);
    match guard.as_ref() {
        Some(focus) if focus.expires_at > now && focus.target.address == target.address => Ok(()),
        Some(focus) if focus.expires_at > now => Err(AppError::invalid(format!(
            "the active BLE lab target is {}; release it before targeting {}",
            focus.target.address, target.address
        ))),
        Some(_) => {
            guard.take();
            Err(AppError::invalid(
                "the BLE lab target has expired; create a new lab target",
            ))
        }
        None => Err(AppError::invalid(
            "select this device as the single BLE lab target before running the lab chain",
        )),
    }
}

fn begin_operation(state: &BleState, kind: &str) -> Result<CancelFlag, AppError> {
    let mut guard = lock(&state.operation);
    if guard.running {
        return Err(AppError::invalid(
            "another BLE verification or lab operation is still running",
        ));
    }
    let cancel = CancelFlag::new();
    guard.running = true;
    guard.kind = Some(kind.to_string());
    guard.cancel = Some(cancel.clone());
    Ok(cancel)
}

fn end_operation(state: &BleState) {
    let mut guard = lock(&state.operation);
    guard.running = false;
    guard.kind = None;
    guard.cancel = None;
}

async fn simulator_metadata(
    state: &BleState,
    session_id: &str,
) -> Result<(BleSimView, [u8; 64]), AppError> {
    let guard = lock(&state.sim);
    let session = guard
        .as_ref()
        .ok_or_else(|| AppError::invalid("the Fast Pair simulator is not running"))?;
    if session.view.session_id != session_id {
        return Err(AppError::invalid("unknown simulator session"));
    }
    if session.handle.is_none() {
        return Err(AppError::invalid("the Fast Pair simulator is not running"));
    }
    Ok((session.view.clone(), session.public_key_xy))
}

fn device_from_store(store: &Store, address: &str) -> Result<Option<BleDeviceRecord>, AppError> {
    store.get_ble_device(address)
}

fn resolve_model_material(model_id: Option<u32>) -> Result<ModelMaterial, AppError> {
    let model_id = model_id.ok_or_else(|| {
        AppError::invalid(
            "no Fast Pair model ID is known for this device; scan the advertisement or supply a model ID",
        )
    })?;
    let public_key = public_key_xy(model_id)?.ok_or_else(|| {
        AppError::invalid(format!(
            "model public key unavailable for model 0x{model_id:06X}; verification fails closed and no write was sent"
        ))
    })?;
    let view = lookup_model(model_id)?;
    Ok(ModelMaterial {
        model_id,
        name: view.name,
        public_key_xy: public_key,
        source: view
            .public_key_source
            .unwrap_or_else(|| "embedded WhisperPair model database (CC BY 4.0)".to_string()),
    })
}

#[allow(clippy::too_many_arguments)]
async fn store_run(
    store: &Store,
    project_id: Option<&str>,
    target: &TargetInfo,
    kind: RunKind,
    mode: SafetyMode,
    outcome: &EngineOutcome,
    adapter: Option<&str>,
    bluez_version: Option<&str>,
    started_at: i64,
) -> Result<BleRunView, AppError> {
    let finished_at = now_millis();
    let sequence = RUN_SEQUENCE.fetch_add(1, Ordering::SeqCst) + 1;
    let project = project_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(SCRATCH_PROJECT_ID);
    let record = BleRunRecord {
        id: format!("ble-run-{finished_at}-{sequence}"),
        project_id: project.to_string(),
        address: target.address.clone(),
        address_type: target.address_type.clone(),
        kind: kind.as_str().to_string(),
        mode: mode.as_str().to_string(),
        verdict: outcome.verdict.as_str().to_string(),
        reason: outcome.reason.clone(),
        evidence_json: serde_json::to_string(&outcome.evidence)?,
        adapter: adapter.map(str::to_string),
        bluez_version: bluez_version.map(str::to_string),
        model_id: outcome.evidence.model_id,
        model_name: outcome.evidence.model_name.clone(),
        started_at,
        finished_at,
    };
    store.insert_ble_run(&record)?;
    Ok(run_view(&record))
}

async fn explore_transport(
    transport: &mut dyn GattTransport,
    address: &str,
) -> Result<GattExploreView, AppError> {
    let transport_name = transport.transport_name();
    let result = match tokio::time::timeout(EXPLORE_TIMEOUT, async {
        tokio::time::timeout(EXPLORE_OP_TIMEOUT, transport.connect())
            .await
            .map_err(|_| AppError::new("GATT connect timed out"))?
            .map_err(|error| AppError::new(error.to_string()))?;
        let services = tokio::time::timeout(EXPLORE_OP_TIMEOUT, transport.services())
            .await
            .map_err(|_| AppError::new("GATT service discovery timed out"))?
            .map_err(|error| AppError::new(error.to_string()))?;
        let mut service_views = Vec::new();
        for service in services.into_iter().take(MAX_EXPLORE_SERVICES) {
            let mut characteristic_views = Vec::new();
            for characteristic in service
                .characteristics
                .into_iter()
                .take(MAX_EXPLORE_CHARACTERISTICS)
            {
                let readable = characteristic
                    .properties
                    .iter()
                    .any(|property| property == "read");
                let (value_hex, value_ascii, read_error) = if readable {
                    match tokio::time::timeout(
                        EXPLORE_OP_TIMEOUT,
                        transport.read(&characteristic.uuid),
                    )
                    .await
                    {
                        Ok(Ok(bytes)) if bytes.len() <= MAX_EXPLORE_VALUE_BYTES => {
                            let hex = crate::ble::adv::hex_encode(&bytes);
                            let ascii = format_ascii(&bytes);
                            (Some(hex), ascii, None)
                        }
                        Ok(Ok(bytes)) => (
                            Some(crate::ble::adv::hex_encode(
                                &bytes[..MAX_EXPLORE_VALUE_BYTES],
                            )),
                            None,
                            Some(format!("value truncated from {} bytes", bytes.len())),
                        ),
                        Ok(Err(error)) => (None, None, Some(error.to_string())),
                        Err(_) => (
                            None,
                            None,
                            Some("characteristic read timed out".to_string()),
                        ),
                    }
                } else {
                    (None, None, None)
                };
                characteristic_views.push(GattCharacteristicView {
                    uuid: characteristic.uuid,
                    properties: characteristic.properties,
                    value_hex,
                    value_ascii,
                    read_error,
                });
            }
            service_views.push(GattServiceView {
                uuid: service.uuid,
                primary: service.primary,
                characteristics: characteristic_views,
            });
        }
        Ok(service_views)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(AppError::new("GATT exploration timed out")),
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), transport.disconnect()).await;
    result.map(|services| GattExploreView {
        transport: transport_name.to_string(),
        address: address.to_string(),
        services,
    })
}

#[tauri::command]
pub async fn ble_status(
    state: State<'_, BleState>,
    store: State<'_, Store>,
) -> Result<BleStatusView, AppError> {
    let status: BluezStatus = bluez::status().await;
    let runtime = lock(&state.scan_runtime);
    let scanning = runtime.scanning;
    let scan_mode = runtime.mode.clone();
    let scan_error = runtime.error.clone();
    let scanned = runtime.scanned;
    drop(runtime);
    let device_count = store.list_ble_devices(300)?.len();
    let simulator = lock(&state.sim).as_ref().and_then(|session| {
        if session.handle.is_some() {
            Some(session.view.clone())
        } else {
            None
        }
    });
    let operation = lock(&state.operation);
    let operation_running = operation.running;
    let operation_kind = operation.kind.clone();
    drop(operation);
    Ok(BleStatusView {
        available: status.available,
        bluez_version: status.bluez_version,
        adapters: status.adapters,
        bluez_error: status.error,
        scanning,
        scan_mode,
        scan_error,
        scanned,
        device_count,
        simulator,
        lab: active_lab(state.inner()),
        operation_running,
        operation_kind,
    })
}

#[tauri::command]
pub async fn ble_scan_start(
    state: State<'_, BleState>,
    store: State<'_, Store>,
    mode: String,
) -> Result<BleStatusView, AppError> {
    let scan_mode = ScanMode::parse(&mode)
        .ok_or_else(|| AppError::invalid("scan mode must be fastpair or all"))?;
    {
        let mut runtime = lock(&state.scan_runtime);
        if runtime.scanning {
            return Err(AppError::invalid("a BLE scan is already running"));
        }
        runtime.scanning = true;
        runtime.mode = Some(scan_mode.as_str().to_string());
        runtime.error = None;
        runtime.scanned = 0;
    }
    let (stop_tx, stop_rx) = watch::channel(false);
    let store_clone = store.inner().clone();
    let runtime = state.scan_runtime.clone();
    let handle = tokio::spawn(async move {
        let result = bluez::run_scan(&store_clone, scan_mode, stop_rx).await;
        let mut runtime = lock(&runtime);
        runtime.scanning = false;
        match result {
            Ok(count) => {
                runtime.scanned = count;
                runtime.error = None;
            }
            Err(error) => {
                runtime.error = Some(error);
            }
        }
    });
    *lock(&state.scan_handle) = Some((stop_tx, handle));
    ble_status(state, store).await
}

#[tauri::command]
pub async fn ble_scan_stop(
    state: State<'_, BleState>,
    store: State<'_, Store>,
) -> Result<BleStatusView, AppError> {
    let taken = lock(&state.scan_handle).take();
    if let Some((sender, handle)) = taken {
        let _ = sender.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    }
    ble_status(state, store).await
}

#[tauri::command]
pub fn ble_devices(
    store: State<'_, Store>,
    limit: Option<usize>,
) -> Result<Vec<BleDeviceView>, AppError> {
    Ok(store
        .list_ble_devices(limit.unwrap_or(100))?
        .iter()
        .map(device_view)
        .collect())
}

#[tauri::command]
pub fn ble_device_detail(
    store: State<'_, Store>,
    address: String,
) -> Result<BleDeviceDetailView, AppError> {
    let record = store
        .get_ble_device(&address)?
        .ok_or_else(|| AppError::invalid(format!("unknown BLE device {address}")))?;
    let advertisements = store
        .list_ble_advertisements(&address, 60)?
        .iter()
        .map(advertisement_view)
        .collect();
    Ok(BleDeviceDetailView {
        device: device_view(&record),
        advertisements,
    })
}

#[tauri::command]
pub fn ble_purge_history(store: State<'_, Store>) -> Result<usize, AppError> {
    store.purge_ble_history()
}

#[tauri::command]
pub fn ble_model_lookup(model_id: u32) -> Result<FastPairModelView, AppError> {
    if model_id > 0x00ff_ffff {
        return Err(AppError::invalid("Fast Pair model ID must fit in 24 bits"));
    }
    lookup_model(model_id)
}

#[tauri::command]
pub fn ble_model_search(query: String) -> Result<Vec<FastPairModelView>, AppError> {
    search_models(&query, 25)
}

#[tauri::command]
pub fn ble_model_catalog() -> Result<FastPairModelCatalog, AppError> {
    catalog_info()
}

#[tauri::command]
pub fn ble_filter_check(
    account_key_hex: String,
    salt_hex: String,
    filter_hex: String,
) -> Result<BleFilterCheckView, AppError> {
    let key = parse_account_key_hex(&account_key_hex).map_err(AppError::invalid)?;
    let salt = parse_salt_hex(&salt_hex).map_err(AppError::invalid)?;
    let filter = hex_decode(&filter_hex).map_err(AppError::invalid)?;
    let matched = bloom_may_contain(&filter, &key, salt).map_err(AppError::invalid)?;
    Ok(BleFilterCheckView {
        matched,
        filter_bytes: filter.len(),
        caveat: FILTER_CAVEAT.to_string(),
    })
}

#[tauri::command]
pub async fn ble_gatt_explore(
    address: String,
    adapter: Option<String>,
) -> Result<GattExploreView, AppError> {
    let bytes = mac_to_bytes(&address).map_err(|error| AppError::invalid(error.to_string()))?;
    let normalized = bytes_to_mac(&bytes);
    let adapter_name = match adapter.filter(|name| !name.trim().is_empty()) {
        Some(name) => name,
        None => bluez::first_adapter_name().await?,
    };
    let mut transport = BluezGattTransport::new(adapter_name, normalized.clone());
    explore_transport(&mut transport, &normalized).await
}

#[tauri::command]
pub async fn ble_sim_gatt_explore(
    state: State<'_, BleState>,
    sim_session_id: String,
) -> Result<GattExploreView, AppError> {
    let (sim_view, _) = simulator_metadata(state.inner(), &sim_session_id).await?;
    let socket = sim_view
        .socket
        .parse()
        .map_err(|_| AppError::new("simulator socket address is invalid"))?;
    let mut transport = TcpGattTransport::new(socket);
    explore_transport(&mut transport, &sim_view.address).await
}

#[tauri::command]
pub async fn ble_sim_start(
    state: State<'_, BleState>,
    mode: String,
) -> Result<BleSimView, AppError> {
    let sim_mode = SimMode::parse(&mode)
        .ok_or_else(|| AppError::invalid("unknown Fast Pair simulator mode"))?;
    if lock(&state.sim).is_some() {
        return Err(AppError::invalid(
            "a Fast Pair simulator is already running; stop it first",
        ));
    }
    let handle = start_simulator(sim_mode).await?;
    let view = BleSimView {
        session_id: format!("sim-{}", now_millis()),
        mode: sim_mode.as_str().to_string(),
        address: handle.device_address.clone(),
        address_type: "public".to_string(),
        model_id: handle.model_id,
        model_id_hex: format!("0x{:06X}", handle.model_id),
        socket: handle.socket_addr.to_string(),
    };
    let session = SimSession {
        view: view.clone(),
        public_key_xy: handle.public_key_xy,
        handle: Some(handle),
    };
    *lock(&state.sim) = Some(session);
    Ok(view)
}

#[tauri::command]
pub async fn ble_sim_stop(state: State<'_, BleState>) -> Result<(), AppError> {
    let handle = lock(&state.sim)
        .take()
        .and_then(|mut session| session.handle.take());
    if let Some(handle) = handle {
        handle.shutdown().await;
    }
    Ok(())
}

#[tauri::command]
pub fn ble_lab_focus(
    state: State<'_, BleState>,
    settings: State<'_, SettingsStore>,
    address: String,
    address_type: String,
) -> Result<BleLabView, AppError> {
    let mode = settings.get()?.safety_mode;
    if mode != SafetyMode::Destructive {
        return Err(AppError::invalid(
            "the BLE lab session requires Destructive Safety Mode",
        ));
    }
    let target = TargetInfo::new(&address, &address_type).map_err(AppError::invalid)?;
    let now = now_millis();
    let mut guard = lock(&state.lab);
    if let Some(existing) = guard.as_ref()
        && existing.expires_at > now
        && existing.target.address != target.address
    {
        return Err(AppError::invalid(format!(
            "the BLE lab session is already bound to {}; release it before selecting another device",
            existing.target.address
        )));
    }
    let focus = LabFocus {
        target,
        started_at: now,
        expires_at: now + LAB_FOCUS_TTL_MS,
    };
    let view = lab_view(&focus);
    *guard = Some(focus);
    Ok(view)
}

#[tauri::command]
pub fn ble_lab_release(state: State<'_, BleState>) -> Result<(), AppError> {
    lock(&state.lab).take();
    if let Some(active) = lock(&state.hfp).active.as_ref() {
        let _ = active.stop_tx.send(Some(false));
    }
    Ok(())
}

#[tauri::command]
pub fn ble_lab_state(state: State<'_, BleState>) -> Result<Option<BleLabView>, AppError> {
    Ok(active_lab(state.inner()))
}

#[tauri::command]
pub fn ble_cancel(state: State<'_, BleState>) -> Result<(), AppError> {
    let cancel = lock(&state.operation).cancel.clone();
    if let Some(cancel) = cancel {
        cancel.cancel();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_real_device(
    state: &BleState,
    store: &Store,
    settings: &SettingsStore,
    project_id: Option<&str>,
    address: String,
    address_type: String,
    kind: RunKind,
    model_id_override: Option<u32>,
    advertised_pairing_mode: Option<bool>,
    adapter_override: Option<String>,
) -> Result<BleRunView, AppError> {
    let mode = settings.get()?.safety_mode;
    check_safety_for_kind(kind, mode)?;
    let target = TargetInfo::new(&address, &address_type).map_err(AppError::invalid)?;
    if kind == RunKind::LabChain {
        require_lab_focus(state, &target)?;
    }
    let stored_device = device_from_store(store, &target.address)?;
    let model_id =
        model_id_override.or_else(|| stored_device.as_ref().and_then(|device| device.model_id));
    let model = if kind == RunKind::Passive {
        None
    } else {
        Some(resolve_model_material(model_id)?)
    };
    let pairing_mode = advertised_pairing_mode.unwrap_or_else(|| {
        stored_device
            .as_ref()
            .and_then(|device| parse_fast_pair_json(device.fast_pair_json.as_deref()))
            .map(|payload| payload.pairing_mode_advertised())
            .unwrap_or(false)
    });
    let adapter = match adapter_override.filter(|name| !name.trim().is_empty()) {
        Some(name) => name,
        None => bluez::first_adapter_name().await?,
    };
    let cancel = begin_operation(state, kind.as_str())?;
    let started_at = now_millis();
    let input = EngineInput {
        kind,
        target: target.clone(),
        model,
        advertised_model_id: model_id,
        advertised_pairing_mode: pairing_mode,
    };
    let scope = match kind {
        RunKind::Passive => LabScope::passive(),
        RunKind::Probe => LabScope::verify_only(),
        RunKind::LabChain => LabScope::lab_chain(),
    };
    let mut transport = BluezGattTransport::new(adapter.clone(), target.address.clone());
    let outcome = run_engine(
        &mut transport,
        &input,
        scope,
        &EngineTimeouts::default(),
        &cancel,
    )
    .await;
    end_operation(state);
    let bluez_version = bluez::version().await;
    store_run(
        store,
        project_id,
        &target,
        kind,
        mode,
        &outcome,
        Some(&adapter),
        bluez_version.as_deref(),
        started_at,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn ble_verify(
    state: State<'_, BleState>,
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    project_id: Option<String>,
    address: String,
    address_type: String,
    kind: String,
    model_id: Option<u32>,
    advertised_pairing_mode: Option<bool>,
    adapter: Option<String>,
) -> Result<BleRunView, AppError> {
    let kind = RunKind::parse(&kind)
        .ok_or_else(|| AppError::invalid("kind must be passive, probe or lab_chain"))?;
    run_real_device(
        state.inner(),
        store.inner(),
        settings.inner(),
        project_id.as_deref(),
        address,
        address_type,
        kind,
        model_id,
        advertised_pairing_mode,
        adapter,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn ble_sim_verify(
    state: State<'_, BleState>,
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    project_id: Option<String>,
    sim_session_id: String,
    kind: String,
) -> Result<BleRunView, AppError> {
    let kind = RunKind::parse(&kind)
        .ok_or_else(|| AppError::invalid("kind must be passive, probe or lab_chain"))?;
    let mode = settings.get()?.safety_mode;
    check_safety_for_kind(kind, mode)?;
    let (sim_view, public_key_xy) = simulator_metadata(state.inner(), &sim_session_id).await?;
    let target =
        TargetInfo::new(&sim_view.address, &sim_view.address_type).map_err(AppError::invalid)?;
    if kind == RunKind::LabChain {
        require_lab_focus(state.inner(), &target)?;
    }
    let socket = sim_view
        .socket
        .parse()
        .map_err(|_| AppError::new("simulator socket address is invalid"))?;
    let model = if kind == RunKind::Passive {
        None
    } else {
        Some(simulated_model_material(sim_view.model_id, public_key_xy))
    };
    let cancel = begin_operation(state.inner(), kind.as_str())?;
    let started_at = now_millis();
    let input = EngineInput {
        kind,
        target: target.clone(),
        model,
        advertised_model_id: Some(sim_view.model_id),
        advertised_pairing_mode: false,
    };
    let scope = match kind {
        RunKind::Passive => LabScope::passive(),
        RunKind::Probe => LabScope::verify_only(),
        RunKind::LabChain => LabScope::lab_chain(),
    };
    let mut transport = TcpGattTransport::new(socket);
    let outcome = run_engine(
        &mut transport,
        &input,
        scope,
        &EngineTimeouts::default(),
        &cancel,
    )
    .await;
    end_operation(state.inner());
    let adapter = format!("simulator:{}", sim_view.mode);
    store_run(
        store.inner(),
        project_id.as_deref(),
        &target,
        kind,
        mode,
        &outcome,
        Some(&adapter),
        None,
        started_at,
    )
    .await
}

#[tauri::command]
pub fn ble_runs(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<BleRunView>, AppError> {
    Ok(store
        .list_ble_runs(project_id.as_deref(), limit.unwrap_or(50))?
        .iter()
        .map(run_view)
        .collect())
}

#[tauri::command]
pub fn ble_run(store: State<'_, Store>, id: String) -> Result<BleRunView, AppError> {
    let record = store
        .get_ble_run(&id)?
        .ok_or_else(|| AppError::invalid(format!("unknown BLE run {id}")))?;
    Ok(run_view(&record))
}

#[tauri::command]
pub async fn ble_hfp_diagnostics(
    state: State<'_, BleState>,
    address: Option<String>,
) -> Result<HfpDiagnosticsView, AppError> {
    Ok(state.hfp_backend.diagnostics(address.as_deref()).await)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn ble_hfp_start(
    state: State<'_, BleState>,
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    project_id: Option<String>,
    address: String,
    address_type: String,
    duration_s: u64,
    keep: bool,
) -> Result<HfpCaptureView, AppError> {
    let duration_s = validate_capture_duration(duration_s).map_err(AppError::invalid)?;
    let target = TargetInfo::new(&address, &address_type).map_err(AppError::invalid)?;
    let snapshot = settings.get()?;
    let level = snapshot.ble_privacy_level;
    let lab_match = {
        let now = now_millis();
        let mut guard = lock(&state.lab);
        match guard.as_ref() {
            Some(focus) if focus.expires_at > now => focus.target.address == target.address,
            Some(_) => {
                guard.take();
                false
            }
            None => false,
        }
    };
    check_hfp_capture_scope(level, snapshot.safety_mode, lab_match).map_err(AppError::invalid)?;
    {
        let mut runtime = lock(&state.hfp);
        reap_finished_hfp(&mut runtime);
        if runtime.active.is_some() {
            return Err(AppError::invalid("an HFP AG capture is already running"));
        }
        runtime.error = None;
    }
    let project = project_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(SCRATCH_PROJECT_ID)
        .to_string();
    store
        .get_project(&project)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project}")))?;
    let mut diagnostics = state.hfp_backend.diagnostics(Some(&target.address)).await;
    let Some(card) = diagnostics
        .cards
        .iter()
        .find(|card| card.address == target.address)
        .cloned()
    else {
        return Err(AppError::invalid(
            diagnostics
                .verification_error
                .or(diagnostics.diagnostics_error)
                .unwrap_or_else(|| {
                    format!(
                        "no BlueZ audio card is present for {}; pair or connect an HFP AG target first",
                        mask_mac(&target.address)
                    )
                }),
        ));
    };
    let Some(profile) = card.ag_profile.clone() else {
        return Err(AppError::invalid(format!(
            "no available HFP Audio Gateway profile exists on {}; enable bluez5 hfp_ag in PipeWire/WirePlumber first",
            mask_node_address(&card.name)
        )));
    };
    if !diagnostics.capture_supported {
        if !diagnostics.target_ag_active {
            state
                .hfp_backend
                .set_card_profile(&card.name, &profile)
                .await
                .map_err(AppError::new)?;
            diagnostics = state.hfp_backend.diagnostics(Some(&target.address)).await;
        }
        if !diagnostics.capture_supported {
            return Err(AppError::invalid(
                diagnostics
                    .verification_error
                    .or(diagnostics.diagnostics_error)
                    .unwrap_or_else(|| {
                        "no verified bluez5 HFP Audio/Source for this target; refusing to record the host microphone or another source"
                            .to_string()
                    }),
            ));
        }
    }
    let Some(source_node) = diagnostics.target_source_node.clone() else {
        return Err(AppError::invalid(
            "no verified bluez5 HFP Audio/Source for this target; capture was not started",
        ));
    };
    let codec = diagnostics
        .target_codec
        .clone()
        .unwrap_or_else(|| "cvsd".to_string());
    let sample_rate_hz = diagnostics.target_sample_rate_hz.unwrap_or(16_000);
    let started_at = now_millis();
    let id = next_hfp_id(started_at);
    let (temp_path, _) = precreate_temp_capture(store.data_dir(), &id)?;
    let process = match state
        .hfp_backend
        .start_recorder(&source_node, sample_rate_hz, &temp_path)
        .await
    {
        Ok(process) => process,
        Err(error) => {
            let _ = std::fs::remove_file(&temp_path);
            return Err(AppError::new(error));
        }
    };
    let params = HfpCaptureParams {
        id,
        project_id: project,
        address: target.address.clone(),
        address_type: target.address_type.clone(),
        source_node,
        card: card.name.clone(),
        profile,
        codec,
        sample_rate_hz,
        privacy_level: level,
        keep_on_stop: keep,
        duration_s,
        started_at,
        expires_at: started_at + duration_s as i64 * 1000,
    };
    let view = params.view();
    let (stop_tx, stop_rx) = watch::channel(None::<bool>);
    let (done_tx, done_rx) = watch::channel(false);
    let result: Arc<Mutex<Option<Result<HfpRecordingView, String>>>> = Arc::new(Mutex::new(None));
    let result_slot = result.clone();
    let store_clone = store.inner().clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(duration_s);
    tokio::spawn(async move {
        let outcome =
            run_capture_session(store_clone, params, temp_path, process, stop_rx, deadline).await;
        *lock(&result_slot) = Some(outcome);
        let _ = done_tx.send(true);
    });
    lock(&state.hfp).active = Some(HfpActive {
        view: view.clone(),
        stop_tx,
        done_rx,
        result,
    });
    Ok(view)
}

#[tauri::command]
pub async fn ble_hfp_stop(
    state: State<'_, BleState>,
    keep: bool,
) -> Result<HfpRecordingView, AppError> {
    let Some(active) = lock(&state.hfp).active.take() else {
        return Err(AppError::invalid("no HFP AG capture is running"));
    };
    if !*active.done_rx.borrow() {
        let _ = active.stop_tx.send(Some(keep));
        let mut done = active.done_rx.clone();
        tokio::time::timeout(Duration::from_secs(8), done.changed())
            .await
            .map_err(|_| AppError::new("HFP AG capture did not stop in time"))?
            .map_err(|_| AppError::new("HFP AG capture signal channel closed"))?;
    }
    let outcome = lock(&active.result).take();
    match outcome {
        Some(Ok(recording)) => {
            let mut runtime = lock(&state.hfp);
            runtime.last = Some(recording.clone());
            runtime.error = None;
            Ok(recording)
        }
        Some(Err(error)) => {
            lock(&state.hfp).error = Some(error.clone());
            Err(AppError::new(error))
        }
        None => {
            let error = "HFP AG capture stopped without a result".to_string();
            lock(&state.hfp).error = Some(error.clone());
            Err(AppError::new(error))
        }
    }
}

#[tauri::command]
pub fn ble_hfp_state(state: State<'_, BleState>) -> Result<HfpStateView, AppError> {
    let mut runtime = lock(&state.hfp);
    reap_finished_hfp(&mut runtime);
    Ok(HfpStateView {
        active: runtime.active.as_ref().map(|active| active.view.clone()),
        last: runtime.last.clone(),
        error: runtime.error.clone(),
    })
}

#[tauri::command]
pub fn ble_hfp_recordings(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<HfpRecordingView>, AppError> {
    Ok(store
        .list_ble_hfp_recordings(project_id.as_deref(), limit.unwrap_or(50))?
        .iter()
        .map(recording_view)
        .collect())
}

#[tauri::command]
pub fn ble_hfp_delete(
    store: State<'_, Store>,
    state: State<'_, BleState>,
    id: String,
) -> Result<HfpRecordingView, AppError> {
    let record = store
        .get_ble_hfp_recording(&id)?
        .ok_or_else(|| AppError::invalid(format!("unknown HFP recording {id}")))?;
    if record.deleted {
        return Ok(recording_view(&record));
    }
    if let Some(file_name) = &record.file_name {
        let path = recording_path(store.data_dir(), file_name)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    store.mark_ble_hfp_recording_deleted(&id)?;
    let updated = store
        .get_ble_hfp_recording(&id)?
        .ok_or_else(|| AppError::invalid(format!("unknown HFP recording {id}")))?;
    let view = recording_view(&updated);
    let mut runtime = lock(&state.hfp);
    if runtime.last.as_ref().is_some_and(|last| last.id == id) {
        runtime.last = Some(view.clone());
    }
    Ok(view)
}

#[tauri::command]
pub async fn ble_hfp_upload(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    id: String,
    endpoint: String,
    confirmed: bool,
) -> Result<HfpUploadView, AppError> {
    let snapshot = settings.get()?;
    let endpoint = validate_upload_request(
        snapshot.ble_privacy_level,
        snapshot.safety_mode,
        confirmed,
        &endpoint,
    )
    .map_err(AppError::invalid)?;
    let host = upload_host(&endpoint);
    let record = store
        .get_ble_hfp_recording(&id)?
        .ok_or_else(|| AppError::invalid(format!("unknown HFP recording {id}")))?;
    if !record.kept || record.deleted {
        return Err(AppError::invalid(
            "only a kept, non-deleted HFP recording can be uploaded",
        ));
    }
    let Some(file_name) = record.file_name.clone() else {
        return Err(AppError::invalid("HFP recording has no stored file"));
    };
    let bytes = decode_recording_for_upload(store.data_dir(), &file_name, record.encrypted)?;
    let upload_dir = store.data_dir().join("ble").join("hfp").join("uploads");
    create_private_dir(&upload_dir)?;
    let temp_name = format!("upload-{}.wav", next_hfp_id(now_millis()));
    let temp_path = upload_dir.join(temp_name);
    write_private_new(&temp_path, &bytes)?;
    let result = upload_file(&endpoint, &temp_path).await;
    let _ = std::fs::remove_file(&temp_path);
    let at = now_millis();
    match result {
        Ok(()) => {
            store.update_ble_hfp_upload(&id, "uploaded", Some(&host), at)?;
            let updated = store
                .get_ble_hfp_recording(&id)?
                .ok_or_else(|| AppError::invalid(format!("unknown HFP recording {id}")))?;
            Ok(HfpUploadView {
                recording: recording_view(&updated),
                uploaded: true,
                host: host.clone(),
                message: format!("Recording uploaded once to {host} over HTTPS."),
            })
        }
        Err(error) => {
            let _ = store.update_ble_hfp_upload(&id, "failed", Some(&host), at);
            Err(AppError::new(format!(
                "HFP upload to {host} failed: {}; failure recorded, no retry was sent",
                error.message
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::engine::{EngineOutcome, Verdict};

    #[test]
    fn safety_levels_gate_passive_probe_and_lab_chain() {
        assert!(check_safety_for_kind(RunKind::Passive, SafetyMode::Safe).is_ok());
        assert!(check_safety_for_kind(RunKind::Probe, SafetyMode::Safe).is_err());
        assert!(check_safety_for_kind(RunKind::Probe, SafetyMode::Intrusive).is_ok());
        assert!(check_safety_for_kind(RunKind::Probe, SafetyMode::Destructive).is_ok());
        for mode in [SafetyMode::Safe, SafetyMode::Intrusive] {
            let error = check_safety_for_kind(RunKind::LabChain, mode).expect_err("blocked");
            assert!(error.message.contains("Destructive"));
        }
        assert!(check_safety_for_kind(RunKind::LabChain, SafetyMode::Destructive).is_ok());
        assert_eq!(required_mode_for_kind(RunKind::Passive), SafetyMode::Safe);
        assert_eq!(
            required_mode_for_kind(RunKind::Probe),
            SafetyMode::Intrusive
        );
        assert_eq!(
            required_mode_for_kind(RunKind::LabChain),
            SafetyMode::Destructive
        );
    }

    #[test]
    fn lab_focus_is_single_target_and_expires() {
        let state = BleState::new();
        let now = now_millis();
        let first = TargetInfo::new("02:aa:bb:cc:dd:01", "public").expect("target");
        let second = TargetInfo::new("02:aa:bb:cc:dd:02", "public").expect("target");
        *lock(&state.lab) = Some(LabFocus {
            target: first.clone(),
            started_at: now,
            expires_at: now + 60_000,
        });
        assert!(require_lab_focus(&state, &first).is_ok());
        assert!(require_lab_focus(&state, &second).is_err());
        *lock(&state.lab) = Some(LabFocus {
            target: first.clone(),
            started_at: now - 120_000,
            expires_at: now - 1_000,
        });
        assert!(require_lab_focus(&state, &first).is_err());
        assert!(lock(&state.lab).is_none());
    }

    #[test]
    fn safety_drop_cancels_operations_and_clears_lab_focus() {
        let state = BleState::new();
        let cancel = begin_operation(&state, "probe").expect("operation");
        let target = TargetInfo::new("02:aa:bb:cc:dd:01", "public").expect("target");
        let now = now_millis();
        *lock(&state.lab) = Some(LabFocus {
            target,
            started_at: now,
            expires_at: now + 60_000,
        });
        drop_for_safety(&state);
        assert!(cancel.is_cancelled());
        assert!(lock(&state.lab).is_none());
        end_operation(&state);
    }

    #[test]
    fn privacy_change_and_safety_drop_cancel_active_hfp_capture() {
        let state = BleState::new();
        let (stop_tx, stop_rx) = watch::channel(None::<bool>);
        let (_done_tx, done_rx) = watch::channel(false);
        let view = HfpCaptureParams {
            id: "hfp-gate-1".to_string(),
            project_id: "scratch".to_string(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            address_type: "random".to_string(),
            source_node: "bluez_input.AA_BB_CC_DD_EE_FF.0".to_string(),
            card: "bluez_card.AA_BB_CC_DD_EE_FF".to_string(),
            profile: "headset-audio-gateway".to_string(),
            codec: "msbc".to_string(),
            sample_rate_hz: 16_000,
            privacy_level: crate::settings::BlePrivacyLevel::C,
            keep_on_stop: true,
            duration_s: 30,
            started_at: 1_000,
            expires_at: 31_000,
        }
        .view();
        *lock(&state.hfp) = HfpRuntime {
            active: Some(HfpActive {
                view,
                stop_tx,
                done_rx,
                result: Arc::new(Mutex::new(None)),
            }),
            last: None,
            error: None,
        };
        on_privacy_level_change(&state);
        assert_eq!(*stop_rx.borrow(), Some(false));
        drop(state);

        let state = BleState::new();
        let (stop_tx, stop_rx) = watch::channel(None::<bool>);
        let (_done_tx, done_rx) = watch::channel(false);
        let view = HfpCaptureParams {
            id: "hfp-gate-2".to_string(),
            project_id: "scratch".to_string(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            address_type: "random".to_string(),
            source_node: "bluez_input.AA_BB_CC_DD_EE_FF.0".to_string(),
            card: "bluez_card.AA_BB_CC_DD_EE_FF".to_string(),
            profile: "headset-audio-gateway".to_string(),
            codec: "msbc".to_string(),
            sample_rate_hz: 16_000,
            privacy_level: crate::settings::BlePrivacyLevel::A,
            keep_on_stop: false,
            duration_s: 30,
            started_at: 1_000,
            expires_at: 31_000,
        }
        .view();
        *lock(&state.hfp) = HfpRuntime {
            active: Some(HfpActive {
                view,
                stop_tx,
                done_rx,
                result: Arc::new(Mutex::new(None)),
            }),
            last: None,
            error: None,
        };
        drop_for_safety(&state);
        assert_eq!(*stop_rx.borrow(), Some(false));
    }

    #[test]
    fn filter_check_never_persists_and_rejects_bad_hex() {
        let filter = crate::ble::adv::bloom_filter(
            &[[
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]],
            [0xc7, 0xc8],
        );
        let matched = ble_filter_check(
            "11223344556677889900aabbccddeeff".to_string(),
            "c7c8".to_string(),
            crate::ble::adv::hex_encode(&filter),
        )
        .expect("check");
        assert!(matched.matched);
        assert!(matched.caveat.contains("probabilistic"));
        assert!(
            ble_filter_check("zz".to_string(), "c7c8".to_string(), "020c802a".to_string()).is_err()
        );
    }

    #[test]
    fn device_and_run_views_parse_stored_json_and_mask_addresses() {
        let record = BleDeviceRecord {
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            address_type: "random".to_string(),
            name: Some("Buds".to_string()),
            model_id: Some(1917389),
            first_seen: 1,
            last_seen: 2,
            rssi: Some(-45),
            tx_power: Some(-4),
            connectable: Some(true),
            scannable: Some(false),
            fast_pair_json: Some(
                serde_json::to_string(&FastPairPayload::Discoverable { model_id: 1917389 })
                    .expect("json"),
            ),
            service_data_json: "{\"0000fe2c-0000-1000-8000-00805f9b34fb\":\"1d41cd\"}".to_string(),
            manufacturer_data_json: "{}".to_string(),
            uuids_json: "[]".to_string(),
            raw_hex: "020106".to_string(),
        };
        let view = device_view(&record);
        assert_eq!(view.model_name.as_deref(), Some("JBL Clip 5"));
        assert!(view.model_has_public_key);
        assert!(view.fast_pair.is_some());
        assert_eq!(view.service_data.len(), 1);

        let run = BleRunRecord {
            id: "ble-run-1".to_string(),
            project_id: "scratch".to_string(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            address_type: "random".to_string(),
            kind: "probe".to_string(),
            mode: "intrusive".to_string(),
            verdict: "vulnerable".to_string(),
            reason: "accepted".to_string(),
            evidence_json: serde_json::to_string(
                &EngineOutcome {
                    verdict: Verdict::Vulnerable,
                    reason: "accepted".to_string(),
                    evidence: RunEvidence::default(),
                }
                .evidence,
            )
            .expect("evidence"),
            adapter: Some("simulator:vulnerable".to_string()),
            bluez_version: None,
            model_id: Some(1917389),
            model_name: Some("JBL Clip 5".to_string()),
            started_at: 10,
            finished_at: 20,
        };
        let run = run_view(&run);
        assert_eq!(run.address_masked, "AA:BB:CC:**:**:**");
        assert_eq!(run.verdict, "vulnerable");
    }
}

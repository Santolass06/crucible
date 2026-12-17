use std::collections::HashSet;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
use tauri::State;

use crate::cve::{self, CveEntry, CvePack, CveVariant};
use crate::error::AppError;
use crate::settings::{SafetyMode, SettingsStore};
use crate::storage::{
    self, AuditCheck, AuditDevice, AuditEvent, AuditFinding, AuditLevel, AuditObservation,
    AuditRecord, AuditStatus, AuditSummary, CveConfidence, CveStatus, JobRecord, JobStatus,
    SCRATCH_PROJECT_ID, Store,
};

pub mod fingerprint;
pub mod link;
pub mod mdns;
pub mod onvif;
pub mod policy;
pub mod report;
pub mod scope;
pub mod smb;

const MAX_SELECTED_DEVICES: usize = 256;
const FINGERPRINT_CONCURRENCY: usize = 2;
const INTRUSIVE_CONCURRENCY: usize = 1;
const UPNP_PATIENCE: Duration = Duration::from_millis(1500);
const MDNS_PATIENCE: Duration = Duration::from_millis(1500);
const ONVIF_PATIENCE: Duration = Duration::from_millis(1500);

fn link_aborted(cancelled: &AtomicBool, before: &scope::LinkState) -> bool {
    cancelled.load(Ordering::Acquire)
        || scope::link_changed(
            before,
            &scope::read_link_state(&before.interface, before.gateway),
        )
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditScopeView {
    pub candidates: Vec<scope::ScopeCandidate>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default)]
pub struct AuditGate {
    running: Arc<AtomicBool>,
}

pub struct AuditGuard {
    running: Arc<AtomicBool>,
}

impl Drop for AuditGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
    }
}

impl AuditGate {
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn try_start(&self) -> Option<AuditGuard> {
        self.running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| AuditGuard {
                running: Arc::clone(&self.running),
            })
    }
}

static ID_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn next_id(prefix: &str, at: i64) -> String {
    format!(
        "{prefix}-{at:x}-{:x}",
        ID_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

#[derive(Debug)]
struct DiscoveryRecord {
    ip: std::net::Ipv4Addr,
    mac: Option<String>,
    hostname: Option<String>,
    vendor: Option<String>,
    sources: Vec<String>,
    is_gateway: bool,
    is_self: bool,
}

#[derive(Debug)]
struct ConfigFindingSpec<'a> {
    source_key: &'a str,
    category: &'a str,
    severity: &'a str,
    title: &'a str,
    evidence: &'a str,
    remediation: &'a str,
    exposure: &'a str,
    kev: bool,
}

#[derive(Debug)]
struct DeviceScan {
    device: AuditDevice,
    observations: Vec<AuditObservation>,
    checks: Vec<AuditCheck>,
    findings: Vec<AuditFinding>,
    notes: Vec<String>,
}

#[tauri::command]
pub async fn audit_scope() -> Result<AuditScopeView, AppError> {
    let view = scope::probe().await?;
    Ok(AuditScopeView {
        candidates: view.candidates,
        notes: view.notes,
    })
}

#[tauri::command]
pub async fn audit_start(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    gate: State<'_, AuditGate>,
    project_id: Option<String>,
    subnet: String,
    level: AuditLevel,
    attestation: bool,
) -> Result<AuditRecord, AppError> {
    let _guard = gate
        .try_start()
        .ok_or_else(|| AppError::invalid("an audit is already running"))?;
    if !attestation {
        return Err(AppError::invalid(
            "the ownership attestation is required before an audit starts",
        ));
    }
    let current = settings.get()?;
    let mode = current.safety_mode;
    if level.rank() > mode.rank() {
        return Err(AppError::invalid(format!(
            "the {} audit level is above the current {} Safety Mode",
            level.as_str(),
            mode.as_str()
        )));
    }
    if level == AuditLevel::Destructive {
        return Err(AppError::invalid(
            "no reviewed destructive home-audit checks are shipped; use Safe or Intrusive",
        ));
    }
    let audit_scope = scope::resolve(&subnet).await?;
    let project_id = resolve_project(store.inner(), settings.inner(), project_id)?;
    let started_at = storage::now_millis();
    let audit_id = next_id("audit", started_at);
    let link_before = scope::read_link_state(&audit_scope.interface, audit_scope.gateway);
    let (devices, notes) = discover_devices(&audit_scope, &audit_id, started_at).await?;
    let link_after = scope::read_link_state(&audit_scope.interface, audit_scope.gateway);
    let link_lost = scope::link_changed(&link_before, &link_after);
    let pack = cve::active_pack(store.inner())?.pack;
    let status = if link_lost {
        AuditStatus::AbortedLinkLost
    } else {
        AuditStatus::Review
    };
    let abort_reason = link_lost
        .then(|| "the audit interface or default gateway changed during discovery".to_string());
    let record = AuditRecord {
        id: audit_id.clone(),
        project_id,
        interface: audit_scope.interface.clone(),
        subnet: audit_scope.cidr(),
        gateway: audit_scope.gateway.map(|gateway| gateway.to_string()),
        level,
        global_mode_start: mode,
        global_mode_end: link_lost.then_some(mode),
        status,
        abort_reason: abort_reason.clone(),
        attestation_at: started_at,
        pack_version: pack.pack_version.clone(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        started_at,
        finished_at: link_lost.then_some(storage::now_millis()),
        retest_of: None,
        devices: Vec::new(),
        observations: Vec::new(),
        checks: Vec::new(),
        findings: Vec::new(),
        events: Vec::new(),
    };
    store.create_audit(&record, &devices)?;
    store.insert_audit_event(&AuditEvent {
        id: next_id("event", started_at),
        audit_id: audit_id.clone(),
        kind: "created".to_string(),
        payload: serde_json::json!({
            "devices": devices.len(),
            "notes": notes,
            "attestation": true,
            "level": level.as_str(),
            "mode": mode.as_str(),
        })
        .to_string(),
        at: started_at,
    })?;
    if link_lost {
        store.insert_audit_event(&AuditEvent {
            id: next_id("event", storage::now_millis()),
            audit_id: audit_id.clone(),
            kind: "link_lost".to_string(),
            payload: serde_json::json!({ "stage": "discovery" }).to_string(),
            at: storage::now_millis(),
        })?;
    }
    let finished_at = storage::now_millis();
    let summary = format!(
        "audit discovery finished\nsubnet: {}\ninterface: {}\ndevices: {}\nnotes: {}\n",
        audit_scope.cidr(),
        audit_scope.interface,
        devices.len(),
        notes.join("; ")
    );
    let _ = record_audit_job(
        store.inner(),
        &record.project_id,
        &audit_id,
        "discovery",
        vec!["discover".to_string(), audit_scope.cidr()],
        if link_lost {
            JobStatus::Cancelled
        } else {
            JobStatus::Exited
        },
        &summary,
        started_at,
        finished_at,
    );
    load_audit(store.inner(), &audit_id)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn audit_scan(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    gate: State<'_, AuditGate>,
    audit_id: String,
    device_ids: Vec<String>,
    intrusive_device_ids: Option<Vec<String>>,
) -> Result<AuditRecord, AppError> {
    let _guard = gate
        .try_start()
        .ok_or_else(|| AppError::invalid("an audit is already running"))?;
    let current = settings.get()?;
    let mode = current.safety_mode;
    let audit = load_audit(store.inner(), &audit_id)?;
    if audit.status == AuditStatus::Running {
        return Err(AppError::invalid("the audit is already running"));
    }
    if audit.level.rank() > mode.rank() {
        store.update_audit_status(
            &audit_id,
            AuditStatus::AbortedScope,
            Some("the global Safety Mode was lowered below the audit level"),
            Some(mode),
            Some(storage::now_millis()),
        )?;
        return Err(AppError::invalid(
            "the global Safety Mode is below the audit level",
        ));
    }
    if audit.level == AuditLevel::Destructive {
        return Err(AppError::invalid(
            "no reviewed destructive home-audit checks are shipped; use Safe or Intrusive",
        ));
    }
    let audit_scope = scope::resolve(&audit.subnet).await?;
    let observed_gateway = audit_scope.gateway.map(|gateway| gateway.to_string());
    if audit_scope.interface != audit.interface || observed_gateway != audit.gateway {
        let reason = "the interface or default gateway changed since the audit was created";
        store.update_audit_status(
            &audit_id,
            AuditStatus::AbortedScope,
            Some(reason),
            Some(mode),
            Some(storage::now_millis()),
        )?;
        insert_event(
            store.inner(),
            &audit_id,
            "scope_changed",
            serde_json::json!({ "reason": reason }),
        )?;
        return Err(AppError::invalid(reason));
    }
    if device_ids.len() > MAX_SELECTED_DEVICES {
        return Err(AppError::invalid(format!(
            "at most {MAX_SELECTED_DEVICES} devices may be selected"
        )));
    }
    let selected: HashSet<&str> = device_ids.iter().map(String::as_str).collect();
    if selected.is_empty() {
        return Err(AppError::invalid("select at least one device to check"));
    }
    let intrusive_list = intrusive_device_ids.unwrap_or_default();
    if audit.level != AuditLevel::Intrusive && !intrusive_list.is_empty() {
        return Err(AppError::invalid(
            "intrusive checks require an intrusive audit level and global Safety Mode",
        ));
    }
    let intrusive: HashSet<&str> = intrusive_list.iter().map(String::as_str).collect();
    if intrusive.len() > MAX_SELECTED_DEVICES || intrusive.iter().any(|id| !selected.contains(id)) {
        return Err(AppError::invalid(
            "intrusive opt-in devices must be a subset of the selected devices",
        ));
    }
    let known: HashSet<&str> = audit
        .devices
        .iter()
        .map(|device| device.id.as_str())
        .collect();
    if selected.iter().any(|id| !known.contains(id)) {
        return Err(AppError::invalid(
            "a selected device does not belong to this audit",
        ));
    }
    let mut updated_devices = Vec::with_capacity(audit.devices.len());
    for device in &audit.devices {
        let ip: Ipv4Addr = device
            .ip
            .parse()
            .map_err(|_| AppError::invalid("audit device address is invalid"))?;
        if selected.contains(device.id.as_str()) && !audit_scope.contains(ip) {
            return Err(AppError::invalid(
                "a selected device is outside the audit subnet",
            ));
        }
        if intrusive.contains(device.id.as_str()) && device.is_self {
            return Err(AppError::invalid(
                "the audit host cannot receive intrusive checks",
            ));
        }
        let mut updated = device.clone();
        updated.included = selected.contains(device.id.as_str());
        updated.intrusive = audit.level == AuditLevel::Intrusive
            && updated.included
            && intrusive.contains(device.id.as_str());
        store.update_audit_device(&updated)?;
        updated_devices.push(updated);
    }
    let selected_devices = selected_device_clones(&updated_devices, &selected);
    let intrusive_count = selected_devices
        .iter()
        .filter(|device| device.intrusive)
        .count();
    store.update_audit_status(&audit_id, AuditStatus::Running, None, Some(mode), None)?;
    insert_event(
        store.inner(),
        &audit_id,
        "scan_started",
        serde_json::json!({
            "selected": selected_devices.len(),
            "intrusive": intrusive_count,
            "level": audit.level.as_str(),
        }),
    )?;

    let previous_for_retest = audit
        .retest_of
        .as_deref()
        .map(|previous_id| load_audit(store.inner(), previous_id))
        .transpose()?;
    let link_before = scope::read_link_state(&audit_scope.interface, audit_scope.gateway);
    let cancelled = Arc::new(AtomicBool::new(false));
    let _monitor = link::LinkMonitor::start(
        &audit_scope.interface,
        audit_scope.gateway,
        link_before.clone(),
        Arc::clone(&cancelled),
    );
    let (upnp, mdns_devices, onvif_discovered) = tokio::join!(
        spawn_upnp(&audit_scope),
        spawn_mdns(&audit_scope),
        spawn_onvif(&audit_scope)
    );
    let pack = cve::active_pack(store.inner())?.pack;
    let settings_store = settings.inner().clone();
    let mut link_lost = link_aborted(&cancelled, &link_before);
    let mut notes: Vec<String> = Vec::new();
    let concurrency = if audit.level == AuditLevel::Intrusive {
        INTRUSIVE_CONCURRENCY
    } else {
        FINGERPRINT_CONCURRENCY
    };

    'batches: for batch in selected_devices.chunks(concurrency) {
        if link_aborted(&cancelled, &link_before) {
            link_lost = true;
            break;
        }
        let mut tasks = tokio::task::JoinSet::new();
        for device in batch {
            let scope = audit_scope.clone();
            let device = device.clone();
            let upnp = upnp.clone();
            let mdns_devices = mdns_devices.clone();
            let onvif_discovered = onvif_discovered.clone();
            let pack = pack.clone();
            let settings = settings_store.clone();
            let audit_id = audit_id.clone();
            let cancelled = Arc::clone(&cancelled);
            tasks.spawn_blocking(move || {
                scan_device(
                    &scope,
                    device,
                    &upnp,
                    &mdns_devices,
                    &onvif_discovered,
                    &pack,
                    audit.level,
                    &settings,
                    &audit_id,
                    &cancelled,
                )
            });
        }
        let mut scans = Vec::new();
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(scan)) => scans.push(scan),
                Ok(Err(error)) => notes.push(error.message),
                Err(error) => notes.push(format!("a device task failed: {error}")),
            }
        }
        if link_aborted(&cancelled, &link_before) {
            link_lost = true;
            break 'batches;
        }
        for mut scan in scans {
            if let Some(previous) = &previous_for_retest {
                attach_retest_references(previous, &mut scan);
            }
            persist_scan(store.inner(), &audit_id, scan)?;
        }
    }
    drop(_monitor);

    let finished_at = storage::now_millis();
    let live_mode = settings_store
        .get()
        .map(|settings| settings.safety_mode)
        .unwrap_or(SafetyMode::Safe);
    if link_lost {
        let reason = "the audit interface or default gateway changed during the scan";
        store.update_audit_status(
            &audit_id,
            AuditStatus::AbortedLinkLost,
            Some(reason),
            Some(live_mode),
            Some(finished_at),
        )?;
        insert_event(
            store.inner(),
            &audit_id,
            "link_lost",
            serde_json::json!({ "notes": notes, "reason": reason }),
        )?;
    } else {
        store.update_audit_status(
            &audit_id,
            AuditStatus::Completed,
            None,
            Some(live_mode),
            Some(finished_at),
        )?;
        if let Some(previous) = &previous_for_retest {
            reconcile_retest(store.inner(), &audit_id, previous)?;
        }
        insert_event(
            store.inner(),
            &audit_id,
            "scan_completed",
            serde_json::json!({
                "notes": notes,
                "devices": selected_devices.len(),
                "intrusive": intrusive_count,
                "upnp": upnp.len(),
                "mdns": mdns_devices.len(),
                "onvif": onvif_discovered.len(),
            }),
        )?;
    }
    let final_audit = load_audit(store.inner(), &audit_id)?;
    let summary = format!(
        "audit scan {}\nsubnet: {}\nlevel: {}\nselected: {}\nintrusive: {}\nstatus: {}\nchecks: {}\nfindings: {}\nnotes: {}\n",
        audit_id,
        audit.subnet,
        audit.level.as_str(),
        selected_devices.len(),
        intrusive_count,
        final_audit.status.as_str(),
        final_audit.checks.len(),
        final_audit.findings.len(),
        notes.join("; ")
    );
    let _ = record_audit_job(
        store.inner(),
        &audit.project_id,
        &audit_id,
        "scan",
        vec![
            "scan".to_string(),
            audit.subnet.clone(),
            format!("devices={}", selected_devices.len()),
        ],
        if link_lost {
            JobStatus::Cancelled
        } else {
            JobStatus::Exited
        },
        &summary,
        final_audit
            .events
            .iter()
            .find(|event| event.kind == "scan_started")
            .map(|event| event.at)
            .unwrap_or(final_audit.started_at),
        finished_at,
    );
    Ok(final_audit)
}

#[tauri::command]
pub async fn audit_retest(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    gate: State<'_, AuditGate>,
    audit_id: String,
    attestation: bool,
) -> Result<AuditRecord, AppError> {
    let _guard = gate
        .try_start()
        .ok_or_else(|| AppError::invalid("an audit is already running"))?;
    if !attestation {
        return Err(AppError::invalid(
            "the ownership attestation is required before a retest starts",
        ));
    }
    let mode = settings.get()?.safety_mode;
    let previous = load_audit(store.inner(), &audit_id)?;
    if previous.level == AuditLevel::Destructive {
        return Err(AppError::invalid(
            "no reviewed destructive home-audit checks are shipped",
        ));
    }
    if previous.level.rank() > mode.rank() {
        return Err(AppError::invalid(format!(
            "the retest level {} is above the current {} Safety Mode",
            previous.level.as_str(),
            mode.as_str()
        )));
    }
    let audit_scope = scope::resolve(&previous.subnet).await?;
    let observed_gateway = audit_scope.gateway.map(|gateway| gateway.to_string());
    if audit_scope.interface != previous.interface || observed_gateway != previous.gateway {
        return Err(AppError::invalid(
            "the interface or default gateway changed since the earlier audit",
        ));
    }
    let started_at = storage::now_millis();
    let audit_id = next_id("audit", started_at);
    let link_before = scope::read_link_state(&audit_scope.interface, audit_scope.gateway);
    let (mut devices, notes) = discover_devices(&audit_scope, &audit_id, started_at).await?;
    let link_after = scope::read_link_state(&audit_scope.interface, audit_scope.gateway);
    let link_lost = scope::link_changed(&link_before, &link_after);
    for device in &mut devices {
        if let Some(prior) = previous
            .devices
            .iter()
            .find(|prior| identity_matches(device, prior))
        {
            device.critical = prior.critical;
            device.spare = prior.spare;
            if !device.is_self {
                device.included = prior.included;
                device.intrusive = prior.intrusive;
            }
        } else if !device.is_gateway && !device.is_self {
            device.included = false;
            device.intrusive = false;
        }
    }
    let pack = cve::active_pack(store.inner())?.pack;
    let status = if link_lost {
        AuditStatus::AbortedLinkLost
    } else {
        AuditStatus::Review
    };
    let abort_reason = link_lost
        .then(|| "the audit interface or default gateway changed during discovery".to_string());
    let record = AuditRecord {
        id: audit_id.clone(),
        project_id: previous.project_id.clone(),
        interface: audit_scope.interface.clone(),
        subnet: audit_scope.cidr(),
        gateway: audit_scope.gateway.map(|gateway| gateway.to_string()),
        level: previous.level,
        global_mode_start: mode,
        global_mode_end: link_lost.then_some(mode),
        status,
        abort_reason: abort_reason.clone(),
        attestation_at: started_at,
        pack_version: pack.pack_version.clone(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        started_at,
        finished_at: link_lost.then_some(storage::now_millis()),
        retest_of: Some(previous.id.clone()),
        devices: Vec::new(),
        observations: Vec::new(),
        checks: Vec::new(),
        findings: Vec::new(),
        events: Vec::new(),
    };
    store.create_audit(&record, &devices)?;
    store.insert_audit_event(&AuditEvent {
        id: next_id("event", started_at),
        audit_id: audit_id.clone(),
        kind: "created".to_string(),
        payload: serde_json::json!({
            "devices": devices.len(),
            "notes": notes,
            "attestation": true,
            "level": previous.level.as_str(),
            "mode": mode.as_str(),
            "retestOf": previous.id,
        })
        .to_string(),
        at: started_at,
    })?;
    insert_event(
        store.inner(),
        &audit_id,
        "retest_started",
        serde_json::json!({ "previous": previous.id }),
    )?;
    if link_lost {
        insert_event(
            store.inner(),
            &audit_id,
            "link_lost",
            serde_json::json!({ "stage": "discovery" }),
        )?;
    }
    let finished_at = storage::now_millis();
    let summary = format!(
        "audit retest discovery finished\nsubnet: {}\ninterface: {}\nprevious: {}\ndevices: {}\nnotes: {}\n",
        audit_scope.cidr(),
        audit_scope.interface,
        previous.id,
        devices.len(),
        notes.join("; ")
    );
    let _ = record_audit_job(
        store.inner(),
        &record.project_id,
        &audit_id,
        "discovery",
        vec![
            "retest".to_string(),
            previous.id.clone(),
            audit_scope.cidr(),
        ],
        if link_lost {
            JobStatus::Cancelled
        } else {
            JobStatus::Exited
        },
        &summary,
        started_at,
        finished_at,
    );
    load_audit(store.inner(), &audit_id)
}

#[tauri::command]
pub fn audit_get(store: State<'_, Store>, audit_id: String) -> Result<AuditRecord, AppError> {
    load_audit(store.inner(), &audit_id)
}

#[tauri::command]
pub fn audit_list(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<AuditSummary>, AppError> {
    store.list_audits(project_id.as_deref(), limit.unwrap_or(20))
}

#[tauri::command]
pub fn audit_delete(store: State<'_, Store>, audit_id: String) -> Result<(), AppError> {
    store.delete_audit(&audit_id)
}

#[tauri::command]
pub fn audit_report(
    store: State<'_, Store>,
    audit_id: String,
    format: String,
    redacted: bool,
) -> Result<report::AuditReportView, AppError> {
    let audit = load_audit(store.inner(), &audit_id)?;
    let built = report::build(&audit, &format, redacted)?;
    let path = write_report_file(store.reports_dir(), &audit.id, redacted, &built)?;
    insert_event(
        store.inner(),
        &audit_id,
        "report_generated",
        serde_json::json!({
            "format": built.format,
            "redacted": redacted,
            "path": path.display().to_string(),
        }),
    )?;
    Ok(report::AuditReportView {
        audit_id,
        format: built.format,
        redacted,
        path: path.display().to_string(),
        content: built.content,
    })
}

fn write_report_file(
    reports_dir: &std::path::Path,
    audit_id: &str,
    redacted: bool,
    built: &report::BuiltReport,
) -> Result<std::path::PathBuf, AppError> {
    crate::storage::create_private_dir(reports_dir)?;
    let filename = format!(
        "audit-{}-{}-{}.{}",
        safe_stem(audit_id),
        if redacted { "share" } else { "local" },
        storage::now_millis(),
        built.extension
    );
    let path = reports_dir.join(filename);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    use std::io::Write;
    file.write_all(built.content.as_bytes())?;
    file.flush()?;
    Ok(path)
}

fn resolve_project(
    store: &Store,
    settings: &SettingsStore,
    requested: Option<String>,
) -> Result<String, AppError> {
    if let Some(project_id) = requested {
        store
            .get_project(&project_id)?
            .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
        return Ok(project_id);
    }
    if let Some(project_id) = settings.get()?.active_project_id
        && store.get_project(&project_id)?.is_some()
    {
        return Ok(project_id);
    }
    Ok(SCRATCH_PROJECT_ID.to_string())
}

fn load_audit(store: &Store, audit_id: &str) -> Result<AuditRecord, AppError> {
    store
        .get_audit(audit_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown audit: {audit_id}")))
}

fn insert_event(
    store: &Store,
    audit_id: &str,
    kind: &str,
    payload: serde_json::Value,
) -> Result<(), AppError> {
    let at = storage::now_millis();
    store.insert_audit_event(&AuditEvent {
        id: next_id("event", at),
        audit_id: audit_id.to_string(),
        kind: kind.to_string(),
        payload: payload.to_string(),
        at,
    })
}

#[allow(clippy::too_many_arguments)]
fn record_audit_job(
    store: &Store,
    project_id: &str,
    audit_id: &str,
    stage: &str,
    args: Vec<String>,
    status: JobStatus,
    stdout: &str,
    started_at: i64,
    finished_at: i64,
) -> Result<(), AppError> {
    let job_id = next_id("job", started_at);
    let mut job = JobRecord::with_id(job_id.clone(), project_id, "crucible-audit", args, None)
        .in_audit(audit_id, stage);
    job.status = status;
    job.exit_code = (status == JobStatus::Exited).then_some(0);
    job.started_at = started_at;
    job.finished_at = Some(finished_at);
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
    Ok(())
}

async fn spawn_upnp(audit_scope: &scope::AuditScope) -> Vec<fingerprint::UpnpSummary> {
    let scope = audit_scope.clone();
    tokio::task::spawn_blocking(move || fingerprint::upnp_discover(&scope, UPNP_PATIENCE))
        .await
        .unwrap_or_default()
}

async fn spawn_mdns(audit_scope: &scope::AuditScope) -> Vec<mdns::MdnsDevice> {
    let scope = audit_scope.clone();
    tokio::task::spawn_blocking(move || mdns::mdns_discover(&scope, MDNS_PATIENCE))
        .await
        .unwrap_or_default()
}

async fn spawn_onvif(audit_scope: &scope::AuditScope) -> Vec<(Ipv4Addr, Vec<String>, Vec<String>)> {
    let scope = audit_scope.clone();
    tokio::task::spawn_blocking(move || onvif::ws_discover(&scope, ONVIF_PATIENCE))
        .await
        .unwrap_or_default()
}

async fn discover_devices(
    audit_scope: &scope::AuditScope,
    audit_id: &str,
    now: i64,
) -> Result<(Vec<AuditDevice>, Vec<String>), AppError> {
    let mdns_task = spawn_mdns(audit_scope);
    let report = crate::lan::discover(&audit_scope.cidr()).await?;
    let mdns_devices = mdns_task.await;
    let mut notes = report.notes;
    let mut records: Vec<DiscoveryRecord> = Vec::new();
    let mut mac_owner: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for host in report.hosts {
        let Ok(ip) = host.ip.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        if !audit_scope.contains(ip) {
            notes
                .push("a discovered host was outside the audit subnet and was ignored".to_string());
            continue;
        }
        let mac = host.mac.as_deref().and_then(crate::lan::normalize_mac);
        let randomized = mac.as_deref().is_some_and(is_randomized_mac);
        let mut record = DiscoveryRecord {
            ip,
            mac: mac.clone(),
            hostname: host.hostname,
            vendor: host.vendor,
            sources: host.sources,
            is_gateway: audit_scope.gateway == Some(ip),
            is_self: audit_scope.host_ip == ip,
        };
        if let Some(mac) = mac
            && !randomized
            && let Some(&owner) = mac_owner.get(&mac)
            && owner < records.len()
        {
            merge_record(&mut records[owner], &mut record);
            continue;
        }
        if let Some(index) = records.iter().position(|existing| existing.ip == ip) {
            merge_record(&mut records[index], &mut record);
            if let Some(mac) = record.mac.as_deref()
                && !randomized
            {
                mac_owner.entry(mac.to_string()).or_insert(index);
            }
            continue;
        }
        if let Some(mac) = record.mac.as_deref()
            && !randomized
        {
            mac_owner.insert(mac.to_string(), records.len());
        }
        records.push(record);
    }
    for device in mdns_devices {
        if !audit_scope.contains(device.source) {
            continue;
        }
        if let Some(existing) = records.iter_mut().find(|record| record.ip == device.source) {
            if existing.hostname.is_none() {
                existing.hostname = device.hostname;
            }
            if !existing.sources.contains(&"mdns".to_string()) {
                existing.sources.push("mdns".to_string());
            }
        } else {
            records.push(DiscoveryRecord {
                ip: device.source,
                mac: None,
                hostname: device.hostname,
                vendor: None,
                sources: vec!["mdns".to_string()],
                is_gateway: audit_scope.gateway == Some(device.source),
                is_self: audit_scope.host_ip == device.source,
            });
        }
    }
    if let Some(gateway) = audit_scope.gateway
        && !records.iter().any(|record| record.ip == gateway)
    {
        records.push(DiscoveryRecord {
            ip: gateway,
            mac: None,
            hostname: None,
            vendor: None,
            sources: vec!["route".to_string()],
            is_gateway: true,
            is_self: audit_scope.host_ip == gateway,
        });
    }
    if !records.iter().any(|record| record.is_self) {
        records.push(DiscoveryRecord {
            ip: audit_scope.host_ip,
            mac: None,
            hostname: None,
            vendor: None,
            sources: vec!["interface".to_string()],
            is_gateway: audit_scope.gateway == Some(audit_scope.host_ip),
            is_self: true,
        });
    }
    records.sort_by(|left, right| {
        right
            .is_gateway
            .cmp(&left.is_gateway)
            .then_with(|| u32::from(left.ip).cmp(&u32::from(right.ip)))
    });
    if records.is_empty() {
        notes.push("no devices were discovered".to_string());
    }
    notes.truncate(20);
    let devices = records
        .into_iter()
        .map(|record| device_from_record(audit_id, record, now))
        .collect::<Vec<_>>();
    Ok((devices, notes))
}

fn merge_record(existing: &mut DiscoveryRecord, other: &mut DiscoveryRecord) {
    if existing.mac.is_none() {
        existing.mac = other.mac.take();
    }
    if existing.hostname.is_none() {
        existing.hostname = other.hostname.take();
    }
    if existing.vendor.is_none() {
        existing.vendor = other.vendor.take();
    }
    for source in other.sources.drain(..) {
        if !existing.sources.contains(&source) {
            existing.sources.push(source);
        }
    }
    existing.is_gateway |= other.is_gateway;
    existing.is_self |= other.is_self;
}

fn is_randomized_mac(mac: &str) -> bool {
    mac.split(':')
        .next()
        .and_then(|octet| u8::from_str_radix(octet, 16).ok())
        .is_some_and(|octet| octet & 0x02 != 0)
}

fn device_from_record(audit_id: &str, record: DiscoveryRecord, now: i64) -> AuditDevice {
    let device_class = if record.is_gateway {
        "router"
    } else {
        "unknown"
    };
    let oui = record
        .mac
        .as_deref()
        .filter(|mac| mac.len() >= 8)
        .map(|mac| mac[..8].to_ascii_uppercase());
    let confidence = if record.vendor.is_some() || record.hostname.is_some() {
        CveConfidence::Likely
    } else {
        CveConfidence::Unknown
    };
    let randomized_mac = record.mac.as_deref().is_some_and(is_randomized_mac);
    AuditDevice {
        id: format!(
            "dev-{}-{:08x}",
            audit_id.trim_start_matches("audit-"),
            u32::from(record.ip)
        ),
        audit_id: audit_id.to_string(),
        ip: record.ip.to_string(),
        mac: record.mac,
        randomized_mac,
        oui,
        hostname: record.hostname,
        device_class: device_class.to_string(),
        vendor: record.vendor,
        model: None,
        firmware: None,
        identity_confidence: confidence,
        is_gateway: record.is_gateway,
        is_self: record.is_self,
        critical: record.is_gateway,
        spare: false,
        intrusive: false,
        fragile: device_class == "unknown",
        included: record.is_gateway,
        first_seen: now,
        last_seen: now,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_device(
    audit_scope: &scope::AuditScope,
    device: AuditDevice,
    upnp: &[fingerprint::UpnpSummary],
    mdns_devices: &[mdns::MdnsDevice],
    onvif_discovered: &[(Ipv4Addr, Vec<String>, Vec<String>)],
    pack: &CvePack,
    level: AuditLevel,
    settings: &SettingsStore,
    audit_id: &str,
    cancelled: &AtomicBool,
) -> Result<DeviceScan, AppError> {
    if device.is_self {
        return Ok(DeviceScan {
            device,
            observations: Vec::new(),
            checks: Vec::new(),
            findings: Vec::new(),
            notes: vec!["the audit host is inventoried but not checked".to_string()],
        });
    }
    if cancelled.load(Ordering::Acquire) {
        return Ok(DeviceScan {
            device,
            observations: Vec::new(),
            checks: Vec::new(),
            findings: Vec::new(),
            notes: vec!["scan cancelled before fingerprinting".to_string()],
        });
    }
    let onvif_xaddrs: Vec<(Ipv4Addr, Vec<String>)> = onvif_discovered
        .iter()
        .map(|(source, xaddrs, _)| (*source, xaddrs.clone()))
        .collect();
    let result = fingerprint::collect(
        audit_scope,
        &device,
        upnp,
        mdns_devices,
        &onvif_xaddrs,
        cancelled,
    );
    scan_device_with_result_cancelled(
        audit_scope,
        device,
        result,
        pack,
        level,
        settings,
        audit_id,
        cancelled,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn scan_device_with_result(
    audit_scope: &scope::AuditScope,
    device: AuditDevice,
    result: fingerprint::FingerprintResult,
    pack: &CvePack,
    level: AuditLevel,
    settings: &SettingsStore,
    audit_id: &str,
) -> Result<DeviceScan, AppError> {
    scan_device_with_result_cancelled(
        audit_scope,
        device,
        result,
        pack,
        level,
        settings,
        audit_id,
        &AtomicBool::new(false),
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_device_with_result_cancelled(
    audit_scope: &scope::AuditScope,
    mut device: AuditDevice,
    result: fingerprint::FingerprintResult,
    pack: &CvePack,
    level: AuditLevel,
    settings: &SettingsStore,
    audit_id: &str,
    cancelled: &AtomicBool,
) -> Result<DeviceScan, AppError> {
    let now = storage::now_millis();
    let ip: Ipv4Addr = device
        .ip
        .parse()
        .map_err(|_| AppError::invalid("audit device address is invalid"))?;
    if !audit_scope.contains(ip) {
        return Err(AppError::invalid(
            "audit device is outside the resolved subnet",
        ));
    }
    device.device_class = result.device_class.clone();
    device.vendor = result.vendor.clone().or(device.vendor);
    device.model = result.model.clone().or(device.model);
    device.firmware = result.firmware.clone().or(device.firmware);
    device.identity_confidence = result.identity_confidence;
    device.fragile = result.fragile;
    device.last_seen = now;
    let mut observations = Vec::new();
    for draft in &result.observations {
        observations.push(AuditObservation {
            id: next_id("obs", now),
            audit_id: audit_id.to_string(),
            device_id: device.id.clone(),
            protocol: draft.protocol.clone(),
            field: draft.field.clone(),
            value: draft.value.clone(),
            source: draft.source.clone(),
            observed_at: now,
        });
    }
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    let haystack = fingerprint_haystack(&device, &result.observations);
    let start_mode = settings
        .get()
        .map(|settings| settings.safety_mode)
        .unwrap_or(SafetyMode::Safe);
    let entries = matching_entries(pack, &device, &haystack, level, start_mode);
    for (entry, variant) in entries {
        if cancelled.load(Ordering::Acquire) {
            break;
        }
        let target = match result.http_port {
            Some(port) if port != 80 => format!("{}:{port}", device.ip),
            _ => device.ip.clone(),
        };
        let live_settings = settings.clone();
        let live = || {
            live_settings
                .get()
                .map(|settings| settings.safety_mode)
                .unwrap_or(SafetyMode::Safe)
        };
        let cancel = || cancelled.load(Ordering::Acquire);
        let started_at = storage::now_millis();
        let outcome = cve::run_variant_guarded_cancel(
            pack,
            &entry.id,
            &variant.id,
            &target,
            start_mode,
            &live,
            &cancel,
        );
        let finished_at = storage::now_millis();
        match outcome {
            Ok(outcome) => {
                if outcome.reason == "cancelled" || outcome.reason == "mode_changed" {
                    break;
                }
                checks.push(AuditCheck {
                    id: next_id("check", started_at),
                    audit_id: audit_id.to_string(),
                    device_id: device.id.clone(),
                    entry_id: entry.id.clone(),
                    variant_id: variant.id.clone(),
                    mode: variant.mode,
                    result: outcome.status,
                    confidence: outcome.confidence,
                    reason: outcome.reason.clone(),
                    evidence: outcome.evidence.clone(),
                    started_at,
                    finished_at,
                });
                if outcome.status == CveStatus::Vulnerable {
                    findings.push(finding_from_cve(
                        audit_id,
                        &device,
                        &entry,
                        &outcome.evidence,
                        now,
                    ));
                }
            }
            Err(error) => {
                checks.push(AuditCheck {
                    id: next_id("check", started_at),
                    audit_id: audit_id.to_string(),
                    device_id: device.id.clone(),
                    entry_id: entry.id.clone(),
                    variant_id: variant.id.clone(),
                    mode: variant.mode,
                    result: CveStatus::Error,
                    confidence: CveConfidence::Unknown,
                    reason: "check_refused".to_string(),
                    evidence: Default::default(),
                    started_at,
                    finished_at,
                });
                return Err(AppError::new(format!(
                    "{} on {}: {}",
                    entry.id, device.ip, error.message
                )));
            }
        }
    }
    if result.telnet_open {
        findings.push(config_finding(
            audit_id,
            &device,
            ConfigFindingSpec {
                source_key: "config:telnet-open",
                category: "config",
                severity: "medium",
                title: "Telnet management is reachable",
                evidence: "TCP port 23 accepted a connection from the audit host. No login, credential or command was sent.",
                remediation: "Disable Telnet on the device and use SSH or the web interface over HTTPS. If the device is end-of-life, replace it or isolate it on a dedicated network.",
                exposure: "lan",
                kev: false,
            },
            now,
        ));
    }
    if result.upnp_wan {
        findings.push(config_finding(
            audit_id,
            &device,
            ConfigFindingSpec {
                source_key: "config:upnp-wan",
                category: "config",
                severity: "medium",
                title: "UPnP can request WAN port mappings",
                evidence: "The UPnP description advertises WANIPConnection or WANPPPConnection. The audit did not request or change a mapping.",
                remediation: "Disable UPnP port mapping on the router unless it is required, and remove manual port forwards that are no longer needed.",
                exposure: "upnp-exposed",
                kev: false,
            },
            now,
        ));
    }
    if let (Some(port), Some(status)) = (result.http_port, result.http_status)
        && matches!(
            device.device_class.as_str(),
            "router" | "camera" | "nas" | "printer"
        )
        && (200..500).contains(&status)
    {
        let evidence = match result.https_port {
            Some(https_port) => format!(
                "HTTP on port {port} answered with status {status}; HTTPS is also reachable on port {https_port}."
            ),
            None => format!(
                "HTTP on port {port} answered with status {status}. No HTTPS management port was observed on 443 or 8443."
            ),
        };
        findings.push(config_finding(
            audit_id,
            &device,
            ConfigFindingSpec {
                source_key: "config:http-plaintext",
                category: "config",
                severity: "low",
                title: "Management page is served over plaintext HTTP",
                evidence: &evidence,
                remediation: "Enable HTTPS for the management interface and avoid logging in over plaintext HTTP.",
                exposure: "lan",
                kev: false,
            },
            now,
        ));
    }
    if result.tls_self_signed {
        let port = result.https_port.unwrap_or(443);
        let evidence = format!(
            "TLS on port {port} presented a certificate whose subject and issuer are identical (self-signed)."
        );
        findings.push(config_finding(
            audit_id,
            &device,
            ConfigFindingSpec {
                source_key: "config:tls-self-signed",
                category: "config",
                severity: "low",
                title: "Management interface uses a self-signed TLS certificate",
                evidence: &evidence,
                remediation: "Install a certificate signed by a trusted local CA on the device, or restrict management access to trusted LAN hosts and verify the certificate before logging in.",
                exposure: "lan",
                kev: false,
            },
            now,
        ));
    }
    if result.rtsp_present && result.rtsp_anonymous {
        let port = result.rtsp_port.unwrap_or(554);
        let evidence = format!(
            "RTSP OPTIONS on port {port} answered without an authentication challenge. No DESCRIBE, media stream, credential or command was sent."
        );
        findings.push(config_finding(
            audit_id,
            &device,
            ConfigFindingSpec {
                source_key: "config:rtsp-anonymous",
                category: "config",
                severity: "low",
                title: "RTSP metadata is readable without authentication",
                evidence: &evidence,
                remediation: "Require authentication for RTSP on the camera or NVR, or restrict access to RTSP ports to trusted LAN hosts.",
                exposure: "lan",
                kev: false,
            },
            now,
        ));
    }
    if result.onvif_exposed {
        findings.push(config_finding(
            audit_id,
            &device,
            ConfigFindingSpec {
                source_key: "config:onvif-anonymous",
                category: "config",
                severity: "low",
                title: "ONVIF device information is readable without authentication",
                evidence: "The ONVIF GetDeviceInformation request returned device details without an authentication challenge. No credential, configuration change or stream request was sent.",
                remediation: "Disable anonymous ONVIF access or restrict ONVIF management ports to trusted LAN hosts. Check the device's ONVIF authentication settings.",
                exposure: "lan",
                kev: false,
            },
            now,
        ));
    }
    if result.smb1 {
        findings.push(config_finding(
            audit_id,
            &device,
            ConfigFindingSpec {
                source_key: "config:smb-v1",
                category: "config",
                severity: "medium",
                title: "SMBv1 is enabled",
                evidence: "The SMB negotiate response accepted the SMB1 dialect NT LM 0.12. No session, share, file or credential was requested.",
                remediation: "Disable SMBv1 on the NAS or server and use SMB2 or SMB3. Update clients that still depend on SMBv1 before disabling it.",
                exposure: "lan",
                kev: false,
            },
            now,
        ));
    }
    Ok(DeviceScan {
        device,
        observations,
        checks,
        findings,
        notes: result.notes,
    })
}

fn identity_matches(current: &AuditDevice, previous: &AuditDevice) -> bool {
    let current_mac = current.mac.as_deref().filter(|_| !current.randomized_mac);
    let previous_mac = previous.mac.as_deref().filter(|_| !previous.randomized_mac);
    match (current_mac, previous_mac) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => current.ip == previous.ip,
    }
}

fn attach_retest_references(previous: &AuditRecord, scan: &mut DeviceScan) {
    for finding in &mut scan.findings {
        let Some(prior_device) = previous
            .devices
            .iter()
            .find(|prior| identity_matches(&scan.device, prior))
        else {
            continue;
        };
        if let Some(prior_finding) = previous.findings.iter().find(|prior| {
            prior.device_id == prior_device.id && prior.source_key == finding.source_key
        }) {
            finding.retest_of = Some(prior_finding.id.clone());
        }
    }
}

fn reconcile_retest(
    store: &Store,
    current_audit_id: &str,
    previous: &AuditRecord,
) -> Result<(), AppError> {
    let current = load_audit(store, current_audit_id)?;
    let reproduced: HashSet<&str> = current
        .findings
        .iter()
        .filter_map(|finding| finding.retest_of.as_deref())
        .collect();
    let mut reproduced_count = 0_usize;
    let mut resolved_count = 0_usize;
    for prior in &previous.findings {
        let is_reproduced = reproduced.contains(prior.id.as_str());
        let next_status = if is_reproduced { "open" } else { "resolved" };
        if prior.status != next_status {
            store.update_audit_finding_status(&prior.id, next_status)?;
        }
        if is_reproduced {
            reproduced_count += 1;
        } else {
            resolved_count += 1;
        }
    }
    insert_event(
        store,
        current_audit_id,
        "retest_completed",
        serde_json::json!({
            "previous": previous.id,
            "reproduced": reproduced_count,
            "resolved": resolved_count,
        }),
    )?;
    if store.get_audit(&previous.id)?.is_some() {
        insert_event(
            store,
            &previous.id,
            "retest_completed",
            serde_json::json!({
                "retest": current_audit_id,
                "reproduced": reproduced_count,
                "resolved": resolved_count,
            }),
        )?;
    }
    Ok(())
}

fn selected_device_clones(devices: &[AuditDevice], selected: &HashSet<&str>) -> Vec<AuditDevice> {
    devices
        .iter()
        .filter(|device| selected.contains(device.id.as_str()))
        .map(|device| {
            let mut device = device.clone();
            device.included = true;
            device
        })
        .collect()
}

fn persist_scan(store: &Store, audit_id: &str, scan: DeviceScan) -> Result<(), AppError> {
    store.update_audit_device(&scan.device)?;
    for observation in scan.observations {
        store.insert_audit_observation(&observation)?;
    }
    for check in scan.checks {
        store.insert_audit_check(&check)?;
    }
    for finding in scan.findings {
        store.insert_audit_finding(&finding)?;
    }
    if !scan.notes.is_empty() {
        insert_event(
            store,
            audit_id,
            "device_notes",
            serde_json::json!({ "device": scan.device.ip, "notes": scan.notes }),
        )?;
    }
    Ok(())
}

fn fingerprint_haystack(
    device: &AuditDevice,
    observations: &[fingerprint::ObservationDraft],
) -> String {
    let mut values = vec![
        device.device_class.clone(),
        device.vendor.clone().unwrap_or_default(),
        device.model.clone().unwrap_or_default(),
        device.hostname.clone().unwrap_or_default(),
    ];
    values.extend(
        observations
            .iter()
            .map(|observation| observation.value.clone()),
    );
    values.join(" ").to_ascii_lowercase()
}

fn matching_entries(
    pack: &CvePack,
    device: &AuditDevice,
    haystack: &str,
    level: AuditLevel,
    mode: SafetyMode,
) -> Vec<(CveEntry, CveVariant)> {
    let mut matches = Vec::new();
    for entry in pack.filtered(mode).entries {
        if cve_device_class(entry.device_class) != device.device_class {
            continue;
        }
        if !entry.audit.fingerprint_any.is_empty()
            && !entry
                .audit
                .fingerprint_any
                .iter()
                .any(|term| haystack.contains(&term.to_ascii_lowercase()))
        {
            continue;
        }
        if let Some(variant) = entry
            .variants
            .iter()
            .filter(|variant| {
                policy::variant_permitted(variant.mode, level, mode, device.intrusive, device.spare)
                    && !(variant.mode == SafetyMode::Destructive
                        && (device.is_gateway || device.is_self))
            })
            .max_by_key(|variant| variant.mode.rank())
            .cloned()
        {
            let mut entry = entry;
            entry.variants = Vec::new();
            matches.push((entry, variant));
        }
    }
    matches
}

fn finding_from_cve(
    audit_id: &str,
    device: &AuditDevice,
    entry: &CveEntry,
    evidence: &storage::CveEvidence,
    now: i64,
) -> AuditFinding {
    let baseline = evidence
        .baseline_status
        .map(|status| status.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let probe = evidence
        .probe_status
        .map(|status| status.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let hash = evidence.body_sha256.as_deref().unwrap_or("not captured");
    AuditFinding {
        id: next_id("finding", now),
        audit_id: audit_id.to_string(),
        device_id: device.id.clone(),
        source_key: format!("cve:{}", entry.id),
        entry_id: Some(entry.id.clone()),
        cve: Some(entry.id.clone()),
        category: "cve".to_string(),
        severity: severity_name(entry.severity).to_string(),
        confidence: CveConfidence::Confirmed,
        status: "open".to_string(),
        title: entry.title.clone(),
        evidence: format!(
            "The curated check matched its product-specific vulnerable behavior. Baseline HTTP {baseline}, probe HTTP {probe}, body SHA-256 {hash} ({} bytes). The response body was hashed and discarded.",
            evidence.body_bytes.unwrap_or(0)
        ),
        remediation: entry.remediation.clone(),
        exposure: exposure_name(entry.audit.exposure).to_string(),
        kev: entry.kev,
        first_seen: now,
        last_seen: now,
        retest_of: None,
    }
}

fn config_finding(
    audit_id: &str,
    device: &AuditDevice,
    spec: ConfigFindingSpec<'_>,
    now: i64,
) -> AuditFinding {
    AuditFinding {
        id: next_id("finding", now),
        audit_id: audit_id.to_string(),
        device_id: device.id.clone(),
        source_key: spec.source_key.to_string(),
        entry_id: None,
        cve: None,
        category: spec.category.to_string(),
        severity: spec.severity.to_string(),
        confidence: CveConfidence::Confirmed,
        status: "open".to_string(),
        title: spec.title.to_string(),
        evidence: spec.evidence.to_string(),
        remediation: spec.remediation.to_string(),
        exposure: spec.exposure.to_string(),
        kev: spec.kev,
        first_seen: now,
        last_seen: now,
        retest_of: None,
    }
}

fn cve_device_class(class: crate::cve::DeviceClass) -> &'static str {
    match class {
        crate::cve::DeviceClass::Router => "router",
        crate::cve::DeviceClass::Camera => "camera",
        crate::cve::DeviceClass::BleAudio => "ble-audio",
        crate::cve::DeviceClass::BleLock => "ble-lock",
        crate::cve::DeviceClass::Ci => "ci",
        crate::cve::DeviceClass::Web => "web",
        crate::cve::DeviceClass::Smb => "smb",
        crate::cve::DeviceClass::Rdp => "rdp",
        crate::cve::DeviceClass::Nas => "nas",
        crate::cve::DeviceClass::Wifi => "wifi",
    }
}

fn severity_name(severity: cve::Severity) -> &'static str {
    match severity {
        cve::Severity::Critical => "critical",
        cve::Severity::High => "high",
        cve::Severity::Medium => "medium",
        cve::Severity::Low => "low",
        cve::Severity::Info => "info",
    }
}

fn exposure_name(exposure: cve::AuditExposure) -> &'static str {
    match exposure {
        cve::AuditExposure::Lan => "lan",
        cve::AuditExposure::UpnpExposed => "upnp-exposed",
    }
}

fn safe_stem(value: &str) -> String {
    value
        .chars()
        .take(80)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_stage_jobs_keep_private_output_and_link_to_the_audit() {
        let store = Store::open_in_memory().expect("store");
        let (audit, device, _) = retest_audit_fixture("audit-job-1", "dev-job-1");
        store
            .create_audit(&audit, std::slice::from_ref(&device))
            .expect("audit");
        record_audit_job(
            &store,
            SCRATCH_PROJECT_ID,
            &audit.id,
            "discovery",
            vec!["discover".to_string(), audit.subnet.clone()],
            JobStatus::Exited,
            "audit discovery finished\ndevices: 1\n",
            10,
            20,
        )
        .expect("record job");
        let jobs = store.list_jobs(Some(SCRATCH_PROJECT_ID), 20).expect("jobs");
        let job = jobs
            .iter()
            .find(|job| job.audit_id.as_deref() == Some(audit.id.as_str()))
            .expect("audit job");
        assert_eq!(job.audit_stage.as_deref(), Some("discovery"));
        assert_eq!(job.status, JobStatus::Exited);
        assert_eq!(job.exit_code, Some(0));
        let stdout = crate::jobs::read_job_stdout(&store, &job.id, 1024).expect("stdout");
        assert!(stdout.contains("audit discovery finished"));
        let tail = crate::jobs::read_job_tail(&store, &job.id, Some(10)).expect("tail");
        assert!(tail.contains("\"event\":\"exit\""));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(store.job_stdout_path(&job.id))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_raised_cancellation_flag_aborts_the_scan_loop() {
        let before = scope::LinkState {
            interface: "definitely-not-an-interface".to_string(),
            operstate: "up".to_string(),
            carrier: Some(true),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        };
        let cancelled = AtomicBool::new(false);
        assert!(!cancelled.load(Ordering::Acquire));
        cancelled.store(true, Ordering::Release);
        assert!(link_aborted(&cancelled, &before));
    }

    #[test]
    fn randomized_macs_are_not_identity() {
        assert!(is_randomized_mac("02:00:00:00:00:01"));
        assert!(is_randomized_mac("06:11:22:33:44:55"));
        assert!(!is_randomized_mac("00:11:22:33:44:55"));
        assert!(!is_randomized_mac("a4:2b:8c:00:00:01"));
    }

    fn matching_device(device_class: &str) -> AuditDevice {
        AuditDevice {
            id: "dev-match".to_string(),
            audit_id: "audit-match".to_string(),
            ip: "192.168.1.20".to_string(),
            mac: None,
            randomized_mac: false,
            oui: None,
            hostname: None,
            device_class: device_class.to_string(),
            vendor: None,
            model: None,
            firmware: None,
            identity_confidence: CveConfidence::Unknown,
            is_gateway: false,
            is_self: false,
            critical: false,
            spare: false,
            intrusive: false,
            fragile: true,
            included: true,
            first_seen: 1,
            last_seen: 1,
        }
    }

    #[test]
    fn matching_entries_require_class_and_fingerprint() {
        let pack = cve::embedded_pack().expect("pack");
        let camera = matching_device("camera");
        let router = matching_device("router");
        assert!(
            matching_entries(
                pack,
                &camera,
                "hikvision app-webs ds-2cd",
                AuditLevel::Safe,
                SafetyMode::Safe
            )
            .iter()
            .any(|(entry, _)| entry.id == "CVE-2017-7921")
        );
        assert!(
            matching_entries(
                pack,
                &camera,
                "generic http server",
                AuditLevel::Safe,
                SafetyMode::Safe
            )
            .is_empty()
        );
        assert!(
            matching_entries(
                pack,
                &router,
                "gpon dasan",
                AuditLevel::Safe,
                SafetyMode::Safe
            )
            .iter()
            .any(|(entry, _)| entry.id == "CVE-2018-10561")
        );
    }

    #[test]
    fn safe_audits_never_select_intrusive_or_destructive_variants() {
        let pack = cve::embedded_pack().expect("pack");
        let router = matching_device("router");
        for (entry, variant) in matching_entries(
            pack,
            &router,
            "gpon dasan",
            AuditLevel::Safe,
            SafetyMode::Destructive,
        ) {
            assert_eq!(variant.mode, SafetyMode::Safe, "{}", entry.id);
        }
    }

    #[test]
    fn intrusive_variants_require_an_intrusive_audit_and_per_device_opt_in() {
        let pack = cve::embedded_pack().expect("pack");
        let camera = matching_device("camera");
        let haystack = "anpviz ipc-d250 gsoap/2.8";
        let safe = matching_entries(
            pack,
            &camera,
            haystack,
            AuditLevel::Intrusive,
            SafetyMode::Intrusive,
        );
        assert!(
            safe.iter()
                .any(|(entry, variant)| entry.id == "CVE-2024-35341"
                    && variant.mode == SafetyMode::Safe),
            "{safe:?}"
        );
        let mut opted_in = camera.clone();
        opted_in.intrusive = true;
        let intrusive = matching_entries(
            pack,
            &opted_in,
            haystack,
            AuditLevel::Intrusive,
            SafetyMode::Intrusive,
        );
        assert!(
            intrusive
                .iter()
                .any(|(entry, variant)| entry.id == "CVE-2024-35341"
                    && variant.mode == SafetyMode::Intrusive
                    && variant.id == "config-xml-export"),
            "{intrusive:?}"
        );
        let not_opted_in = matching_entries(
            pack,
            &camera,
            haystack,
            AuditLevel::Intrusive,
            SafetyMode::Intrusive,
        );
        assert!(
            not_opted_in
                .iter()
                .all(|(_, variant)| variant.mode == SafetyMode::Safe),
            "{not_opted_in:?}"
        );
        let safe_level = matching_entries(
            pack,
            &opted_in,
            haystack,
            AuditLevel::Safe,
            SafetyMode::Intrusive,
        );
        assert!(
            safe_level
                .iter()
                .all(|(_, variant)| variant.mode == SafetyMode::Safe),
            "{safe_level:?}"
        );
    }

    #[test]
    fn device_ids_are_stable_and_scoped_to_the_audit() {
        let record = DiscoveryRecord {
            ip: std::net::Ipv4Addr::new(192, 168, 1, 42),
            mac: Some("00:11:22:33:44:55".to_string()),
            hostname: Some("camera".to_string()),
            vendor: Some("Hikvision".to_string()),
            sources: vec!["arp".to_string()],
            is_gateway: false,
            is_self: false,
        };
        let device = device_from_record("audit-123-0", record, 5);
        assert_eq!(device.id, "dev-123-0-c0a8012a");
        assert_eq!(device.device_class, "unknown");
        assert!(device.fragile);
        assert!(!device.included);
    }

    #[test]
    fn report_files_are_written_private() {
        use std::os::unix::fs::PermissionsExt;
        let directory =
            std::env::temp_dir().join(format!("crucible-audit-report-{}", storage::now_millis()));
        let built = report::BuiltReport {
            format: "markdown".to_string(),
            extension: "md",
            content: "# Report\n".to_string(),
        };
        let path = write_report_file(&directory, "audit-test", true, &built).expect("report file");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn selected_device_clones_are_marked_included() {
        let make = |id: &str, included: bool| AuditDevice {
            id: id.to_string(),
            audit_id: "audit-test".to_string(),
            ip: "192.168.1.10".to_string(),
            mac: None,
            randomized_mac: false,
            oui: None,
            hostname: None,
            device_class: "unknown".to_string(),
            vendor: None,
            model: None,
            firmware: None,
            identity_confidence: CveConfidence::Unknown,
            is_gateway: false,
            is_self: false,
            critical: false,
            spare: false,
            intrusive: false,
            fragile: true,
            included,
            first_seen: 1,
            last_seen: 1,
        };
        let devices = vec![make("dev-a", false), make("dev-b", false)];
        let selected: HashSet<&str> = ["dev-a"].into_iter().collect();
        let chosen = selected_device_clones(&devices, &selected);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].id, "dev-a");
        assert!(chosen[0].included);
    }

    #[test]
    fn report_stems_cannot_escape_the_reports_directory() {
        assert_eq!(safe_stem("audit-1/../../etc"), "audit-1_______etc");
    }

    fn retest_audit_fixture(
        audit_id: &str,
        device_id: &str,
    ) -> (AuditRecord, AuditDevice, Vec<AuditFinding>) {
        let device = AuditDevice {
            id: device_id.to_string(),
            audit_id: audit_id.to_string(),
            ip: "192.168.1.20".to_string(),
            mac: Some("00:11:22:33:44:55".to_string()),
            randomized_mac: false,
            oui: Some("00:11:22".to_string()),
            hostname: Some("camera-a".to_string()),
            device_class: "camera".to_string(),
            vendor: Some("Hikvision".to_string()),
            model: Some("DS-2CD".to_string()),
            firmware: Some("V5.4.0".to_string()),
            identity_confidence: CveConfidence::Likely,
            is_gateway: false,
            is_self: false,
            critical: false,
            spare: false,
            intrusive: false,
            fragile: true,
            included: true,
            first_seen: 10,
            last_seen: 10,
        };
        let audit = AuditRecord {
            id: audit_id.to_string(),
            project_id: SCRATCH_PROJECT_ID.to_string(),
            interface: "test0".to_string(),
            subnet: "192.168.1.0/24".to_string(),
            gateway: Some("192.168.1.1".to_string()),
            level: AuditLevel::Safe,
            global_mode_start: SafetyMode::Safe,
            global_mode_end: Some(SafetyMode::Safe),
            status: AuditStatus::Review,
            abort_reason: None,
            attestation_at: 10,
            pack_version: "2026.12.1".to_string(),
            app_version: "0.1.0".to_string(),
            started_at: 10,
            finished_at: None,
            retest_of: None,
            devices: Vec::new(),
            observations: Vec::new(),
            checks: Vec::new(),
            findings: Vec::new(),
            events: Vec::new(),
        };
        let findings = vec![
            AuditFinding {
                id: format!("finding-{audit_id}-cve"),
                audit_id: audit_id.to_string(),
                device_id: device_id.to_string(),
                source_key: "cve:CVE-2017-7921".to_string(),
                entry_id: Some("CVE-2017-7921".to_string()),
                cve: Some("CVE-2017-7921".to_string()),
                category: "cve".to_string(),
                severity: "critical".to_string(),
                confidence: CveConfidence::Confirmed,
                status: "open".to_string(),
                title: "Hikvision camera and NVR authentication bypass".to_string(),
                evidence: "Probe matched.".to_string(),
                remediation: "Update the firmware.".to_string(),
                exposure: "lan".to_string(),
                kev: true,
                first_seen: 10,
                last_seen: 10,
                retest_of: None,
            },
            AuditFinding {
                id: format!("finding-{audit_id}-telnet"),
                audit_id: audit_id.to_string(),
                device_id: device_id.to_string(),
                source_key: "config:telnet-open".to_string(),
                entry_id: None,
                cve: None,
                category: "config".to_string(),
                severity: "medium".to_string(),
                confidence: CveConfidence::Confirmed,
                status: "open".to_string(),
                title: "Telnet management is reachable".to_string(),
                evidence: "TCP port 23 accepted a connection.".to_string(),
                remediation: "Disable Telnet.".to_string(),
                exposure: "lan".to_string(),
                kev: false,
                first_seen: 10,
                last_seen: 10,
                retest_of: None,
            },
        ];
        (audit, device, findings)
    }

    #[test]
    fn retest_reconciliation_resolves_missing_and_keeps_reproduced_findings() {
        let store = Store::open_in_memory().expect("store");
        let (previous, previous_device, previous_findings) =
            retest_audit_fixture("audit-prev-1", "dev-prev-1");
        store
            .create_audit(&previous, std::slice::from_ref(&previous_device))
            .expect("previous audit");
        for finding in &previous_findings {
            store.insert_audit_finding(finding).expect("prior finding");
        }
        store
            .update_audit_status(
                &previous.id,
                AuditStatus::Completed,
                None,
                Some(SafetyMode::Safe),
                Some(20),
            )
            .expect("complete previous");
        let loaded_previous = load_audit(&store, &previous.id).expect("load previous");

        let (mut current, current_device, _) =
            retest_audit_fixture("audit-retest-1", "dev-retest-1");
        current.retest_of = Some(previous.id.clone());
        current.started_at = 30;
        current.attestation_at = 30;
        store
            .create_audit(&current, std::slice::from_ref(&current_device))
            .expect("retest audit");
        let mut reproduced = previous_findings[0].clone();
        reproduced.id = "finding-retest-1-cve".to_string();
        reproduced.audit_id = current.id.clone();
        reproduced.device_id = current_device.id.clone();
        reproduced.retest_of = None;
        reproduced.first_seen = 30;
        reproduced.last_seen = 30;
        let mut scan = DeviceScan {
            device: current_device.clone(),
            observations: Vec::new(),
            checks: Vec::new(),
            findings: vec![reproduced],
            notes: Vec::new(),
        };
        attach_retest_references(&loaded_previous, &mut scan);
        assert_eq!(
            scan.findings[0].retest_of.as_deref(),
            Some(previous_findings[0].id.as_str())
        );
        persist_scan(&store, &current.id, scan).expect("persist retest scan");
        store
            .update_audit_status(
                &current.id,
                AuditStatus::Completed,
                None,
                Some(SafetyMode::Safe),
                Some(40),
            )
            .expect("complete retest");
        reconcile_retest(&store, &current.id, &loaded_previous).expect("reconcile");

        let refreshed_previous = load_audit(&store, &previous.id).expect("previous");
        let cve = refreshed_previous
            .findings
            .iter()
            .find(|finding| finding.source_key == "cve:CVE-2017-7921")
            .expect("cve prior");
        assert_eq!(cve.status, "open");
        let telnet = refreshed_previous
            .findings
            .iter()
            .find(|finding| finding.source_key == "config:telnet-open")
            .expect("telnet prior");
        assert_eq!(telnet.status, "resolved");
        let refreshed_current = load_audit(&store, &current.id).expect("current");
        assert_eq!(
            refreshed_current.findings[0].retest_of.as_deref(),
            Some(previous_findings[0].id.as_str())
        );
        assert!(
            refreshed_current
                .events
                .iter()
                .any(|event| event.kind == "retest_completed"),
            "{:?}",
            refreshed_current.events
        );
        let search = store
            .search("retest", Some(SCRATCH_PROJECT_ID), 20)
            .expect("search");
        assert!(
            search
                .iter()
                .any(|hit| hit.kind == storage::SearchKind::Audit && hit.id == current.id)
        );
    }

    #[test]
    fn a_matching_fingerprint_runs_the_curated_check_and_creates_a_finding() {
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        let address = match listener.local_addr().expect("address") {
            std::net::SocketAddr::V4(address) => address,
            other => panic!("expected IPv4 listener, got {other}"),
        };
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buffer = [0_u8; 2048];
                let read = stream.read(&mut buffer).expect("read");
                let request = String::from_utf8_lossy(&buffer[..read]);
                let response = if request.starts_with("GET /system/deviceInfo?auth=") {
                    let body = "<DeviceInfo><firmwareVersion>V5.4.0</firmwareVersion></DeviceInfo>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nServer: App-webs/\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = "Unauthorized";
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nServer: App-webs/\r\nWWW-Authenticate: Digest realm=\"IP Camera\"\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                stream.write_all(response.as_bytes()).expect("write");
            }
        });
        let scope = scope::AuditScope {
            interface: "test0".to_string(),
            host_ip: Ipv4Addr::new(127, 0, 0, 2),
            network: Ipv4Addr::new(127, 0, 0, 1),
            prefix: 32,
            gateway: None,
        };
        let device = AuditDevice {
            id: "dev-test".to_string(),
            audit_id: "audit-test".to_string(),
            ip: "127.0.0.1".to_string(),
            mac: None,
            randomized_mac: false,
            oui: None,
            hostname: Some("camera".to_string()),
            device_class: "camera".to_string(),
            vendor: Some("Hikvision".to_string()),
            model: None,
            firmware: None,
            identity_confidence: CveConfidence::Likely,
            is_gateway: false,
            is_self: false,
            critical: false,
            spare: false,
            intrusive: false,
            fragile: true,
            included: true,
            first_seen: 1,
            last_seen: 1,
        };
        let result = fingerprint::FingerprintResult {
            observations: vec![fingerprint::ObservationDraft {
                protocol: "http".to_string(),
                field: "title".to_string(),
                value: "Hikvision Camera".to_string(),
                source: "GET /".to_string(),
            }],
            device_class: "camera".to_string(),
            vendor: Some("Hikvision".to_string()),
            model: Some("DS-2CD".to_string()),
            identity_confidence: CveConfidence::Likely,
            fragile: true,
            http_port: Some(address.port()),
            http_status: Some(200),
            ..fingerprint::FingerprintResult::default()
        };
        let settings = crate::settings::SettingsStore::for_test(SafetyMode::Safe);
        let pack = cve::embedded_pack().expect("pack");
        let scan = scan_device_with_result(
            &scope,
            device,
            result,
            pack,
            AuditLevel::Safe,
            &settings,
            "audit-test",
        )
        .expect("scan");
        server.join().expect("server");
        assert_eq!(scan.device.device_class, "camera");
        assert!(scan.device.fragile);
        assert!(
            scan.checks
                .iter()
                .any(|check| check.entry_id == "CVE-2017-7921"
                    && check.result == CveStatus::Vulnerable),
            "{:?}",
            scan.checks
        );
        assert!(
            scan.findings
                .iter()
                .any(|finding| finding.cve.as_deref() == Some("CVE-2017-7921")
                    && finding.confidence == CveConfidence::Confirmed),
            "{:?}",
            scan.findings
        );
        assert!(
            scan.findings
                .iter()
                .any(|finding| finding.source_key == "config:http-plaintext"),
            "{:?}",
            scan.findings
        );
    }
}

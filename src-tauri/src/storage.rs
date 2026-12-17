use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, Type, ValueRef};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::settings::SafetyMode;
use crate::tools::ToolReport;

pub const SCRATCH_PROJECT_ID: &str = "scratch";
pub const SCRATCH_PROJECT_NAME: &str = "Scratch";

const SCHEMA_VERSION: i64 = 12;
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_json TEXT NOT NULL,
    cwd TEXT,
    status TEXT NOT NULL,
    exit_code INTEGER,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    output_path TEXT,
    audit_id TEXT,
    audit_stage TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    kind,
    ref_id UNINDEXED,
    project_id UNINDEXED,
    title,
    body
);
CREATE TABLE IF NOT EXISTS cve_runs (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL,
    variant_id TEXT NOT NULL,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    variant_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL,
    project_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_started_idx ON jobs(started_at DESC);
CREATE INDEX IF NOT EXISTS jobs_project_started_idx ON jobs(project_id, started_at DESC);
CREATE INDEX IF NOT EXISTS projects_created_idx ON projects(created_at ASC);
CREATE INDEX IF NOT EXISTS cve_runs_started_idx ON cve_runs(started_at DESC);
CREATE TABLE IF NOT EXISTS audits (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    interface TEXT NOT NULL,
    subnet TEXT NOT NULL,
    gateway TEXT,
    level TEXT NOT NULL,
    global_mode_start TEXT NOT NULL,
    global_mode_end TEXT,
    status TEXT NOT NULL,
    abort_reason TEXT,
    attestation_at INTEGER NOT NULL,
    pack_version TEXT NOT NULL,
    app_version TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    retest_of TEXT
);
CREATE TABLE IF NOT EXISTS audit_devices (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    mac TEXT,
    randomized_mac INTEGER NOT NULL,
    oui TEXT,
    hostname TEXT,
    device_class TEXT NOT NULL,
    vendor TEXT,
    model TEXT,
    firmware TEXT,
    identity_confidence TEXT NOT NULL,
    is_gateway INTEGER NOT NULL,
    is_self INTEGER NOT NULL,
    critical INTEGER NOT NULL,
    spare INTEGER NOT NULL,
    intrusive INTEGER NOT NULL,
    fragile INTEGER NOT NULL,
    included INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_observations (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES audit_devices(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    field TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    observed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_checks (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES audit_devices(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL,
    variant_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    result TEXT NOT NULL,
    confidence TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_findings (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES audit_devices(id) ON DELETE CASCADE,
    source_key TEXT NOT NULL,
    entry_id TEXT,
    cve TEXT,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,
    exposure TEXT NOT NULL,
    kev INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    retest_of TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audits_project_started_idx ON audits(project_id, started_at DESC);
CREATE INDEX IF NOT EXISTS audit_devices_audit_idx ON audit_devices(audit_id);
CREATE UNIQUE INDEX IF NOT EXISTS audit_devices_ip_idx ON audit_devices(audit_id, ip);
CREATE UNIQUE INDEX IF NOT EXISTS audit_devices_mac_idx ON audit_devices(audit_id, mac) WHERE mac IS NOT NULL AND randomized_mac = 0;
CREATE INDEX IF NOT EXISTS audit_observations_device_idx ON audit_observations(audit_id, device_id, observed_at);
CREATE INDEX IF NOT EXISTS audit_checks_audit_idx ON audit_checks(audit_id, started_at);
CREATE UNIQUE INDEX IF NOT EXISTS audit_findings_source_idx ON audit_findings(audit_id, device_id, source_key);
CREATE INDEX IF NOT EXISTS audit_findings_audit_idx ON audit_findings(audit_id, severity);
CREATE INDEX IF NOT EXISTS audit_events_audit_idx ON audit_events(audit_id, at);
CREATE TABLE IF NOT EXISTS wifi_handshakes (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    bssid TEXT,
    ssid TEXT,
    channel INTEGER,
    kind TEXT NOT NULL,
    hash_type TEXT NOT NULL,
    source TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    status TEXT NOT NULL,
    verify_detail TEXT NOT NULL,
    cracked INTEGER NOT NULL,
    passphrase TEXT,
    crack_status TEXT NOT NULL,
    crack_tool TEXT,
    crack_message TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    cracked_at INTEGER
);
CREATE TABLE IF NOT EXISTS wordlists (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    source TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    line_count INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS crack_runs (
    id TEXT PRIMARY KEY,
    handshake_id TEXT NOT NULL REFERENCES wifi_handshakes(id) ON DELETE CASCADE,
    wordlist_id TEXT,
    tool TEXT NOT NULL,
    hash_type TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS arsenal_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    template_id TEXT NOT NULL,
    name TEXT NOT NULL,
    mode TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_json TEXT NOT NULL,
    job_id TEXT NOT NULL,
    started_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS msf_modules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source_path TEXT NOT NULL,
    installed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS msf_payloads (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    format TEXT NOT NULL,
    lhost TEXT,
    lport INTEGER NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT,
    size_bytes INTEGER,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    verified_at INTEGER
);
CREATE TABLE IF NOT EXISTS msf_lab_sessions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    exercise_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    status TEXT NOT NULL,
    transcript TEXT NOT NULL,
    code_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    reset_at INTEGER
);
CREATE INDEX IF NOT EXISTS wifi_handshakes_project_idx ON wifi_handshakes(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS wordlists_created_idx ON wordlists(created_at DESC);
CREATE INDEX IF NOT EXISTS crack_runs_handshake_idx ON crack_runs(handshake_id, started_at DESC);
CREATE INDEX IF NOT EXISTS arsenal_runs_project_idx ON arsenal_runs(project_id, started_at DESC);
CREATE INDEX IF NOT EXISTS msf_modules_installed_idx ON msf_modules(installed_at DESC);
CREATE INDEX IF NOT EXISTS msf_payloads_project_idx ON msf_payloads(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS msf_lab_sessions_project_idx ON msf_lab_sessions(project_id, created_at DESC);
CREATE TABLE IF NOT EXISTS lab_sessions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    lab_id TEXT NOT NULL,
    variant TEXT NOT NULL,
    run_id TEXT NOT NULL,
    status TEXT NOT NULL,
    result TEXT NOT NULL,
    network_name TEXT NOT NULL,
    container_name TEXT NOT NULL,
    nft_table TEXT NOT NULL,
    image_ref TEXT NOT NULL,
    subnet TEXT NOT NULL,
    target_ip TEXT NOT NULL,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    limits_json TEXT NOT NULL,
    transcript TEXT NOT NULL,
    progress_json TEXT NOT NULL,
    result_detail TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    reset_at INTEGER,
    replayed_from TEXT
);
CREATE TABLE IF NOT EXISTS lab_images (
    image_ref TEXT PRIMARY KEY,
    digest TEXT NOT NULL,
    approved_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS lab_sessions_project_idx ON lab_sessions(project_id, created_at DESC);
CREATE TABLE IF NOT EXISTS ble_devices (
    address TEXT PRIMARY KEY,
    address_type TEXT NOT NULL,
    name TEXT,
    model_id INTEGER,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    rssi INTEGER,
    tx_power INTEGER,
    connectable INTEGER,
    scannable INTEGER,
    fast_pair_json TEXT,
    service_data_json TEXT NOT NULL,
    manufacturer_data_json TEXT NOT NULL,
    uuids_json TEXT NOT NULL,
    raw_hex TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ble_advertisements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL,
    ts INTEGER NOT NULL,
    rssi INTEGER,
    connectable INTEGER,
    payload_hash TEXT NOT NULL,
    fast_pair_json TEXT,
    service_data_json TEXT NOT NULL,
    manufacturer_data_json TEXT NOT NULL,
    uuids_json TEXT NOT NULL,
    raw_hex TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ble_advertisements_address_idx ON ble_advertisements(address, ts DESC);
CREATE INDEX IF NOT EXISTS ble_advertisements_ts_idx ON ble_advertisements(ts DESC);
CREATE TABLE IF NOT EXISTS ble_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    address TEXT NOT NULL,
    address_type TEXT NOT NULL,
    kind TEXT NOT NULL,
    mode TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    adapter TEXT,
    bluez_version TEXT,
    model_id INTEGER,
    model_name TEXT,
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ble_runs_project_idx ON ble_runs(project_id, started_at DESC);
CREATE TABLE IF NOT EXISTS geomac_pins (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    label TEXT NOT NULL,
    bssid TEXT,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    source TEXT NOT NULL,
    category TEXT NOT NULL,
    accuracy_m INTEGER,
    notes TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS geomac_pins_project_idx ON geomac_pins(project_id, created_at DESC);
CREATE TABLE IF NOT EXISTS ble_hfp_recordings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    address TEXT NOT NULL,
    address_type TEXT NOT NULL,
    file_name TEXT,
    source_node TEXT NOT NULL,
    card TEXT NOT NULL,
    profile TEXT NOT NULL,
    codec TEXT NOT NULL,
    sample_rate INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    kept INTEGER NOT NULL,
    deleted INTEGER NOT NULL,
    encrypted INTEGER NOT NULL,
    privacy_level TEXT NOT NULL,
    upload_status TEXT NOT NULL,
    upload_host TEXT,
    upload_at INTEGER,
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ble_hfp_recordings_project_idx ON ble_hfp_recordings(project_id, started_at DESC);
CREATE TABLE IF NOT EXISTS lab_packages (
    lab_id TEXT NOT NULL,
    version TEXT NOT NULL,
    title TEXT NOT NULL,
    author TEXT NOT NULL,
    license TEXT NOT NULL,
    package_sha256 TEXT NOT NULL,
    signer_public_key TEXT,
    signature_status TEXT NOT NULL,
    source TEXT NOT NULL,
    installed_at INTEGER NOT NULL,
    PRIMARY KEY (lab_id, version)
);
CREATE TABLE IF NOT EXISTS lab_trusted_keys (
    author TEXT NOT NULL,
    public_key TEXT NOT NULL,
    pinned_at INTEGER NOT NULL,
    PRIMARY KEY (author, public_key)
);
CREATE TABLE IF NOT EXISTS lab_media_acks (
    lab_id TEXT PRIMARY KEY,
    notice_hash TEXT NOT NULL,
    acknowledged_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS lab_packages_installed_idx ON lab_packages(installed_at DESC, lab_id ASC);
CREATE TABLE IF NOT EXISTS cve_pack_updates (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    pack_version TEXT NOT NULL,
    min_app_version TEXT NOT NULL,
    published_at TEXT NOT NULL,
    sources_fetched_at TEXT NOT NULL,
    entries_sha256 TEXT NOT NULL,
    entry_count INTEGER NOT NULL,
    pack_sha256 TEXT NOT NULL,
    signature TEXT NOT NULL,
    signer_public_key TEXT NOT NULL,
    file_name TEXT NOT NULL,
    installed_at INTEGER NOT NULL
);
";

const SEARCH_SQL: &str = "SELECT kind, ref_id, project_id, title, \
    snippet(search_fts, 4, '[', ']', ' ... ', 12), \
    highlight(search_fts, 3, '[', ']'), \
    CASE search_fts.kind \
      WHEN 'audit' THEN search_fts.ref_id \
      WHEN 'device' THEN (SELECT audit_id FROM audit_devices WHERE id = search_fts.ref_id) \
      WHEN 'finding' THEN (SELECT audit_id FROM audit_findings WHERE id = search_fts.ref_id) \
      ELSE NULL \
    END AS audit_id \
    FROM search_fts \
    WHERE search_fts MATCH ?1 AND (?2 IS NULL OR project_id = ?2) \
    ORDER BY bm25(search_fts) LIMIT ?3";

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROJECT_NAME_CHARS: usize = 80;
const MAX_PROJECT_SCOPE_CHARS: usize = 500;
const MAX_LIMIT: usize = 100;
const MAX_CVE_RUNS: usize = 500;
const MAX_CVE_EVIDENCE_BYTES: usize = 8 * 1024;
const MAX_CVE_REASON_CHARS: usize = 200;
const MAX_AUDIT_DEVICES: usize = 256;
const MAX_AUDIT_OBSERVATIONS: usize = 20_000;
const MAX_AUDIT_CHECKS: usize = 5_000;
const MAX_AUDIT_FINDINGS: usize = 2_000;
const MAX_AUDIT_EVENTS: usize = 1_000;
const MAX_AUDIT_REASON_CHARS: usize = 200;
const MAX_AUDIT_EVIDENCE_BYTES: usize = 8 * 1024;
const MAX_AUDIT_LIST: usize = 100;
const MAX_QUERY_TERMS: usize = 16;
const MAX_TERM_CHARS: usize = 64;
const MAX_QUERY_CHARS: usize = 512;
const MAX_HANDSHAKE_LIST: usize = 200;
const MAX_WORDLIST_LIST: usize = 200;
const MAX_CRACK_RUNS: usize = 200;
const MAX_ARSENAL_RUNS: usize = 500;
const MAX_ARSENAL_RUN_LIST: usize = 200;
const MAX_MSF_MODULES: usize = 500;
const MAX_MSF_MODULE_LIST: usize = 200;
const MAX_MSF_PAYLOADS: usize = 200;
const MAX_MSF_PAYLOAD_LIST: usize = 200;
const MAX_MSF_LAB_SESSIONS: usize = 500;
const MAX_MSF_LAB_SESSION_LIST: usize = 200;
const MAX_MSF_LAB_TRANSCRIPT_BYTES: usize = 256 * 1024;
const MAX_LAB_SESSIONS: usize = 500;
const MAX_LAB_SESSION_LIST: usize = 200;
const MAX_LAB_TRANSCRIPT_BYTES: usize = 256 * 1024;
const MAX_LAB_JSON_BYTES: usize = 16 * 1024;
const MAX_LAB_DETAIL_CHARS: usize = 4000;
const MAX_BLE_DEVICE_LIST: usize = 300;
const MAX_BLE_ADVERTISEMENT_LIST: usize = 200;
const MAX_BLE_ADVERTISEMENTS: usize = 50_000;
const BLE_ADVERTISEMENT_RETENTION_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_BLE_RUNS: usize = 1_000;
const MAX_BLE_RUN_LIST: usize = 200;
const MAX_BLE_EVIDENCE_BYTES: usize = 64 * 1024;
const MAX_BLE_REASON_CHARS: usize = 1_000;
const MAX_GEOMAC_PINS: usize = 5_000;
const MAX_GEOMAC_PIN_LIST: usize = 5_000;
const MAX_GEOMAC_LABEL_CHARS: usize = 120;
const MAX_GEOMAC_NOTES_CHARS: usize = 500;
const MAX_BLE_HFP_RECORDINGS: usize = 1_000;
const MAX_BLE_HFP_RECORDING_LIST: usize = 200;
const MAX_BLE_HFP_FILE_NAME_CHARS: usize = 160;
const MAX_HANDSHAKE_NAME_CHARS: usize = 120;
const MAX_HANDSHAKE_TEXT_CHARS: usize = 4000;
const MAX_INDEX_TITLE_CHARS: usize = 500;
const MAX_INDEX_BODY_CHARS: usize = 4000;
const PROJECT_ID_ATTEMPTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobStatus {
    Running,
    Exited,
    Cancelled,
    Failed,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Running => "running",
            JobStatus::Exited => "exited",
            JobStatus::Cancelled => "cancelled",
            JobStatus::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "running" => Some(JobStatus::Running),
            "exited" => Some(JobStatus::Exited),
            "cancelled" => Some(JobStatus::Cancelled),
            "failed" => Some(JobStatus::Failed),
            _ => None,
        }
    }
}

impl FromSql for JobStatus {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        JobStatus::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SearchKind {
    Project,
    Tool,
    Job,
    Audit,
    Device,
    Finding,
}

impl SearchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SearchKind::Project => "project",
            SearchKind::Tool => "tool",
            SearchKind::Job => "job",
            SearchKind::Audit => "audit",
            SearchKind::Device => "device",
            SearchKind::Finding => "finding",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "project" => Some(SearchKind::Project),
            "tool" => Some(SearchKind::Tool),
            "job" => Some(SearchKind::Job),
            "audit" => Some(SearchKind::Audit),
            "device" => Some(SearchKind::Device),
            "finding" => Some(SearchKind::Finding),
            _ => None,
        }
    }
}

impl FromSql for SearchKind {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        SearchKind::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRecord {
    pub id: String,
    pub project_id: String,
    pub tool: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub status: JobStatus,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub output_path: Option<String>,
    #[serde(default)]
    pub audit_id: Option<String>,
    #[serde(default)]
    pub audit_stage: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    pub kind: SearchKind,
    pub id: String,
    pub title: String,
    pub snippet: String,
    pub project_id: Option<String>,
    #[serde(default)]
    pub audit_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CveStatus {
    Vulnerable,
    Safe,
    Unknown,
    Error,
    Skipped,
}

impl CveStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CveStatus::Vulnerable => "vulnerable",
            CveStatus::Safe => "safe",
            CveStatus::Unknown => "unknown",
            CveStatus::Error => "error",
            CveStatus::Skipped => "skipped",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "vulnerable" => Some(CveStatus::Vulnerable),
            "safe" => Some(CveStatus::Safe),
            "unknown" => Some(CveStatus::Unknown),
            "error" => Some(CveStatus::Error),
            "skipped" => Some(CveStatus::Skipped),
            _ => None,
        }
    }
}

impl FromSql for CveStatus {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        CveStatus::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CveConfidence {
    Confirmed,
    Likely,
    #[default]
    Unknown,
}

impl CveConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            CveConfidence::Confirmed => "confirmed",
            CveConfidence::Likely => "likely",
            CveConfidence::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "confirmed" => Some(CveConfidence::Confirmed),
            "likely" => Some(CveConfidence::Likely),
            "unknown" => Some(CveConfidence::Unknown),
            _ => None,
        }
    }
}

impl FromSql for CveConfidence {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        CveConfidence::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CveEvidence {
    pub baseline_status: Option<u16>,
    pub probe_status: Option<u16>,
    pub content_type: Option<String>,
    pub body_sha256: Option<String>,
    pub body_bytes: Option<usize>,
    pub matched: Vec<String>,
    pub failed: Vec<String>,
    pub requests_sent: u8,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveRunRecord {
    pub id: String,
    pub entry_id: String,
    pub variant_id: String,
    pub target: String,
    pub mode: crate::settings::SafetyMode,
    pub variant_mode: crate::settings::SafetyMode,
    pub status: CveStatus,
    pub confidence: CveConfidence,
    pub reason: String,
    pub evidence: CveEvidence,
    pub started_at: i64,
    pub finished_at: i64,
    pub project_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditLevel {
    Safe,
    Intrusive,
    Destructive,
}

impl AuditLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditLevel::Safe => "safe",
            AuditLevel::Intrusive => "intrusive",
            AuditLevel::Destructive => "destructive",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "safe" => Some(AuditLevel::Safe),
            "intrusive" => Some(AuditLevel::Intrusive),
            "destructive" => Some(AuditLevel::Destructive),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            AuditLevel::Safe => 0,
            AuditLevel::Intrusive => 1,
            AuditLevel::Destructive => 2,
        }
    }

    pub fn allows(self, requested: Self) -> bool {
        requested.rank() <= self.rank()
    }
}

impl FromSql for AuditLevel {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        AuditLevel::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditStatus {
    Review,
    Running,
    Completed,
    AbortedLinkLost,
    AbortedScope,
    Failed,
}

impl AuditStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditStatus::Review => "review",
            AuditStatus::Running => "running",
            AuditStatus::Completed => "completed",
            AuditStatus::AbortedLinkLost => "aborted-link-lost",
            AuditStatus::AbortedScope => "aborted-scope",
            AuditStatus::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "review" => Some(AuditStatus::Review),
            "running" => Some(AuditStatus::Running),
            "completed" => Some(AuditStatus::Completed),
            "aborted-link-lost" => Some(AuditStatus::AbortedLinkLost),
            "aborted-scope" => Some(AuditStatus::AbortedScope),
            "failed" => Some(AuditStatus::Failed),
            _ => None,
        }
    }

    pub fn terminal(self) -> bool {
        !matches!(self, AuditStatus::Review | AuditStatus::Running)
    }
}

impl FromSql for AuditStatus {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let text = String::column_result(value)?;
        AuditStatus::parse(&text).ok_or(FromSqlError::InvalidType)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub id: String,
    pub project_id: String,
    pub interface: String,
    pub subnet: String,
    pub gateway: Option<String>,
    pub level: AuditLevel,
    pub global_mode_start: crate::settings::SafetyMode,
    pub global_mode_end: Option<crate::settings::SafetyMode>,
    pub status: AuditStatus,
    pub abort_reason: Option<String>,
    pub attestation_at: i64,
    pub pack_version: String,
    pub app_version: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    #[serde(default)]
    pub retest_of: Option<String>,
    #[serde(default)]
    pub devices: Vec<AuditDevice>,
    #[serde(default)]
    pub observations: Vec<AuditObservation>,
    #[serde(default)]
    pub checks: Vec<AuditCheck>,
    #[serde(default)]
    pub findings: Vec<AuditFinding>,
    #[serde(default)]
    pub events: Vec<AuditEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSummary {
    pub id: String,
    pub project_id: String,
    pub interface: String,
    pub subnet: String,
    pub gateway: Option<String>,
    pub level: AuditLevel,
    pub status: AuditStatus,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub device_count: usize,
    pub finding_count: usize,
    #[serde(default)]
    pub retest_of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditDevice {
    pub id: String,
    pub audit_id: String,
    pub ip: String,
    pub mac: Option<String>,
    pub randomized_mac: bool,
    pub oui: Option<String>,
    pub hostname: Option<String>,
    pub device_class: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub identity_confidence: CveConfidence,
    pub is_gateway: bool,
    pub is_self: bool,
    pub critical: bool,
    pub spare: bool,
    pub intrusive: bool,
    pub fragile: bool,
    pub included: bool,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditObservation {
    pub id: String,
    pub audit_id: String,
    pub device_id: String,
    pub protocol: String,
    pub field: String,
    pub value: String,
    pub source: String,
    pub observed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditCheck {
    pub id: String,
    pub audit_id: String,
    pub device_id: String,
    pub entry_id: String,
    pub variant_id: String,
    pub mode: crate::settings::SafetyMode,
    pub result: CveStatus,
    pub confidence: CveConfidence,
    pub reason: String,
    pub evidence: CveEvidence,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFinding {
    pub id: String,
    pub audit_id: String,
    pub device_id: String,
    pub source_key: String,
    pub entry_id: Option<String>,
    pub cve: Option<String>,
    pub category: String,
    pub severity: String,
    pub confidence: CveConfidence,
    pub status: String,
    pub title: String,
    pub evidence: String,
    pub remediation: String,
    pub exposure: String,
    pub kev: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    pub retest_of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: String,
    pub audit_id: String,
    pub kind: String,
    pub payload: String,
    pub at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeRecord {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub bssid: Option<String>,
    pub ssid: Option<String>,
    pub channel: Option<u8>,
    pub kind: String,
    pub hash_type: String,
    pub source: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub status: String,
    pub verify_detail: String,
    pub cracked: bool,
    pub passphrase: Option<String>,
    pub crack_status: String,
    pub crack_tool: Option<String>,
    pub crack_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub cracked_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WordlistRecord {
    pub id: String,
    pub name: String,
    pub path: String,
    pub source: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub line_count: usize,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrackRunRecord {
    pub id: String,
    pub handshake_id: String,
    pub wordlist_id: Option<String>,
    pub tool: String,
    pub hash_type: String,
    pub status: String,
    pub message: String,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArsenalRunRecord {
    pub id: String,
    pub project_id: String,
    pub template_id: String,
    pub name: String,
    pub mode: SafetyMode,
    pub tool: String,
    pub args: Vec<String>,
    pub job_id: String,
    pub started_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfModuleRecord {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub relative_path: String,
    pub path: String,
    pub sha256: String,
    pub source_path: String,
    pub installed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfPayloadRecord {
    pub id: String,
    pub project_id: String,
    pub job_id: String,
    pub payload: String,
    pub format: String,
    pub lhost: Option<String>,
    pub lport: u16,
    pub path: String,
    pub sha256: Option<String>,
    pub size_bytes: Option<u64>,
    pub status: String,
    pub created_at: i64,
    pub verified_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfLabSessionRecord {
    pub id: String,
    pub project_id: String,
    pub exercise_id: String,
    pub run_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub status: String,
    pub transcript: String,
    pub code_json: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub reset_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabSessionRecord {
    pub id: String,
    pub project_id: String,
    pub lab_id: String,
    pub variant: String,
    pub run_id: String,
    pub status: String,
    pub result: String,
    pub network_name: String,
    pub container_name: String,
    pub nft_table: String,
    pub image_ref: String,
    pub subnet: String,
    pub target_ip: String,
    pub target_host: String,
    pub target_port: u16,
    pub limits_json: String,
    pub transcript: String,
    pub progress_json: String,
    pub result_detail: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub reset_at: Option<i64>,
    pub replayed_from: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabImageRecord {
    pub image_ref: String,
    pub digest: String,
    pub approved_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabPackageRecord {
    pub lab_id: String,
    pub version: String,
    pub title: String,
    pub author: String,
    pub license: String,
    pub package_sha256: String,
    pub signer_public_key: Option<String>,
    pub signature_status: String,
    pub source: String,
    pub installed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabTrustedKeyRecord {
    pub author: String,
    pub public_key: String,
    pub pinned_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabMediaAckRecord {
    pub lab_id: String,
    pub notice_hash: String,
    pub acknowledged_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CvePackUpdateRecord {
    pub pack_version: String,
    pub min_app_version: String,
    pub published_at: String,
    pub sources_fetched_at: String,
    pub entries_sha256: String,
    pub entry_count: i64,
    pub pack_sha256: String,
    pub signature: String,
    pub signer_public_key: String,
    pub file_name: String,
    pub installed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleDeviceRecord {
    pub address: String,
    pub address_type: String,
    pub name: Option<String>,
    pub model_id: Option<u32>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub rssi: Option<i16>,
    pub tx_power: Option<i16>,
    pub connectable: Option<bool>,
    pub scannable: Option<bool>,
    pub fast_pair_json: Option<String>,
    pub service_data_json: String,
    pub manufacturer_data_json: String,
    pub uuids_json: String,
    pub raw_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleAdvertisementRecord {
    pub id: i64,
    pub address: String,
    pub ts: i64,
    pub rssi: Option<i16>,
    pub connectable: Option<bool>,
    pub payload_hash: String,
    pub fast_pair_json: Option<String>,
    pub service_data_json: String,
    pub manufacturer_data_json: String,
    pub uuids_json: String,
    pub raw_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleRunRecord {
    pub id: String,
    pub project_id: String,
    pub address: String,
    pub address_type: String,
    pub kind: String,
    pub mode: String,
    pub verdict: String,
    pub reason: String,
    pub evidence_json: String,
    pub adapter: Option<String>,
    pub bluez_version: Option<String>,
    pub model_id: Option<u32>,
    pub model_name: Option<String>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleHfpRecordingRecord {
    pub id: String,
    pub project_id: String,
    pub address: String,
    pub address_type: String,
    pub file_name: Option<String>,
    pub source_node: String,
    pub card: String,
    pub profile: String,
    pub codec: String,
    pub sample_rate: i64,
    pub duration_ms: i64,
    pub bytes: i64,
    pub sha256: String,
    pub kept: bool,
    pub deleted: bool,
    pub encrypted: bool,
    pub privacy_level: String,
    pub upload_status: String,
    pub upload_host: Option<String>,
    pub upload_at: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeomacPinRecord {
    pub id: String,
    pub project_id: String,
    pub label: String,
    pub bssid: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub source: String,
    pub category: String,
    pub accuracy_m: Option<i64>,
    pub notes: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolIndexRecord {
    pub id: String,
    pub title: String,
    pub body: String,
}

impl ToolIndexRecord {
    pub fn from_report(report: &ToolReport) -> Self {
        let body = match (report.installed, report.version.as_deref()) {
            (true, Some(version)) => format!("installed {} version {}", report.binary, version),
            (true, None) => format!("installed {}", report.binary),
            (false, _) => format!("missing {}", report.binary),
        };
        Self {
            id: report.id.clone(),
            title: report.id.clone(),
            body,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataCounts {
    pub projects: i64,
    pub jobs: i64,
    pub audits: i64,
    pub cve_runs: i64,
    pub arsenal_runs: i64,
    pub wifi_handshakes: i64,
    pub wordlists: i64,
    pub crack_runs: i64,
    pub msf_modules: i64,
    pub msf_payloads: i64,
    pub msf_lab_sessions: i64,
    pub lab_sessions: i64,
    pub lab_packages: i64,
    pub ble_devices: i64,
    pub ble_hfp_recordings: i64,
    pub geomac_pins: i64,
    pub cve_pack_updates: i64,
}

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
    data_dir: PathBuf,
    jobs_dir: PathBuf,
    state_dir: PathBuf,
    reports_dir: PathBuf,
}

impl From<rusqlite::Error> for AppError {
    fn from(error: rusqlite::Error) -> Self {
        Self::new(format!("database error: {error}"))
    }
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let path = path.as_ref();
        let data_dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let jobs_dir = data_dir.join("jobs");
        let state_dir = data_dir.clone();
        let connection = open_database_file(path)?;
        Self::from_connection(connection, data_dir, jobs_dir, state_dir, true)
    }

    pub fn open_in_memory() -> Result<Self, AppError> {
        let base = std::env::temp_dir().join(format!("crucible-memory-{}", new_project_id()));
        let connection = Connection::open_in_memory()?;
        Self::from_connection(connection, base.clone(), base.join("jobs"), base, false)
    }

    pub fn open_default() -> Result<Self, AppError> {
        let data_dir = data_home()?.join("crucible");
        let state_dir = state_home()?.join("crucible");
        let jobs_dir = state_dir.join("jobs");
        let connection = open_database_file(&data_dir.join("crucible.sqlite3"))?;
        Self::from_connection(connection, data_dir, jobs_dir, state_dir, true)
    }

    fn from_connection(
        connection: Connection,
        data_dir: PathBuf,
        jobs_dir: PathBuf,
        state_dir: PathBuf,
        create_directories: bool,
    ) -> Result<Self, AppError> {
        configure_database(&connection)?;
        migrate(&connection)?;
        let reports_dir = data_dir.join("reports");
        if create_directories {
            create_private_dir(&data_dir)?;
            create_private_dir(&reports_dir)?;
            if let Some(parent) = jobs_dir.parent() {
                create_private_dir(parent)?;
            }
            create_private_dir(&jobs_dir)?;
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            data_dir,
            jobs_dir,
            state_dir,
            reports_dir,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn jobs_dir(&self) -> &Path {
        &self.jobs_dir
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn reports_dir(&self) -> &Path {
        &self.reports_dir
    }

    pub fn handshakes_dir(&self) -> PathBuf {
        self.data_dir.join("handshakes")
    }

    pub fn wordlists_dir(&self) -> PathBuf {
        self.data_dir.join("wordlists")
    }

    pub fn captures_dir(&self) -> PathBuf {
        self.data_dir.join("captures")
    }

    pub fn msf_dir(&self) -> PathBuf {
        self.data_dir.join("msf")
    }

    pub fn msf_modules_dir(&self) -> PathBuf {
        self.msf_dir().join("modules")
    }

    pub fn msf_lab_dir(&self) -> PathBuf {
        self.msf_dir().join("lab")
    }

    pub fn payloads_dir(&self) -> PathBuf {
        self.data_dir.join("payloads")
    }

    pub fn cve_pack_dir(&self) -> PathBuf {
        self.data_dir.join("cve-pack")
    }

    pub fn job_output_path(&self, job_id: &str) -> PathBuf {
        self.jobs_dir
            .join(format!("{}.jsonl", safe_file_stem(job_id)))
    }

    pub fn job_stdout_path(&self, job_id: &str) -> PathBuf {
        self.jobs_dir
            .join(format!("{}.stdout", safe_file_stem(job_id)))
    }

    pub fn open_job_log(&self, job_id: &str) -> Result<File, AppError> {
        create_private_dir(&self.jobs_dir)?;
        let path = self.job_output_path(job_id);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    pub fn open_job_stdout(&self, job_id: &str) -> Result<File, AppError> {
        create_private_dir(&self.jobs_dir)?;
        let path = self.job_stdout_path(job_id);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    pub fn list_projects(&self) -> Result<Vec<Project>, AppError> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, name, scope, created_at, updated_at FROM projects \
                 ORDER BY created_at ASC, rowid ASC",
            )?;
            let rows = statement.query_map([], project_from_row)?;
            let mut projects = Vec::new();
            for project in rows {
                projects.push(project?);
            }
            Ok(projects)
        })
    }

    pub fn create_project(&self, name: &str, scope: &str) -> Result<Project, AppError> {
        let name = validate_project_name(name)?;
        let scope = validate_project_scope(scope)?;
        self.with_connection(|connection| {
            for _ in 0..PROJECT_ID_ATTEMPTS {
                let now = now_millis();
                let project = Project {
                    id: new_project_id(),
                    name: name.clone(),
                    scope: scope.clone(),
                    created_at: now,
                    updated_at: now,
                };
                let transaction = connection.unchecked_transaction()?;
                match transaction.execute(
                    "INSERT INTO projects (id, name, scope, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        project.id,
                        project.name,
                        project.scope,
                        project.created_at,
                        project.updated_at
                    ],
                ) {
                    Ok(_) => {
                        write_document(
                            &transaction,
                            SearchKind::Project,
                            &project.id,
                            Some(&project.id),
                            &project.name,
                            &project.scope,
                        )?;
                        transaction.commit()?;
                        return Ok(project);
                    }
                    Err(rusqlite::Error::SqliteFailure(error, _))
                        if error.code == ErrorCode::ConstraintViolation => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(AppError::new("could not allocate a project id"))
        })
    }

    pub fn get_project(&self, project_id: &str) -> Result<Option<Project>, AppError> {
        self.with_connection(|connection| Ok(project_by_id(connection, project_id)?))
    }

    pub fn insert_job(&self, record: &JobRecord) -> Result<(), AppError> {
        let args_json = serde_json::to_string(&record.args)?;
        self.with_connection(|connection| {
            let project = ensure_project(connection, &record.project_id)?;
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "INSERT INTO jobs (id, project_id, tool, args_json, cwd, status, exit_code, \
                 started_at, finished_at, output_path, audit_id, audit_stage) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    record.id,
                    record.project_id,
                    record.tool,
                    args_json,
                    record.cwd,
                    record.status.as_str(),
                    record.exit_code,
                    record.started_at,
                    record.finished_at,
                    record.output_path,
                    record.audit_id,
                    record.audit_stage
                ],
            )?;
            write_job_document(&transaction, record, &project)?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn finish_job(
        &self,
        job_id: &str,
        status: JobStatus,
        exit_code: Option<i32>,
    ) -> Result<JobRecord, AppError> {
        self.with_connection(|connection| {
            ensure_job(connection, job_id)?;
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "UPDATE jobs SET \
                 status = CASE WHEN status = 'cancelled' THEN status ELSE ?2 END, \
                 exit_code = ?3, finished_at = ?4 WHERE id = ?1",
                params![job_id, status.as_str(), exit_code, now_millis()],
            )?;
            let record = job_by_id(&transaction, job_id)?
                .ok_or_else(|| AppError::new(format!("unknown job: {job_id}")))?;
            let project = ensure_project(&transaction, &record.project_id)?;
            write_job_document(&transaction, &record, &project)?;
            transaction.commit()?;
            Ok(record)
        })
    }

    pub fn mark_cancelled(&self, job_id: &str) -> Result<JobRecord, AppError> {
        self.with_connection(|connection| {
            let record = ensure_job(connection, job_id)?;
            let transaction = connection.unchecked_transaction()?;
            if record.status == JobStatus::Running {
                transaction.execute(
                    "UPDATE jobs SET status = ?2 WHERE id = ?1",
                    params![job_id, JobStatus::Cancelled.as_str()],
                )?;
            }
            let record = job_by_id(&transaction, job_id)?
                .ok_or_else(|| AppError::new(format!("unknown job: {job_id}")))?;
            let project = ensure_project(&transaction, &record.project_id)?;
            write_job_document(&transaction, &record, &project)?;
            transaction.commit()?;
            Ok(record)
        })
    }

    pub fn list_jobs(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobRecord>, AppError> {
        let limit = clamp_limit(limit);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, tool, args_json, cwd, status, exit_code, started_at, \
                 finished_at, output_path, audit_id, audit_stage FROM jobs \
                 WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY started_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![project_id, limit as i64], job_from_row)?;
            let mut jobs = Vec::new();
            for job in rows {
                jobs.push(job?);
            }
            Ok(jobs)
        })
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>, AppError> {
        self.with_connection(|connection| Ok(job_by_id(connection, job_id)?))
    }

    pub fn insert_cve_run(&self, run: &CveRunRecord) -> Result<(), AppError> {
        validate_cve_run(run)?;
        let evidence_json = serde_json::to_string(&run.evidence)?;
        if evidence_json.len() > MAX_CVE_EVIDENCE_BYTES {
            return Err(AppError::invalid(format!(
                "CVE evidence exceeds {MAX_CVE_EVIDENCE_BYTES} bytes"
            )));
        }
        self.with_connection(|connection| {
            ensure_project(connection, &run.project_id)?;
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "INSERT INTO cve_runs (id, entry_id, variant_id, target, mode, variant_mode, \
                 status, confidence, reason, evidence_json, started_at, finished_at, project_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    run.id,
                    run.entry_id,
                    run.variant_id,
                    run.target,
                    run.mode.as_str(),
                    run.variant_mode.as_str(),
                    run.status.as_str(),
                    run.confidence.as_str(),
                    run.reason,
                    evidence_json,
                    run.started_at,
                    run.finished_at,
                    run.project_id
                ],
            )?;
            transaction.execute(
                "DELETE FROM cve_runs WHERE id NOT IN \
                 (SELECT id FROM cve_runs ORDER BY started_at DESC, rowid DESC LIMIT ?1)",
                [MAX_CVE_RUNS as i64],
            )?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn list_cve_runs(&self, limit: usize) -> Result<Vec<CveRunRecord>, AppError> {
        let limit = limit.clamp(1, MAX_CVE_RUNS);
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, entry_id, variant_id, target, mode, variant_mode, status, \
                 confidence, reason, evidence_json, started_at, finished_at, project_id \
                 FROM cve_runs ORDER BY started_at DESC, rowid DESC LIMIT ?1",
            )?;
            let rows = statement.query_map([limit as i64], cve_run_from_row)?;
            let mut runs = Vec::new();
            for run in rows {
                runs.push(run?);
            }
            Ok(runs)
        })
    }

    pub fn create_audit(
        &self,
        record: &AuditRecord,
        devices: &[AuditDevice],
    ) -> Result<(), AppError> {
        validate_audit(record)?;
        if devices.len() > MAX_AUDIT_DEVICES {
            return Err(AppError::invalid(format!(
                "an audit may contain at most {MAX_AUDIT_DEVICES} devices"
            )));
        }
        let mut seen_ids = std::collections::HashSet::new();
        let mut seen_ips = std::collections::HashSet::new();
        for device in devices {
            validate_audit_device(device)?;
            if device.audit_id != record.id {
                return Err(AppError::invalid(
                    "audit device belongs to a different audit",
                ));
            }
            if !seen_ids.insert(device.id.as_str()) || !seen_ips.insert(device.ip.as_str()) {
                return Err(AppError::invalid(
                    "audit devices must have unique ids and addresses",
                ));
            }
        }
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            if let Some(previous_id) = &record.retest_of {
                if previous_id == &record.id {
                    return Err(AppError::invalid("an audit cannot retest itself"));
                }
                let previous = audit_by_id(connection, previous_id)?
                    .ok_or_else(|| AppError::invalid("unknown retest source audit"))?;
                if previous.project_id != record.project_id {
                    return Err(AppError::invalid(
                        "a retest must stay in the same project as its source audit",
                    ));
                }
            }
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "INSERT INTO audits (id, project_id, interface, subnet, gateway, level, \
                 global_mode_start, global_mode_end, status, abort_reason, attestation_at, \
                 pack_version, app_version, started_at, finished_at, retest_of) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    record.id,
                    record.project_id,
                    record.interface,
                    record.subnet,
                    record.gateway,
                    record.level.as_str(),
                    record.global_mode_start.as_str(),
                    record.global_mode_end.map(|mode| mode.as_str()),
                    record.status.as_str(),
                    record.abort_reason,
                    record.attestation_at,
                    record.pack_version,
                    record.app_version,
                    record.started_at,
                    record.finished_at,
                    record.retest_of
                ],
            )?;
            for device in devices {
                insert_audit_device(&transaction, device)?;
            }
            write_audit_document(&transaction, record)?;
            for device in devices {
                write_device_document(&transaction, device)?;
            }
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn get_audit(&self, audit_id: &str) -> Result<Option<AuditRecord>, AppError> {
        self.with_connection(|connection| {
            let Some(mut record) = audit_by_id(connection, audit_id)? else {
                return Ok(None);
            };
            let mut devices: Vec<AuditDevice> = {
                let mut statement = connection.prepare(
                    "SELECT id, audit_id, ip, mac, randomized_mac, oui, hostname, device_class, \
                     vendor, model, firmware, identity_confidence, is_gateway, is_self, critical, \
                     spare, intrusive, fragile, included, first_seen, last_seen \
                     FROM audit_devices WHERE audit_id = ?1",
                )?;
                let rows = statement.query_map([audit_id], audit_device_from_row)?;
                let mut devices = Vec::new();
                for device in rows {
                    devices.push(device?);
                }
                devices
            };
            devices.sort_by(|left, right| {
                right
                    .is_gateway
                    .cmp(&left.is_gateway)
                    .then_with(|| ip_sort_key(&left.ip).cmp(&ip_sort_key(&right.ip)))
                    .then_with(|| left.id.cmp(&right.id))
            });
            let mut observations = {
                let mut statement = connection.prepare(
                    "SELECT id, audit_id, device_id, protocol, field, value, source, observed_at \
                     FROM audit_observations WHERE audit_id = ?1 ORDER BY observed_at ASC, id ASC",
                )?;
                let rows = statement.query_map([audit_id], audit_observation_from_row)?;
                let mut observations = Vec::new();
                for observation in rows {
                    observations.push(observation?);
                }
                observations
            };
            observations.sort_by(|left, right| {
                left.observed_at
                    .cmp(&right.observed_at)
                    .then_with(|| left.id.cmp(&right.id))
            });
            let mut checks = {
                let mut statement = connection.prepare(
                    "SELECT id, audit_id, device_id, entry_id, variant_id, mode, result, \
                     confidence, reason, evidence_json, started_at, finished_at \
                     FROM audit_checks WHERE audit_id = ?1 ORDER BY started_at ASC, id ASC",
                )?;
                let rows = statement.query_map([audit_id], audit_check_from_row)?;
                let mut checks = Vec::new();
                for check in rows {
                    checks.push(check?);
                }
                checks
            };
            checks.sort_by(|left, right| {
                left.started_at
                    .cmp(&right.started_at)
                    .then_with(|| left.id.cmp(&right.id))
            });
            let mut findings = {
                let mut statement = connection.prepare(
                    "SELECT id, audit_id, device_id, source_key, entry_id, cve, category, severity, \
                     confidence, status, title, evidence, remediation, exposure, kev, first_seen, \
                     last_seen, retest_of FROM audit_findings WHERE audit_id = ?1",
                )?;
                let rows = statement.query_map([audit_id], audit_finding_from_row)?;
                let mut findings = Vec::new();
                for finding in rows {
                    findings.push(finding?);
                }
                findings
            };
            findings.sort_by(|left, right| {
                severity_rank(&right.severity)
                    .cmp(&severity_rank(&left.severity))
                    .then_with(|| left.title.cmp(&right.title))
                    .then_with(|| left.id.cmp(&right.id))
            });
            let mut events = {
                let mut statement = connection.prepare(
                    "SELECT id, audit_id, kind, payload_json, at FROM audit_events \
                     WHERE audit_id = ?1 ORDER BY at ASC, id ASC",
                )?;
                let rows = statement.query_map([audit_id], audit_event_from_row)?;
                let mut events = Vec::new();
                for event in rows {
                    events.push(event?);
                }
                events
            };
            events.sort_by(|left, right| {
                left.at.cmp(&right.at).then_with(|| left.id.cmp(&right.id))
            });
            record.devices = devices;
            record.observations = observations;
            record.checks = checks;
            record.findings = findings;
            record.events = events;
            Ok(Some(record))
        })
    }

    pub fn list_audits(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditSummary>, AppError> {
        let limit = limit.clamp(1, MAX_AUDIT_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT a.id, a.project_id, a.interface, a.subnet, a.gateway, a.level, a.status, \
                 a.started_at, a.finished_at, \
                 (SELECT COUNT(*) FROM audit_devices d WHERE d.audit_id = a.id), \
                 (SELECT COUNT(*) FROM audit_findings f WHERE f.audit_id = a.id), a.retest_of \
                 FROM audits a WHERE (?1 IS NULL OR a.project_id = ?1) \
                 ORDER BY a.started_at DESC, a.rowid DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![project_id, limit as i64], |row| {
                Ok(AuditSummary {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    interface: row.get(2)?,
                    subnet: row.get(3)?,
                    gateway: row.get(4)?,
                    level: row.get(5)?,
                    status: row.get(6)?,
                    started_at: row.get(7)?,
                    finished_at: row.get(8)?,
                    device_count: row.get::<_, i64>(9)?.max(0) as usize,
                    finding_count: row.get::<_, i64>(10)?.max(0) as usize,
                    retest_of: row.get(11)?,
                })
            })?;
            let mut audits = Vec::new();
            for audit in rows {
                audits.push(audit?);
            }
            Ok(audits)
        })
    }

    pub fn update_audit_status(
        &self,
        audit_id: &str,
        status: AuditStatus,
        abort_reason: Option<&str>,
        global_mode_end: Option<crate::settings::SafetyMode>,
        finished_at: Option<i64>,
    ) -> Result<(), AppError> {
        if let Some(reason) = abort_reason {
            validate_audit_text("abort reason", reason, 1, MAX_AUDIT_REASON_CHARS)?;
        }
        self.with_connection(|connection| {
            ensure_audit(connection, audit_id)?;
            connection.execute(
                "UPDATE audits SET status = ?2, abort_reason = ?3, \
                 global_mode_end = COALESCE(?4, global_mode_end), \
                 finished_at = COALESCE(?5, finished_at) WHERE id = ?1",
                params![
                    audit_id,
                    status.as_str(),
                    abort_reason,
                    global_mode_end.map(|mode| mode.as_str()),
                    finished_at
                ],
            )?;
            if let Some(audit) = audit_by_id(connection, audit_id)? {
                write_audit_document(connection, &audit)?;
            }
            Ok(())
        })
    }

    pub fn update_audit_device(&self, device: &AuditDevice) -> Result<(), AppError> {
        validate_audit_device(device)?;
        self.with_connection(|connection| {
            ensure_audit(connection, &device.audit_id)?;
            let updated = connection.execute(
                "UPDATE audit_devices SET ip = ?3, mac = ?4, randomized_mac = ?5, oui = ?6, \
                 hostname = ?7, device_class = ?8, vendor = ?9, model = ?10, firmware = ?11, \
                 identity_confidence = ?12, critical = ?13, spare = ?14, intrusive = ?15, \
                 fragile = ?16, included = ?17, last_seen = ?18 WHERE id = ?1 AND audit_id = ?2",
                params![
                    device.id,
                    device.audit_id,
                    device.ip,
                    device.mac,
                    i64::from(device.randomized_mac),
                    device.oui,
                    device.hostname,
                    device.device_class,
                    device.vendor,
                    device.model,
                    device.firmware,
                    device.identity_confidence.as_str(),
                    i64::from(device.critical),
                    i64::from(device.spare),
                    i64::from(device.intrusive),
                    i64::from(device.fragile),
                    i64::from(device.included),
                    device.last_seen
                ],
            )?;
            if updated == 0 {
                return Err(AppError::invalid(format!(
                    "unknown audit device: {}",
                    device.id
                )));
            }
            write_device_document(connection, device)?;
            Ok(())
        })
    }

    pub fn insert_audit_observation(&self, observation: &AuditObservation) -> Result<(), AppError> {
        validate_audit_observation(observation)?;
        self.with_connection(|connection| {
            ensure_audit_device(connection, &observation.audit_id, &observation.device_id)?;
            let count = audit_child_count(connection, "audit_observations", &observation.audit_id)?;
            if count >= MAX_AUDIT_OBSERVATIONS {
                return Err(AppError::invalid("audit observations exceed the row limit"));
            }
            connection.execute(
                "INSERT INTO audit_observations (id, audit_id, device_id, protocol, field, value, \
                 source, observed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    observation.id,
                    observation.audit_id,
                    observation.device_id,
                    observation.protocol,
                    observation.field,
                    observation.value,
                    observation.source,
                    observation.observed_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn insert_audit_check(&self, check: &AuditCheck) -> Result<(), AppError> {
        validate_audit_check(check)?;
        let evidence_json = serde_json::to_string(&check.evidence)?;
        if evidence_json.len() > MAX_AUDIT_EVIDENCE_BYTES {
            return Err(AppError::invalid(format!(
                "audit check evidence exceeds {MAX_AUDIT_EVIDENCE_BYTES} bytes"
            )));
        }
        self.with_connection(|connection| {
            ensure_audit_device(connection, &check.audit_id, &check.device_id)?;
            let count = audit_child_count(connection, "audit_checks", &check.audit_id)?;
            if count >= MAX_AUDIT_CHECKS {
                return Err(AppError::invalid("audit checks exceed the row limit"));
            }
            connection.execute(
                "INSERT INTO audit_checks (id, audit_id, device_id, entry_id, variant_id, mode, \
                 result, confidence, reason, evidence_json, started_at, finished_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    check.id,
                    check.audit_id,
                    check.device_id,
                    check.entry_id,
                    check.variant_id,
                    check.mode.as_str(),
                    check.result.as_str(),
                    check.confidence.as_str(),
                    check.reason,
                    evidence_json,
                    check.started_at,
                    check.finished_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn insert_audit_finding(&self, finding: &AuditFinding) -> Result<bool, AppError> {
        validate_audit_finding(finding)?;
        self.with_connection(|connection| {
            ensure_audit_device(connection, &finding.audit_id, &finding.device_id)?;
            let count = audit_child_count(connection, "audit_findings", &finding.audit_id)?;
            if count >= MAX_AUDIT_FINDINGS {
                return Err(AppError::invalid("audit findings exceed the row limit"));
            }
            let inserted = connection.execute(
                "INSERT INTO audit_findings (id, audit_id, device_id, source_key, entry_id, cve, \
                 category, severity, confidence, status, title, evidence, remediation, exposure, \
                 kev, first_seen, last_seen, retest_of) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18) \
                 ON CONFLICT(audit_id, device_id, source_key) DO NOTHING",
                params![
                    finding.id,
                    finding.audit_id,
                    finding.device_id,
                    finding.source_key,
                    finding.entry_id,
                    finding.cve,
                    finding.category,
                    finding.severity,
                    finding.confidence.as_str(),
                    finding.status,
                    finding.title,
                    finding.evidence,
                    finding.remediation,
                    finding.exposure,
                    i64::from(finding.kev),
                    finding.first_seen,
                    finding.last_seen,
                    finding.retest_of
                ],
            )?;
            if inserted > 0 {
                write_finding_document(connection, finding)?;
            }
            Ok(inserted > 0)
        })
    }

    pub fn insert_audit_event(&self, event: &AuditEvent) -> Result<(), AppError> {
        validate_audit_event(event)?;
        self.with_connection(|connection| {
            ensure_audit(connection, &event.audit_id)?;
            let count = audit_child_count(connection, "audit_events", &event.audit_id)?;
            if count >= MAX_AUDIT_EVENTS {
                return Err(AppError::invalid("audit events exceed the row limit"));
            }
            connection.execute(
                "INSERT INTO audit_events (id, audit_id, kind, payload_json, at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    event.id,
                    event.audit_id,
                    event.kind,
                    event.payload,
                    event.at
                ],
            )?;
            Ok(())
        })
    }

    pub fn delete_audit(&self, audit_id: &str) -> Result<(), AppError> {
        self.with_connection(|connection| {
            let transaction = connection.unchecked_transaction()?;
            let device_ids: Vec<String> = {
                let mut statement =
                    transaction.prepare("SELECT id FROM audit_devices WHERE audit_id = ?1")?;
                let rows = statement.query_map([audit_id], |row| row.get(0))?;
                let mut ids = Vec::new();
                for id in rows {
                    ids.push(id?);
                }
                ids
            };
            let finding_ids: Vec<String> = {
                let mut statement =
                    transaction.prepare("SELECT id FROM audit_findings WHERE audit_id = ?1")?;
                let rows = statement.query_map([audit_id], |row| row.get(0))?;
                let mut ids = Vec::new();
                for id in rows {
                    ids.push(id?);
                }
                ids
            };
            delete_document(&transaction, SearchKind::Audit, audit_id)?;
            for id in &device_ids {
                delete_document(&transaction, SearchKind::Device, id)?;
            }
            for id in &finding_ids {
                delete_document(&transaction, SearchKind::Finding, id)?;
            }
            transaction.execute("DELETE FROM audits WHERE id = ?1", [audit_id])?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn update_audit_finding_status(
        &self,
        finding_id: &str,
        status: &str,
    ) -> Result<Option<AuditFinding>, AppError> {
        if !matches!(status, "open" | "resolved") {
            return Err(AppError::invalid("finding status must be open or resolved"));
        }
        self.with_connection(|connection| {
            let Some(finding) = audit_finding_by_id(connection, finding_id)? else {
                return Ok(None);
            };
            connection.execute(
                "UPDATE audit_findings SET status = ?2 WHERE id = ?1",
                params![finding_id, status],
            )?;
            let mut updated = finding;
            updated.status = status.to_string();
            write_finding_document(connection, &updated)?;
            Ok(Some(updated))
        })
    }

    pub fn insert_handshake(&self, record: &HandshakeRecord) -> Result<(), AppError> {
        validate_handshake(record)?;
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            connection.execute(
                "INSERT INTO wifi_handshakes (id, project_id, name, bssid, ssid, channel, kind, \
                 hash_type, source, path, sha256, size_bytes, status, verify_detail, cracked, \
                 passphrase, crack_status, crack_tool, crack_message, created_at, updated_at, cracked_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
                params![
                    record.id,
                    record.project_id,
                    record.name,
                    record.bssid,
                    record.ssid,
                    record.channel.map(i64::from),
                    record.kind,
                    record.hash_type,
                    record.source,
                    record.path,
                    record.sha256,
                    i64::try_from(record.size_bytes).unwrap_or(i64::MAX),
                    record.status,
                    record.verify_detail,
                    i64::from(record.cracked),
                    record.passphrase,
                    record.crack_status,
                    record.crack_tool,
                    record.crack_message,
                    record.created_at,
                    record.updated_at,
                    record.cracked_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn update_handshake(&self, record: &HandshakeRecord) -> Result<(), AppError> {
        validate_handshake(record)?;
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE wifi_handshakes SET name = ?2, bssid = ?3, ssid = ?4, channel = ?5, \
                 kind = ?6, hash_type = ?7, source = ?8, path = ?9, sha256 = ?10, size_bytes = ?11, \
                 status = ?12, verify_detail = ?13, cracked = ?14, passphrase = ?15, \
                 crack_status = ?16, crack_tool = ?17, crack_message = ?18, updated_at = ?19, \
                 cracked_at = ?20 WHERE id = ?1",
                params![
                    record.id,
                    record.name,
                    record.bssid,
                    record.ssid,
                    record.channel.map(i64::from),
                    record.kind,
                    record.hash_type,
                    record.source,
                    record.path,
                    record.sha256,
                    i64::try_from(record.size_bytes).unwrap_or(i64::MAX),
                    record.status,
                    record.verify_detail,
                    i64::from(record.cracked),
                    record.passphrase,
                    record.crack_status,
                    record.crack_tool,
                    record.crack_message,
                    record.updated_at,
                    record.cracked_at
                ],
            )?;
            if changed == 0 {
                return Err(AppError::invalid(format!("unknown handshake: {}", record.id)));
            }
            Ok(())
        })
    }

    pub fn get_handshake(&self, id: &str) -> Result<Option<HandshakeRecord>, AppError> {
        self.with_connection(|connection| {
            connection
                .query_row(
                    "SELECT id, project_id, name, bssid, ssid, channel, kind, hash_type, source, \
                     path, sha256, size_bytes, status, verify_detail, cracked, passphrase, \
                     crack_status, crack_tool, crack_message, created_at, updated_at, cracked_at \
                     FROM wifi_handshakes WHERE id = ?1",
                    [id],
                    handshake_from_row,
                )
                .optional()
                .map_err(AppError::from)
        })
    }

    pub fn list_handshakes(
        &self,
        project_id: Option<&str>,
    ) -> Result<Vec<HandshakeRecord>, AppError> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, project_id, name, bssid, ssid, channel, kind, hash_type, source, \
                 path, sha256, size_bytes, status, verify_detail, cracked, passphrase, \
                 crack_status, crack_tool, crack_message, created_at, updated_at, cracked_at \
                 FROM wifi_handshakes WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY created_at DESC, id DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(
                params![project_id, MAX_HANDSHAKE_LIST as i64],
                handshake_from_row,
            )?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn delete_handshake(&self, id: &str) -> Result<Option<HandshakeRecord>, AppError> {
        self.with_connection(|connection| {
            let existing = connection
                .query_row(
                    "SELECT id, project_id, name, bssid, ssid, channel, kind, hash_type, source, \
                     path, sha256, size_bytes, status, verify_detail, cracked, passphrase, \
                     crack_status, crack_tool, crack_message, created_at, updated_at, cracked_at \
                     FROM wifi_handshakes WHERE id = ?1",
                    [id],
                    handshake_from_row,
                )
                .optional()?;
            connection.execute("DELETE FROM wifi_handshakes WHERE id = ?1", [id])?;
            Ok(existing)
        })
    }

    pub fn insert_wordlist(&self, record: &WordlistRecord) -> Result<(), AppError> {
        validate_wordlist(record)?;
        self.with_connection(|connection| {
            connection.execute(
                "INSERT INTO wordlists (id, name, path, source, sha256, size_bytes, line_count, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    record.id,
                    record.name,
                    record.path,
                    record.source,
                    record.sha256,
                    i64::try_from(record.size_bytes).unwrap_or(i64::MAX),
                    i64::try_from(record.line_count).unwrap_or(i64::MAX),
                    record.created_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn get_wordlist(&self, id: &str) -> Result<Option<WordlistRecord>, AppError> {
        self.with_connection(|connection| {
            connection
                .query_row(
                    "SELECT id, name, path, source, sha256, size_bytes, line_count, created_at \
                     FROM wordlists WHERE id = ?1",
                    [id],
                    wordlist_from_row,
                )
                .optional()
                .map_err(AppError::from)
        })
    }

    pub fn list_wordlists(&self) -> Result<Vec<WordlistRecord>, AppError> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, name, path, source, sha256, size_bytes, line_count, created_at \
                 FROM wordlists ORDER BY created_at DESC, id DESC LIMIT ?1",
            )?;
            let rows = statement.query_map([MAX_WORDLIST_LIST as i64], wordlist_from_row)?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn delete_wordlist(&self, id: &str) -> Result<Option<WordlistRecord>, AppError> {
        self.with_connection(|connection| {
            let existing = connection
                .query_row(
                    "SELECT id, name, path, source, sha256, size_bytes, line_count, created_at \
                     FROM wordlists WHERE id = ?1",
                    [id],
                    wordlist_from_row,
                )
                .optional()?;
            connection.execute("DELETE FROM wordlists WHERE id = ?1", [id])?;
            Ok(existing)
        })
    }

    pub fn insert_crack_run(&self, record: &CrackRunRecord) -> Result<(), AppError> {
        validate_crack_run(record)?;
        self.with_connection(|connection| {
            let exists: Option<i64> = connection
                .query_row(
                    "SELECT 1 FROM wifi_handshakes WHERE id = ?1",
                    [&record.handshake_id],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(AppError::invalid("unknown handshake for crack run"));
            }
            connection.execute(
                "INSERT INTO crack_runs (id, handshake_id, wordlist_id, tool, hash_type, status, \
                 message, started_at, finished_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    record.id,
                    record.handshake_id,
                    record.wordlist_id,
                    record.tool,
                    record.hash_type,
                    record.status,
                    record.message,
                    record.started_at,
                    record.finished_at
                ],
            )?;
            connection.execute(
                "DELETE FROM crack_runs WHERE handshake_id = ?1 AND id NOT IN \
                 (SELECT id FROM crack_runs WHERE handshake_id = ?1 ORDER BY started_at DESC, id DESC LIMIT ?2)",
                params![record.handshake_id, MAX_CRACK_RUNS as i64],
            )?;
            Ok(())
        })
    }

    pub fn list_crack_runs(&self, handshake_id: &str) -> Result<Vec<CrackRunRecord>, AppError> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, handshake_id, wordlist_id, tool, hash_type, status, message, \
                 started_at, finished_at FROM crack_runs WHERE handshake_id = ?1 \
                 ORDER BY started_at DESC, id DESC LIMIT ?2",
            )?;
            let rows =
                statement.query_map(params![handshake_id, MAX_CRACK_RUNS as i64], |row| {
                    Ok(CrackRunRecord {
                        id: row.get(0)?,
                        handshake_id: row.get(1)?,
                        wordlist_id: row.get(2)?,
                        tool: row.get(3)?,
                        hash_type: row.get(4)?,
                        status: row.get(5)?,
                        message: row.get(6)?,
                        started_at: row.get(7)?,
                        finished_at: row.get(8)?,
                    })
                })?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn insert_arsenal_run(&self, record: &ArsenalRunRecord) -> Result<(), AppError> {
        validate_arsenal_run(record)?;
        let args_json = serde_json::to_string(&record.args)?;
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            connection.execute(
                "INSERT INTO arsenal_runs (id, project_id, template_id, name, mode, tool, \
                 args_json, job_id, started_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    record.id,
                    record.project_id,
                    record.template_id,
                    record.name,
                    record.mode.as_str(),
                    record.tool,
                    args_json,
                    record.job_id,
                    record.started_at
                ],
            )?;
            connection.execute(
                "DELETE FROM arsenal_runs WHERE project_id = ?1 AND id NOT IN \
                 (SELECT id FROM arsenal_runs WHERE project_id = ?1 \
                  ORDER BY started_at DESC, id DESC LIMIT ?2)",
                params![record.project_id, MAX_ARSENAL_RUNS as i64],
            )?;
            Ok(())
        })
    }

    pub fn list_arsenal_runs(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ArsenalRunRecord>, AppError> {
        let limit = limit.clamp(1, MAX_ARSENAL_RUN_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, template_id, name, mode, tool, args_json, job_id, \
                 started_at FROM arsenal_runs WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY started_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![project_id, limit as i64], |row| {
                let args_json: String = row.get(6)?;
                let args: Vec<String> = serde_json::from_str(&args_json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(6, Type::Text, Box::new(error))
                })?;
                let mode: String = row.get(4)?;
                let mode = SafetyMode::parse(&mode)
                    .ok_or_else(|| rusqlite::Error::InvalidColumnType(4, mode, Type::Text))?;
                Ok(ArsenalRunRecord {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    template_id: row.get(2)?,
                    name: row.get(3)?,
                    mode,
                    tool: row.get(5)?,
                    args,
                    job_id: row.get(7)?,
                    started_at: row.get(8)?,
                })
            })?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn insert_msf_module(&self, record: &MsfModuleRecord) -> Result<(), AppError> {
        validate_msf_module(record)?;
        self.with_connection(|connection| {
            let count: i64 =
                connection.query_row("SELECT COUNT(*) FROM msf_modules", [], |row| row.get(0))?;
            if count as usize >= MAX_MSF_MODULES {
                return Err(AppError::invalid(format!(
                    "at most {MAX_MSF_MODULES} Metasploit modules can be installed"
                )));
            }
            connection.execute(
                "INSERT INTO msf_modules (id, name, kind, relative_path, path, sha256, \
                 source_path, installed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    record.id,
                    record.name,
                    record.kind,
                    record.relative_path,
                    record.path,
                    record.sha256,
                    record.source_path,
                    record.installed_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn list_msf_modules(&self, limit: usize) -> Result<Vec<MsfModuleRecord>, AppError> {
        let limit = limit.clamp(1, MAX_MSF_MODULE_LIST);
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, name, kind, relative_path, path, sha256, source_path, installed_at \
                 FROM msf_modules ORDER BY installed_at DESC, rowid DESC LIMIT ?1",
            )?;
            let rows = statement.query_map([limit as i64], msf_module_from_row)?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn get_msf_module(&self, id: &str) -> Result<Option<MsfModuleRecord>, AppError> {
        validate_audit_id("msf module id", id)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT id, name, kind, relative_path, path, sha256, source_path, installed_at \
                     FROM msf_modules WHERE id = ?1",
                    [id],
                    msf_module_from_row,
                )
                .optional()?)
        })
    }

    pub fn delete_msf_module(&self, id: &str) -> Result<Option<MsfModuleRecord>, AppError> {
        validate_audit_id("msf module id", id)?;
        self.with_connection(|connection| {
            let existing = connection
                .query_row(
                    "SELECT id, name, kind, relative_path, path, sha256, source_path, installed_at \
                     FROM msf_modules WHERE id = ?1",
                    [id],
                    msf_module_from_row,
                )
                .optional()?;
            if existing.is_some() {
                connection.execute("DELETE FROM msf_modules WHERE id = ?1", [id])?;
            }
            Ok(existing)
        })
    }

    pub fn insert_msf_payload(&self, record: &MsfPayloadRecord) -> Result<(), AppError> {
        validate_msf_payload(record)?;
        let size_bytes = record
            .size_bytes
            .map(i64::try_from)
            .transpose()
            .map_err(|_| AppError::invalid("msf payload size is invalid"))?;
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            connection.execute(
                "INSERT INTO msf_payloads (id, project_id, job_id, payload, format, lhost, \
                 lport, path, sha256, size_bytes, status, created_at, verified_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    record.id,
                    record.project_id,
                    record.job_id,
                    record.payload,
                    record.format,
                    record.lhost,
                    record.lport,
                    record.path,
                    record.sha256,
                    size_bytes,
                    record.status,
                    record.created_at,
                    record.verified_at
                ],
            )?;
            connection.execute(
                "DELETE FROM msf_payloads WHERE project_id = ?1 AND id NOT IN \
                 (SELECT id FROM msf_payloads WHERE project_id = ?1 \
                  ORDER BY created_at DESC, id DESC LIMIT ?2)",
                params![record.project_id, MAX_MSF_PAYLOADS as i64],
            )?;
            Ok(())
        })
    }

    pub fn update_msf_payload(&self, record: &MsfPayloadRecord) -> Result<(), AppError> {
        validate_msf_payload(record)?;
        let size_bytes = record
            .size_bytes
            .map(i64::try_from)
            .transpose()
            .map_err(|_| AppError::invalid("msf payload size is invalid"))?;
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE msf_payloads SET sha256 = ?2, size_bytes = ?3, status = ?4, \
                 verified_at = ?5 WHERE id = ?1",
                params![
                    record.id,
                    record.sha256,
                    size_bytes,
                    record.status,
                    record.verified_at
                ],
            )?;
            if changed == 0 {
                return Err(AppError::invalid(format!(
                    "unknown payload record: {}",
                    record.id
                )));
            }
            Ok(())
        })
    }

    pub fn get_msf_payload(&self, id: &str) -> Result<Option<MsfPayloadRecord>, AppError> {
        validate_audit_id("msf payload id", id)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT id, project_id, job_id, payload, format, lhost, lport, path, \
                     sha256, size_bytes, status, created_at, verified_at \
                     FROM msf_payloads WHERE id = ?1",
                    [id],
                    msf_payload_from_row,
                )
                .optional()?)
        })
    }

    pub fn list_msf_payloads(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MsfPayloadRecord>, AppError> {
        let limit = limit.clamp(1, MAX_MSF_PAYLOAD_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, job_id, payload, format, lhost, lport, path, \
                 sha256, size_bytes, status, created_at, verified_at \
                 FROM msf_payloads WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows =
                statement.query_map(params![project_id, limit as i64], msf_payload_from_row)?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn insert_msf_lab_session(&self, record: &MsfLabSessionRecord) -> Result<(), AppError> {
        validate_msf_lab_session(record)?;
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            connection.execute(
                "INSERT INTO msf_lab_sessions (id, project_id, exercise_id, run_id, \
                 target_host, target_port, status, transcript, code_json, created_at, \
                 updated_at, reset_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    record.id,
                    record.project_id,
                    record.exercise_id,
                    record.run_id,
                    record.target_host,
                    record.target_port,
                    record.status,
                    record.transcript,
                    record.code_json,
                    record.created_at,
                    record.updated_at,
                    record.reset_at
                ],
            )?;
            connection.execute(
                "DELETE FROM msf_lab_sessions WHERE project_id = ?1 AND id NOT IN \
                 (SELECT id FROM msf_lab_sessions WHERE project_id = ?1 \
                  ORDER BY created_at DESC, id DESC LIMIT ?2)",
                params![record.project_id, MAX_MSF_LAB_SESSIONS as i64],
            )?;
            Ok(())
        })
    }

    pub fn update_msf_lab_session(&self, record: &MsfLabSessionRecord) -> Result<(), AppError> {
        validate_msf_lab_session(record)?;
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE msf_lab_sessions SET exercise_id = ?2, run_id = ?3, target_host = ?4, \
                 target_port = ?5, status = ?6, transcript = ?7, code_json = ?8, \
                 updated_at = ?9, reset_at = ?10 WHERE id = ?1",
                params![
                    record.id,
                    record.exercise_id,
                    record.run_id,
                    record.target_host,
                    record.target_port,
                    record.status,
                    record.transcript,
                    record.code_json,
                    record.updated_at,
                    record.reset_at
                ],
            )?;
            if changed == 0 {
                return Err(AppError::invalid(format!(
                    "unknown lab session: {}",
                    record.id
                )));
            }
            Ok(())
        })
    }

    pub fn get_msf_lab_session(&self, id: &str) -> Result<Option<MsfLabSessionRecord>, AppError> {
        validate_audit_id("msf lab session id", id)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT id, project_id, exercise_id, run_id, target_host, target_port, \
                     status, transcript, code_json, created_at, updated_at, reset_at \
                     FROM msf_lab_sessions WHERE id = ?1",
                    [id],
                    msf_lab_session_from_row,
                )
                .optional()?)
        })
    }

    pub fn list_msf_lab_sessions(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MsfLabSessionRecord>, AppError> {
        let limit = limit.clamp(1, MAX_MSF_LAB_SESSION_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, exercise_id, run_id, target_host, target_port, \
                 status, transcript, code_json, created_at, updated_at, reset_at \
                 FROM msf_lab_sessions WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows =
                statement.query_map(params![project_id, limit as i64], msf_lab_session_from_row)?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn insert_lab_session(&self, record: &LabSessionRecord) -> Result<(), AppError> {
        validate_lab_session(record)?;
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            connection.execute(
                "INSERT INTO lab_sessions (id, project_id, lab_id, variant, run_id, status, \
                 result, network_name, container_name, nft_table, image_ref, subnet, target_ip, \
                 target_host, target_port, limits_json, transcript, progress_json, result_detail, \
                 created_at, updated_at, reset_at, replayed_from) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
                 ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
                params![
                    record.id,
                    record.project_id,
                    record.lab_id,
                    record.variant,
                    record.run_id,
                    record.status,
                    record.result,
                    record.network_name,
                    record.container_name,
                    record.nft_table,
                    record.image_ref,
                    record.subnet,
                    record.target_ip,
                    record.target_host,
                    record.target_port,
                    record.limits_json,
                    record.transcript,
                    record.progress_json,
                    record.result_detail,
                    record.created_at,
                    record.updated_at,
                    record.reset_at,
                    record.replayed_from
                ],
            )?;
            connection.execute(
                "DELETE FROM lab_sessions WHERE project_id = ?1 AND id NOT IN \
                 (SELECT id FROM lab_sessions WHERE project_id = ?1 \
                  ORDER BY created_at DESC, id DESC LIMIT ?2)",
                params![record.project_id, MAX_LAB_SESSIONS as i64],
            )?;
            Ok(())
        })
    }

    pub fn update_lab_session(&self, record: &LabSessionRecord) -> Result<(), AppError> {
        validate_lab_session(record)?;
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE lab_sessions SET variant = ?2, run_id = ?3, status = ?4, result = ?5, \
                 network_name = ?6, container_name = ?7, nft_table = ?8, image_ref = ?9, \
                 subnet = ?10, target_ip = ?11, target_host = ?12, target_port = ?13, \
                 limits_json = ?14, transcript = ?15, progress_json = ?16, result_detail = ?17, \
                 updated_at = ?18, reset_at = ?19, replayed_from = ?20 WHERE id = ?1",
                params![
                    record.id,
                    record.variant,
                    record.run_id,
                    record.status,
                    record.result,
                    record.network_name,
                    record.container_name,
                    record.nft_table,
                    record.image_ref,
                    record.subnet,
                    record.target_ip,
                    record.target_host,
                    record.target_port,
                    record.limits_json,
                    record.transcript,
                    record.progress_json,
                    record.result_detail,
                    record.updated_at,
                    record.reset_at,
                    record.replayed_from
                ],
            )?;
            if changed == 0 {
                return Err(AppError::invalid(format!(
                    "unknown lab session: {}",
                    record.id
                )));
            }
            Ok(())
        })
    }

    pub fn get_lab_session(&self, id: &str) -> Result<Option<LabSessionRecord>, AppError> {
        validate_audit_id("lab session id", id)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT id, project_id, lab_id, variant, run_id, status, result, \
                     network_name, container_name, nft_table, image_ref, subnet, target_ip, \
                     target_host, target_port, limits_json, transcript, progress_json, \
                     result_detail, created_at, updated_at, reset_at, replayed_from \
                     FROM lab_sessions WHERE id = ?1",
                    [id],
                    lab_session_from_row,
                )
                .optional()?)
        })
    }

    pub fn list_lab_sessions(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<LabSessionRecord>, AppError> {
        let limit = limit.clamp(1, MAX_LAB_SESSION_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, lab_id, variant, run_id, status, result, \
                 network_name, container_name, nft_table, image_ref, subnet, target_ip, \
                 target_host, target_port, limits_json, transcript, progress_json, \
                 result_detail, created_at, updated_at, reset_at, replayed_from \
                 FROM lab_sessions WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows =
                statement.query_map(params![project_id, limit as i64], lab_session_from_row)?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn approve_lab_image(&self, record: &LabImageRecord) -> Result<(), AppError> {
        validate_lab_image(record)?;
        self.with_connection(|connection| {
            connection.execute(
                "INSERT INTO lab_images (image_ref, digest, approved_at) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(image_ref) DO UPDATE SET digest = excluded.digest, \
                 approved_at = excluded.approved_at",
                params![record.image_ref, record.digest, record.approved_at],
            )?;
            Ok(())
        })
    }

    pub fn get_lab_image(&self, image_ref: &str) -> Result<Option<LabImageRecord>, AppError> {
        validate_audit_text("lab image reference", image_ref, 1, 512)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT image_ref, digest, approved_at FROM lab_images WHERE image_ref = ?1",
                    [image_ref],
                    |row| {
                        Ok(LabImageRecord {
                            image_ref: row.get(0)?,
                            digest: row.get(1)?,
                            approved_at: row.get(2)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn insert_lab_package(&self, record: &LabPackageRecord) -> Result<(), AppError> {
        validate_lab_package(record)?;
        self.with_connection(|connection| {
            connection.execute(
                "INSERT INTO lab_packages (lab_id, version, title, author, license, \
                 package_sha256, signer_public_key, signature_status, source, installed_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    record.lab_id,
                    record.version,
                    record.title,
                    record.author,
                    record.license,
                    record.package_sha256,
                    record.signer_public_key,
                    record.signature_status,
                    record.source,
                    record.installed_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn update_authored_lab_package(&self, record: &LabPackageRecord) -> Result<(), AppError> {
        validate_lab_package(record)?;
        if record.source != "authored" {
            return Err(AppError::invalid("only authored packages can be updated"));
        }
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE lab_packages SET title = ?3, author = ?4, license = ?5, \
                 signature_status = ?6 WHERE lab_id = ?1 AND version = ?2 AND source = 'authored'",
                params![
                    record.lab_id,
                    record.version,
                    record.title,
                    record.author,
                    record.license,
                    record.signature_status
                ],
            )?;
            if changed == 0 {
                return Err(AppError::invalid(format!(
                    "unknown authored lab package: {} {}",
                    record.lab_id, record.version
                )));
            }
            Ok(())
        })
    }

    pub fn list_lab_packages(&self) -> Result<Vec<LabPackageRecord>, AppError> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT lab_id, version, title, author, license, package_sha256, \
                 signer_public_key, signature_status, source, installed_at \
                 FROM lab_packages ORDER BY installed_at DESC, lab_id ASC, version ASC",
            )?;
            let rows = statement.query_map([], |row| {
                Ok(LabPackageRecord {
                    lab_id: row.get(0)?,
                    version: row.get(1)?,
                    title: row.get(2)?,
                    author: row.get(3)?,
                    license: row.get(4)?,
                    package_sha256: row.get(5)?,
                    signer_public_key: row.get(6)?,
                    signature_status: row.get(7)?,
                    source: row.get(8)?,
                    installed_at: row.get(9)?,
                })
            })?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn get_lab_package(
        &self,
        lab_id: &str,
        version: &str,
    ) -> Result<Option<LabPackageRecord>, AppError> {
        validate_audit_id("lab package lab id", lab_id)?;
        validate_lab_version(version)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT lab_id, version, title, author, license, package_sha256, \
                     signer_public_key, signature_status, source, installed_at \
                     FROM lab_packages WHERE lab_id = ?1 AND version = ?2",
                    params![lab_id, version],
                    |row| {
                        Ok(LabPackageRecord {
                            lab_id: row.get(0)?,
                            version: row.get(1)?,
                            title: row.get(2)?,
                            author: row.get(3)?,
                            license: row.get(4)?,
                            package_sha256: row.get(5)?,
                            signer_public_key: row.get(6)?,
                            signature_status: row.get(7)?,
                            source: row.get(8)?,
                            installed_at: row.get(9)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn delete_lab_package(&self, lab_id: &str, version: &str) -> Result<(), AppError> {
        validate_audit_id("lab package lab id", lab_id)?;
        validate_lab_version(version)?;
        self.with_connection(|connection| {
            connection.execute(
                "DELETE FROM lab_packages WHERE lab_id = ?1 AND version = ?2",
                params![lab_id, version],
            )?;
            Ok(())
        })
    }

    pub fn pin_lab_trusted_key(
        &self,
        author: &str,
        public_key: &str,
        pinned_at: i64,
    ) -> Result<(), AppError> {
        validate_audit_text("lab package author", author, 1, 100)?;
        validate_lab_public_key(public_key)?;
        if pinned_at <= 0 {
            return Err(AppError::invalid("lab trusted key timestamp is invalid"));
        }
        self.with_connection(|connection| {
            connection.execute(
                "INSERT INTO lab_trusted_keys (author, public_key, pinned_at) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(author, public_key) DO UPDATE SET pinned_at = excluded.pinned_at",
                params![author, public_key, pinned_at],
            )?;
            Ok(())
        })
    }

    pub fn is_lab_key_pinned(&self, author: &str, public_key: &str) -> Result<bool, AppError> {
        validate_audit_text("lab package author", author, 1, 100)?;
        validate_lab_public_key(public_key)?;
        self.with_connection(|connection| {
            let count: i64 = connection.query_row(
                "SELECT COUNT(*) FROM lab_trusted_keys WHERE author = ?1 AND public_key = ?2",
                params![author, public_key],
                |row| row.get(0),
            )?;
            Ok(count > 0)
        })
    }

    pub fn list_lab_trusted_keys(&self) -> Result<Vec<LabTrustedKeyRecord>, AppError> {
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT author, public_key, pinned_at FROM lab_trusted_keys \
                 ORDER BY pinned_at DESC, author ASC",
            )?;
            let rows = statement.query_map([], |row| {
                Ok(LabTrustedKeyRecord {
                    author: row.get(0)?,
                    public_key: row.get(1)?,
                    pinned_at: row.get(2)?,
                })
            })?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn acknowledge_lab_media(
        &self,
        lab_id: &str,
        notice_hash: &str,
        acknowledged_at: i64,
    ) -> Result<(), AppError> {
        validate_audit_id("lab media lab id", lab_id)?;
        validate_sha256_text("lab media notice hash", notice_hash)?;
        if acknowledged_at <= 0 {
            return Err(AppError::invalid(
                "lab media acknowledgement timestamp is invalid",
            ));
        }
        self.with_connection(|connection| {
            connection.execute(
                "INSERT INTO lab_media_acks (lab_id, notice_hash, acknowledged_at) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(lab_id) DO UPDATE SET notice_hash = excluded.notice_hash, \
                 acknowledged_at = excluded.acknowledged_at",
                params![lab_id, notice_hash, acknowledged_at],
            )?;
            Ok(())
        })
    }

    pub fn is_lab_media_acknowledged(
        &self,
        lab_id: &str,
        notice_hash: &str,
    ) -> Result<bool, AppError> {
        validate_audit_id("lab media lab id", lab_id)?;
        validate_sha256_text("lab media notice hash", notice_hash)?;
        self.with_connection(|connection| {
            let count: i64 = connection.query_row(
                "SELECT COUNT(*) FROM lab_media_acks WHERE lab_id = ?1 AND notice_hash = ?2",
                params![lab_id, notice_hash],
                |row| row.get(0),
            )?;
            Ok(count > 0)
        })
    }

    pub fn index_document(
        &self,
        kind: SearchKind,
        ref_id: &str,
        project_id: Option<&str>,
        title: &str,
        body: &str,
    ) -> Result<(), AppError> {
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let transaction = connection.unchecked_transaction()?;
            write_document(&transaction, kind, ref_id, project_id, title, body)?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn reindex_tools(&self, reports: &[ToolReport]) -> Result<usize, AppError> {
        let records: Vec<ToolIndexRecord> =
            reports.iter().map(ToolIndexRecord::from_report).collect();
        self.reindex_tool_records(&records)
    }

    pub fn reindex_tool_records(&self, records: &[ToolIndexRecord]) -> Result<usize, AppError> {
        self.with_connection(|connection| {
            let transaction = connection.unchecked_transaction()?;
            transaction.execute(
                "DELETE FROM search_fts WHERE kind = ?1",
                [SearchKind::Tool.as_str()],
            )?;
            for record in records {
                write_document(
                    &transaction,
                    SearchKind::Tool,
                    &record.id,
                    None,
                    &record.title,
                    &record.body,
                )?;
            }
            transaction.commit()?;
            Ok(records.len())
        })
    }

    pub fn search(
        &self,
        query: &str,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SearchHit>, AppError> {
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(AppError::invalid(format!(
                "search query must be at most {MAX_QUERY_CHARS} characters"
            )));
        }
        let Some(match_query) = fts_query(query) else {
            return Ok(Vec::new());
        };
        let limit = clamp_limit(limit);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(SEARCH_SQL)?;
            let rows =
                statement.query_map(params![match_query, project_id, limit as i64], |row| {
                    let kind: SearchKind = row.get(0)?;
                    let id: String = row.get(1)?;
                    let project_id: Option<String> = row.get(2)?;
                    let title: String = row.get(3)?;
                    let body_snippet: String = row.get(4)?;
                    let title_highlight: String = row.get(5)?;
                    let audit_id: Option<String> = row.get(6)?;
                    let snippet = if body_snippet.contains('[') {
                        body_snippet
                    } else if title_highlight.contains('[') {
                        title_highlight
                    } else {
                        title.clone()
                    };
                    Ok(SearchHit {
                        kind,
                        id,
                        title,
                        snippet,
                        project_id,
                        audit_id,
                    })
                })?;
            let mut hits = Vec::new();
            for hit in rows {
                hits.push(hit?);
            }
            Ok(hits)
        })
    }

    pub fn count_indexed(&self) -> Result<usize, AppError> {
        self.with_connection(|connection| {
            let count: i64 =
                connection.query_row("SELECT COUNT(*) FROM search_fts", [], |row| row.get(0))?;
            Ok(count.max(0) as usize)
        })
    }

    pub fn record_ble_observation(
        &self,
        observation: &crate::ble::observation::ObservedAdvertisement,
    ) -> Result<bool, AppError> {
        validate_ble_address(&observation.address)?;
        let payload_hash = observation.payload_hash();
        let model_id = observation.model_id().map(i64::from);
        self.with_connection(|connection| {
            let transaction = connection.unchecked_transaction()?;
            let cutoff = observation.ts - BLE_ADVERTISEMENT_RETENTION_MS;
            transaction.execute(
                "DELETE FROM ble_advertisements WHERE ts < ?1",
                params![cutoff],
            )?;
            transaction.execute(
                "DELETE FROM ble_advertisements WHERE id NOT IN \
                 (SELECT id FROM ble_advertisements ORDER BY ts DESC, id DESC LIMIT ?1)",
                params![MAX_BLE_ADVERTISEMENTS as i64],
            )?;
            let last: Option<(String, Option<i64>)> = transaction
                .query_row(
                    "SELECT payload_hash, rssi FROM ble_advertisements WHERE address = ?1 \
                     ORDER BY id DESC LIMIT 1",
                    [&observation.address],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let changed = match last {
                None => true,
                Some((hash, _last_rssi)) if hash != payload_hash => true,
                Some((_, last_rssi)) => match (last_rssi, observation.rssi.map(i64::from)) {
                    (Some(left), Some(right)) => (left - right).abs() >= 4,
                    (None, None) => false,
                    _ => true,
                },
            };
            transaction.execute(
                "INSERT INTO ble_devices (address, address_type, name, model_id, first_seen, \
                 last_seen, rssi, tx_power, connectable, scannable, fast_pair_json, \
                 service_data_json, manufacturer_data_json, uuids_json, raw_hex) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
                 ON CONFLICT(address) DO UPDATE SET address_type = excluded.address_type, \
                 name = COALESCE(excluded.name, ble_devices.name), \
                 model_id = COALESCE(excluded.model_id, ble_devices.model_id), \
                 last_seen = excluded.last_seen, rssi = excluded.rssi, \
                 tx_power = COALESCE(excluded.tx_power, ble_devices.tx_power), \
                 connectable = excluded.connectable, scannable = excluded.scannable, \
                 fast_pair_json = COALESCE(excluded.fast_pair_json, ble_devices.fast_pair_json), \
                 service_data_json = excluded.service_data_json, \
                 manufacturer_data_json = excluded.manufacturer_data_json, \
                 uuids_json = excluded.uuids_json, raw_hex = excluded.raw_hex",
                params![
                    observation.address,
                    observation.address_type,
                    observation.name,
                    model_id,
                    observation.ts,
                    observation.rssi,
                    observation.tx_power.map(i64::from),
                    observation.connectable.map(i64::from),
                    observation.scannable.map(i64::from),
                    observation.fast_pair_json(),
                    observation.service_data_json(),
                    observation.manufacturer_data_json(),
                    observation.uuids_json(),
                    observation.raw_hex()
                ],
            )?;
            if changed {
                transaction.execute(
                    "INSERT INTO ble_advertisements (address, ts, rssi, connectable, \
                     payload_hash, fast_pair_json, service_data_json, manufacturer_data_json, \
                     uuids_json, raw_hex) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        observation.address,
                        observation.ts,
                        observation.rssi,
                        observation.connectable.map(i64::from),
                        payload_hash,
                        observation.fast_pair_json(),
                        observation.service_data_json(),
                        observation.manufacturer_data_json(),
                        observation.uuids_json(),
                        observation.raw_hex()
                    ],
                )?;
            }
            transaction.commit()?;
            Ok(changed)
        })
    }

    pub fn list_ble_devices(&self, limit: usize) -> Result<Vec<BleDeviceRecord>, AppError> {
        let limit = limit.clamp(1, MAX_BLE_DEVICE_LIST);
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT address, address_type, name, model_id, first_seen, last_seen, rssi, \
                 tx_power, connectable, scannable, fast_pair_json, service_data_json, \
                 manufacturer_data_json, uuids_json, raw_hex FROM ble_devices \
                 ORDER BY last_seen DESC, address ASC LIMIT ?1",
            )?;
            let rows = statement.query_map(params![limit as i64], |row| {
                let connectable: Option<i64> = row.get(8)?;
                let scannable: Option<i64> = row.get(9)?;
                Ok(BleDeviceRecord {
                    address: row.get(0)?,
                    address_type: row.get(1)?,
                    name: row.get(2)?,
                    model_id: row.get::<_, Option<i64>>(3)?.map(|value| value as u32),
                    first_seen: row.get(4)?,
                    last_seen: row.get(5)?,
                    rssi: row.get::<_, Option<i64>>(6)?.map(|value| value as i16),
                    tx_power: row.get::<_, Option<i64>>(7)?.map(|value| value as i16),
                    connectable: connectable.map(|value| value != 0),
                    scannable: scannable.map(|value| value != 0),
                    fast_pair_json: row.get(10)?,
                    service_data_json: row.get(11)?,
                    manufacturer_data_json: row.get(12)?,
                    uuids_json: row.get(13)?,
                    raw_hex: row.get(14)?,
                })
            })?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn get_ble_device(&self, address: &str) -> Result<Option<BleDeviceRecord>, AppError> {
        let address = address.trim().to_ascii_uppercase();
        validate_ble_address(&address)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT address, address_type, name, model_id, first_seen, last_seen, rssi, \
                     tx_power, connectable, scannable, fast_pair_json, service_data_json, \
                     manufacturer_data_json, uuids_json, raw_hex FROM ble_devices \
                     WHERE address = ?1",
                    [&address],
                    |row| {
                        let connectable: Option<i64> = row.get(8)?;
                        let scannable: Option<i64> = row.get(9)?;
                        Ok(BleDeviceRecord {
                            address: row.get(0)?,
                            address_type: row.get(1)?,
                            name: row.get(2)?,
                            model_id: row.get::<_, Option<i64>>(3)?.map(|value| value as u32),
                            first_seen: row.get(4)?,
                            last_seen: row.get(5)?,
                            rssi: row.get::<_, Option<i64>>(6)?.map(|value| value as i16),
                            tx_power: row.get::<_, Option<i64>>(7)?.map(|value| value as i16),
                            connectable: connectable.map(|value| value != 0),
                            scannable: scannable.map(|value| value != 0),
                            fast_pair_json: row.get(10)?,
                            service_data_json: row.get(11)?,
                            manufacturer_data_json: row.get(12)?,
                            uuids_json: row.get(13)?,
                            raw_hex: row.get(14)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn list_ble_advertisements(
        &self,
        address: &str,
        limit: usize,
    ) -> Result<Vec<BleAdvertisementRecord>, AppError> {
        let address = address.trim().to_ascii_uppercase();
        validate_ble_address(&address)?;
        let limit = limit.clamp(1, MAX_BLE_ADVERTISEMENT_LIST);
        self.with_connection(|connection| {
            let mut statement = connection.prepare(
                "SELECT id, address, ts, rssi, connectable, payload_hash, fast_pair_json, \
                 service_data_json, manufacturer_data_json, uuids_json, raw_hex \
                 FROM ble_advertisements WHERE address = ?1 ORDER BY ts DESC, id DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![address, limit as i64], |row| {
                let connectable: Option<i64> = row.get(4)?;
                Ok(BleAdvertisementRecord {
                    id: row.get(0)?,
                    address: row.get(1)?,
                    ts: row.get(2)?,
                    rssi: row.get::<_, Option<i64>>(3)?.map(|value| value as i16),
                    connectable: connectable.map(|value| value != 0),
                    payload_hash: row.get(5)?,
                    fast_pair_json: row.get(6)?,
                    service_data_json: row.get(7)?,
                    manufacturer_data_json: row.get(8)?,
                    uuids_json: row.get(9)?,
                    raw_hex: row.get(10)?,
                })
            })?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn purge_ble_advertisements(&self, older_than: i64) -> Result<usize, AppError> {
        self.with_connection(|connection| {
            let removed = connection.execute(
                "DELETE FROM ble_advertisements WHERE ts < ?1",
                params![older_than],
            )?;
            Ok(removed)
        })
    }

    pub fn purge_ble_history(&self) -> Result<usize, AppError> {
        self.with_connection(|connection| {
            let transaction = connection.unchecked_transaction()?;
            let ads = transaction.execute("DELETE FROM ble_advertisements", [])?;
            let devices = transaction.execute("DELETE FROM ble_devices", [])?;
            transaction.commit()?;
            Ok(ads + devices)
        })
    }

    pub fn insert_ble_run(&self, record: &BleRunRecord) -> Result<(), AppError> {
        validate_ble_run(record)?;
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            connection.execute(
                "INSERT INTO ble_runs (id, project_id, address, address_type, kind, mode, \
                 verdict, reason, evidence_json, adapter, bluez_version, model_id, model_name, \
                 started_at, finished_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, \
                 ?11, ?12, ?13, ?14, ?15)",
                params![
                    record.id,
                    record.project_id,
                    record.address,
                    record.address_type,
                    record.kind,
                    record.mode,
                    record.verdict,
                    record.reason,
                    record.evidence_json,
                    record.adapter,
                    record.bluez_version,
                    record.model_id.map(i64::from),
                    record.model_name,
                    record.started_at,
                    record.finished_at
                ],
            )?;
            connection.execute(
                "DELETE FROM ble_runs WHERE id NOT IN (SELECT id FROM ble_runs \
                 ORDER BY started_at DESC, id DESC LIMIT ?1)",
                params![MAX_BLE_RUNS as i64],
            )?;
            Ok(())
        })
    }

    pub fn list_ble_runs(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<BleRunRecord>, AppError> {
        let limit = limit.clamp(1, MAX_BLE_RUN_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, address, address_type, kind, mode, verdict, reason, \
                 evidence_json, adapter, bluez_version, model_id, model_name, started_at, \
                 finished_at FROM ble_runs WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY started_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![project_id, limit as i64], ble_run_from_row)?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn get_ble_run(&self, id: &str) -> Result<Option<BleRunRecord>, AppError> {
        validate_audit_id("BLE run id", id)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT id, project_id, address, address_type, kind, mode, verdict, reason, \
                     evidence_json, adapter, bluez_version, model_id, model_name, started_at, \
                     finished_at FROM ble_runs WHERE id = ?1",
                    [id],
                    ble_run_from_row,
                )
                .optional()?)
        })
    }

    pub fn insert_ble_hfp_recording(&self, record: &BleHfpRecordingRecord) -> Result<(), AppError> {
        validate_ble_hfp_recording(record)?;
        self.with_connection(|connection| {
            ensure_project(connection, &record.project_id)?;
            connection.execute(
                "INSERT INTO ble_hfp_recordings (id, project_id, address, address_type, \
                 file_name, source_node, card, profile, codec, sample_rate, duration_ms, bytes, \
                 sha256, kept, deleted, encrypted, privacy_level, upload_status, upload_host, \
                 upload_at, started_at, finished_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, \
                 ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
                params![
                    record.id,
                    record.project_id,
                    record.address,
                    record.address_type,
                    record.file_name,
                    record.source_node,
                    record.card,
                    record.profile,
                    record.codec,
                    record.sample_rate,
                    record.duration_ms,
                    record.bytes,
                    record.sha256,
                    record.kept,
                    record.deleted,
                    record.encrypted,
                    record.privacy_level,
                    record.upload_status,
                    record.upload_host,
                    record.upload_at,
                    record.started_at,
                    record.finished_at
                ],
            )?;
            connection.execute(
                "DELETE FROM ble_hfp_recordings WHERE deleted = 1 AND id NOT IN \
                 (SELECT id FROM ble_hfp_recordings ORDER BY started_at DESC, id DESC LIMIT ?1)",
                params![MAX_BLE_HFP_RECORDINGS as i64],
            )?;
            Ok(())
        })
    }

    pub fn list_ble_hfp_recordings(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<BleHfpRecordingRecord>, AppError> {
        let limit = limit.clamp(1, MAX_BLE_HFP_RECORDING_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, address, address_type, file_name, source_node, card, \
                 profile, codec, sample_rate, duration_ms, bytes, sha256, kept, deleted, \
                 encrypted, privacy_level, upload_status, upload_host, upload_at, started_at, \
                 finished_at FROM ble_hfp_recordings \
                 WHERE (?1 IS NULL OR project_id = ?1) \
                 ORDER BY started_at DESC, id DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![project_id, limit as i64], ble_hfp_from_row)?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn get_ble_hfp_recording(
        &self,
        id: &str,
    ) -> Result<Option<BleHfpRecordingRecord>, AppError> {
        validate_audit_id("BLE HFP recording id", id)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT id, project_id, address, address_type, file_name, source_node, \
                     card, profile, codec, sample_rate, duration_ms, bytes, sha256, kept, \
                     deleted, encrypted, privacy_level, upload_status, upload_host, upload_at, \
                     started_at, finished_at FROM ble_hfp_recordings WHERE id = ?1",
                    [id],
                    ble_hfp_from_row,
                )
                .optional()?)
        })
    }

    pub fn mark_ble_hfp_recording_deleted(&self, id: &str) -> Result<bool, AppError> {
        validate_audit_id("BLE HFP recording id", id)?;
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE ble_hfp_recordings SET file_name = NULL, kept = 0, deleted = 1 \
                 WHERE id = ?1 AND deleted = 0",
                [id],
            )?;
            Ok(changed > 0)
        })
    }

    pub fn update_ble_hfp_upload(
        &self,
        id: &str,
        status: &str,
        host: Option<&str>,
        at: i64,
    ) -> Result<(), AppError> {
        validate_audit_id("BLE HFP recording id", id)?;
        if !["uploaded", "failed"].contains(&status) {
            return Err(AppError::invalid("BLE HFP upload status is invalid"));
        }
        if let Some(host) = host {
            validate_audit_text("BLE HFP upload host", host, 1, 253)?;
        }
        self.with_connection(|connection| {
            let changed = connection.execute(
                "UPDATE ble_hfp_recordings SET upload_status = ?1, upload_host = ?2, \
                 upload_at = ?3 WHERE id = ?4 AND kept = 1 AND deleted = 0",
                params![status, host, at, id],
            )?;
            if changed == 0 {
                return Err(AppError::invalid(
                    "BLE HFP recording is missing, deleted or not kept",
                ));
            }
            Ok(())
        })
    }

    pub fn insert_geomac_pin(&self, pin: &GeomacPinRecord) -> Result<(), AppError> {
        validate_geomac_pin(pin)?;
        self.with_connection(|connection| {
            ensure_project(connection, &pin.project_id)?;
            let count: i64 = connection.query_row(
                "SELECT COUNT(*) FROM geomac_pins WHERE project_id = ?1",
                [&pin.project_id],
                |row| row.get(0),
            )?;
            if count as usize >= MAX_GEOMAC_PINS {
                return Err(AppError::invalid(format!(
                    "project already holds the maximum of {MAX_GEOMAC_PINS} GeoMac pins"
                )));
            }
            connection.execute(
                "INSERT INTO geomac_pins (id, project_id, label, bssid, latitude, longitude, \
                 source, category, accuracy_m, notes, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    pin.id,
                    pin.project_id,
                    pin.label,
                    pin.bssid,
                    pin.latitude,
                    pin.longitude,
                    pin.source,
                    pin.category,
                    pin.accuracy_m,
                    pin.notes,
                    pin.created_at,
                    pin.updated_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn list_geomac_pins(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<GeomacPinRecord>, AppError> {
        let limit = limit.clamp(1, MAX_GEOMAC_PIN_LIST);
        self.with_connection(|connection| {
            if let Some(project_id) = project_id {
                ensure_project(connection, project_id)?;
            }
            let mut statement = connection.prepare(
                "SELECT id, project_id, label, bssid, latitude, longitude, source, category, \
                 accuracy_m, notes, created_at, updated_at FROM geomac_pins \
                 WHERE (?1 IS NULL OR project_id = ?1) ORDER BY created_at ASC, id ASC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![project_id, limit as i64], |row| {
                Ok(GeomacPinRecord {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    label: row.get(2)?,
                    bssid: row.get(3)?,
                    latitude: row.get(4)?,
                    longitude: row.get(5)?,
                    source: row.get(6)?,
                    category: row.get(7)?,
                    accuracy_m: row.get(8)?,
                    notes: row.get(9)?,
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            })?;
            let mut records = Vec::new();
            for record in rows {
                records.push(record?);
            }
            Ok(records)
        })
    }

    pub fn get_geomac_pin(&self, id: &str) -> Result<Option<GeomacPinRecord>, AppError> {
        validate_audit_id("GeoMac pin id", id)?;
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT id, project_id, label, bssid, latitude, longitude, source, category, \
                     accuracy_m, notes, created_at, updated_at FROM geomac_pins WHERE id = ?1",
                    [id],
                    |row| {
                        Ok(GeomacPinRecord {
                            id: row.get(0)?,
                            project_id: row.get(1)?,
                            label: row.get(2)?,
                            bssid: row.get(3)?,
                            latitude: row.get(4)?,
                            longitude: row.get(5)?,
                            source: row.get(6)?,
                            category: row.get(7)?,
                            accuracy_m: row.get(8)?,
                            notes: row.get(9)?,
                            created_at: row.get(10)?,
                            updated_at: row.get(11)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn delete_geomac_pin(&self, id: &str) -> Result<bool, AppError> {
        validate_audit_id("GeoMac pin id", id)?;
        self.with_connection(|connection| {
            let removed = connection.execute("DELETE FROM geomac_pins WHERE id = ?1", [id])?;
            Ok(removed > 0)
        })
    }

    pub fn get_cve_pack_update(&self) -> Result<Option<CvePackUpdateRecord>, AppError> {
        self.with_connection(|connection| {
            Ok(connection
                .query_row(
                    "SELECT pack_version, min_app_version, published_at, sources_fetched_at, \
                     entries_sha256, entry_count, pack_sha256, signature, signer_public_key, \
                     file_name, installed_at FROM cve_pack_updates WHERE id = 1",
                    [],
                    |row| {
                        Ok(CvePackUpdateRecord {
                            pack_version: row.get(0)?,
                            min_app_version: row.get(1)?,
                            published_at: row.get(2)?,
                            sources_fetched_at: row.get(3)?,
                            entries_sha256: row.get(4)?,
                            entry_count: row.get(5)?,
                            pack_sha256: row.get(6)?,
                            signature: row.get(7)?,
                            signer_public_key: row.get(8)?,
                            file_name: row.get(9)?,
                            installed_at: row.get(10)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn replace_cve_pack_update(&self, record: &CvePackUpdateRecord) -> Result<(), AppError> {
        validate_cve_pack_update(record)?;
        self.with_connection(|connection| {
            connection.execute(
                "INSERT INTO cve_pack_updates (id, pack_version, min_app_version, published_at, \
                 sources_fetched_at, entries_sha256, entry_count, pack_sha256, signature, \
                 signer_public_key, file_name, installed_at) \
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT(id) DO UPDATE SET pack_version = excluded.pack_version, \
                 min_app_version = excluded.min_app_version, published_at = excluded.published_at, \
                 sources_fetched_at = excluded.sources_fetched_at, \
                 entries_sha256 = excluded.entries_sha256, entry_count = excluded.entry_count, \
                 pack_sha256 = excluded.pack_sha256, signature = excluded.signature, \
                 signer_public_key = excluded.signer_public_key, file_name = excluded.file_name, \
                 installed_at = excluded.installed_at",
                params![
                    record.pack_version,
                    record.min_app_version,
                    record.published_at,
                    record.sources_fetched_at,
                    record.entries_sha256,
                    record.entry_count,
                    record.pack_sha256,
                    record.signature,
                    record.signer_public_key,
                    record.file_name,
                    record.installed_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn clear_cve_pack_update(&self) -> Result<Option<CvePackUpdateRecord>, AppError> {
        self.with_connection(|connection| {
            let previous = connection
                .query_row(
                    "SELECT pack_version, min_app_version, published_at, sources_fetched_at, \
                     entries_sha256, entry_count, pack_sha256, signature, signer_public_key, \
                     file_name, installed_at FROM cve_pack_updates WHERE id = 1",
                    [],
                    |row| {
                        Ok(CvePackUpdateRecord {
                            pack_version: row.get(0)?,
                            min_app_version: row.get(1)?,
                            published_at: row.get(2)?,
                            sources_fetched_at: row.get(3)?,
                            entries_sha256: row.get(4)?,
                            entry_count: row.get(5)?,
                            pack_sha256: row.get(6)?,
                            signature: row.get(7)?,
                            signer_public_key: row.get(8)?,
                            file_name: row.get(9)?,
                            installed_at: row.get(10)?,
                        })
                    },
                )
                .optional()?;
            connection.execute("DELETE FROM cve_pack_updates WHERE id = 1", [])?;
            Ok(previous)
        })
    }

    pub fn wipe_all(&self) -> Result<(), AppError> {
        self.with_connection(|connection| {
            connection.execute_batch(
                "PRAGMA foreign_keys = OFF;
                 BEGIN IMMEDIATE;
                 DELETE FROM search_fts;
                 DELETE FROM audit_events;
                 DELETE FROM audit_findings;
                 DELETE FROM audit_checks;
                 DELETE FROM audit_observations;
                 DELETE FROM audit_devices;
                 DELETE FROM audits;
                 DELETE FROM cve_runs;
                 DELETE FROM jobs;
                 DELETE FROM projects;
                 DELETE FROM wifi_handshakes;
                 DELETE FROM wordlists;
                 DELETE FROM crack_runs;
                 DELETE FROM arsenal_runs;
                 DELETE FROM msf_modules;
                 DELETE FROM msf_payloads;
                 DELETE FROM msf_lab_sessions;
                 DELETE FROM lab_sessions;
                 DELETE FROM lab_images;
                 DELETE FROM lab_packages;
                 DELETE FROM lab_trusted_keys;
                 DELETE FROM lab_media_acks;
                 DELETE FROM ble_devices;
                 DELETE FROM ble_advertisements;
                 DELETE FROM ble_runs;
                 DELETE FROM geomac_pins;
                 DELETE FROM ble_hfp_recordings;
                 DELETE FROM cve_pack_updates;
                 COMMIT;
                 PRAGMA foreign_keys = ON;",
            )?;
            seed_scratch(connection)?;
            connection.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
            Ok(())
        })
    }

    pub fn data_counts(&self) -> Result<DataCounts, AppError> {
        self.with_connection(|connection| {
            let count = |table: &str| -> Result<i64, AppError> {
                Ok(
                    connection.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })?,
                )
            };
            Ok(DataCounts {
                projects: count("projects")?,
                jobs: count("jobs")?,
                audits: count("audits")?,
                cve_runs: count("cve_runs")?,
                arsenal_runs: count("arsenal_runs")?,
                wifi_handshakes: count("wifi_handshakes")?,
                wordlists: count("wordlists")?,
                crack_runs: count("crack_runs")?,
                msf_modules: count("msf_modules")?,
                msf_payloads: count("msf_payloads")?,
                msf_lab_sessions: count("msf_lab_sessions")?,
                lab_sessions: count("lab_sessions")?,
                lab_packages: count("lab_packages")?,
                ble_devices: count("ble_devices")?,
                ble_hfp_recordings: count("ble_hfp_recordings")?,
                geomac_pins: count("geomac_pins")?,
                cve_pack_updates: count("cve_pack_updates")?,
            })
        })
    }

    fn with_connection<T>(
        &self,
        action: impl FnOnce(&Connection) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        action(&connection)
    }
}

const AUDIT_DEVICE_CLASSES: &[&str] = &[
    "router", "camera", "nas", "printer", "speaker", "computer", "phone", "unknown",
];
const AUDIT_FINDING_SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "info"];

fn insert_audit_device(connection: &Connection, device: &AuditDevice) -> Result<(), AppError> {
    connection.execute(
        "INSERT INTO audit_devices (id, audit_id, ip, mac, randomized_mac, oui, hostname, \
         device_class, vendor, model, firmware, identity_confidence, is_gateway, is_self, \
         critical, spare, intrusive, fragile, included, first_seen, last_seen) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        params![
            device.id,
            device.audit_id,
            device.ip,
            device.mac,
            i64::from(device.randomized_mac),
            device.oui,
            device.hostname,
            device.device_class,
            device.vendor,
            device.model,
            device.firmware,
            device.identity_confidence.as_str(),
            i64::from(device.is_gateway),
            i64::from(device.is_self),
            i64::from(device.critical),
            i64::from(device.spare),
            i64::from(device.intrusive),
            i64::from(device.fragile),
            i64::from(device.included),
            device.first_seen,
            device.last_seen
        ],
    )?;
    Ok(())
}

fn audit_by_id(connection: &Connection, audit_id: &str) -> rusqlite::Result<Option<AuditRecord>> {
    connection
        .query_row(
            "SELECT id, project_id, interface, subnet, gateway, level, global_mode_start, \
             global_mode_end, status, abort_reason, attestation_at, pack_version, app_version, \
             started_at, finished_at, retest_of FROM audits WHERE id = ?1",
            [audit_id],
            |row| {
                let level: AuditLevel = row.get(5)?;
                let global_mode_start: String = row.get(6)?;
                let global_mode_start = crate::settings::SafetyMode::parse(&global_mode_start)
                    .ok_or_else(|| {
                        rusqlite::Error::InvalidColumnType(6, global_mode_start, Type::Text)
                    })?;
                let global_mode_end: Option<String> = row.get(7)?;
                let global_mode_end = match global_mode_end {
                    Some(value) => {
                        Some(crate::settings::SafetyMode::parse(&value).ok_or_else(|| {
                            rusqlite::Error::InvalidColumnType(7, value, Type::Text)
                        })?)
                    }
                    None => None,
                };
                Ok(AuditRecord {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    interface: row.get(2)?,
                    subnet: row.get(3)?,
                    gateway: row.get(4)?,
                    level,
                    global_mode_start,
                    global_mode_end,
                    status: row.get(8)?,
                    abort_reason: row.get(9)?,
                    attestation_at: row.get(10)?,
                    pack_version: row.get(11)?,
                    app_version: row.get(12)?,
                    started_at: row.get(13)?,
                    finished_at: row.get(14)?,
                    retest_of: row.get(15)?,
                    devices: Vec::new(),
                    observations: Vec::new(),
                    checks: Vec::new(),
                    findings: Vec::new(),
                    events: Vec::new(),
                })
            },
        )
        .optional()
}

fn audit_device_from_row(row: &Row<'_>) -> rusqlite::Result<AuditDevice> {
    Ok(AuditDevice {
        id: row.get(0)?,
        audit_id: row.get(1)?,
        ip: row.get(2)?,
        mac: row.get(3)?,
        randomized_mac: row.get::<_, i64>(4)? != 0,
        oui: row.get(5)?,
        hostname: row.get(6)?,
        device_class: row.get(7)?,
        vendor: row.get(8)?,
        model: row.get(9)?,
        firmware: row.get(10)?,
        identity_confidence: row.get(11)?,
        is_gateway: row.get::<_, i64>(12)? != 0,
        is_self: row.get::<_, i64>(13)? != 0,
        critical: row.get::<_, i64>(14)? != 0,
        spare: row.get::<_, i64>(15)? != 0,
        intrusive: row.get::<_, i64>(16)? != 0,
        fragile: row.get::<_, i64>(17)? != 0,
        included: row.get::<_, i64>(18)? != 0,
        first_seen: row.get(19)?,
        last_seen: row.get(20)?,
    })
}

fn audit_observation_from_row(row: &Row<'_>) -> rusqlite::Result<AuditObservation> {
    Ok(AuditObservation {
        id: row.get(0)?,
        audit_id: row.get(1)?,
        device_id: row.get(2)?,
        protocol: row.get(3)?,
        field: row.get(4)?,
        value: row.get(5)?,
        source: row.get(6)?,
        observed_at: row.get(7)?,
    })
}

fn audit_check_from_row(row: &Row<'_>) -> rusqlite::Result<AuditCheck> {
    let evidence_json: String = row.get(9)?;
    let evidence: CveEvidence = serde_json::from_str(&evidence_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(9, Type::Text, Box::new(error))
    })?;
    let mode: String = row.get(5)?;
    let mode = crate::settings::SafetyMode::parse(&mode)
        .ok_or_else(|| rusqlite::Error::InvalidColumnType(5, mode, Type::Text))?;
    Ok(AuditCheck {
        id: row.get(0)?,
        audit_id: row.get(1)?,
        device_id: row.get(2)?,
        entry_id: row.get(3)?,
        variant_id: row.get(4)?,
        mode,
        result: row.get(6)?,
        confidence: row.get(7)?,
        reason: row.get(8)?,
        evidence,
        started_at: row.get(10)?,
        finished_at: row.get(11)?,
    })
}

fn audit_finding_from_row(row: &Row<'_>) -> rusqlite::Result<AuditFinding> {
    Ok(AuditFinding {
        id: row.get(0)?,
        audit_id: row.get(1)?,
        device_id: row.get(2)?,
        source_key: row.get(3)?,
        entry_id: row.get(4)?,
        cve: row.get(5)?,
        category: row.get(6)?,
        severity: row.get(7)?,
        confidence: row.get(8)?,
        status: row.get(9)?,
        title: row.get(10)?,
        evidence: row.get(11)?,
        remediation: row.get(12)?,
        exposure: row.get(13)?,
        kev: row.get::<_, i64>(14)? != 0,
        first_seen: row.get(15)?,
        last_seen: row.get(16)?,
        retest_of: row.get(17)?,
    })
}

fn audit_finding_by_id(
    connection: &Connection,
    finding_id: &str,
) -> Result<Option<AuditFinding>, AppError> {
    let finding = connection
        .query_row(
            "SELECT id, audit_id, device_id, source_key, entry_id, cve, category, severity, \
             confidence, status, title, evidence, remediation, exposure, kev, first_seen, \
             last_seen, retest_of FROM audit_findings WHERE id = ?1",
            [finding_id],
            audit_finding_from_row,
        )
        .optional()?;
    Ok(finding)
}

fn audit_event_from_row(row: &Row<'_>) -> rusqlite::Result<AuditEvent> {
    Ok(AuditEvent {
        id: row.get(0)?,
        audit_id: row.get(1)?,
        kind: row.get(2)?,
        payload: row.get(3)?,
        at: row.get(4)?,
    })
}

fn ensure_audit(connection: &Connection, audit_id: &str) -> Result<(), AppError> {
    let exists: Option<i64> = connection
        .query_row("SELECT 1 FROM audits WHERE id = ?1", [audit_id], |row| {
            row.get(0)
        })
        .optional()?;
    if exists.is_none() {
        return Err(AppError::invalid(format!("unknown audit: {audit_id}")));
    }
    Ok(())
}

fn ensure_audit_device(
    connection: &Connection,
    audit_id: &str,
    device_id: &str,
) -> Result<(), AppError> {
    let exists: Option<i64> = connection
        .query_row(
            "SELECT 1 FROM audit_devices WHERE id = ?1 AND audit_id = ?2",
            params![device_id, audit_id],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(AppError::invalid(format!(
            "unknown audit device: {device_id}"
        )));
    }
    Ok(())
}

fn audit_child_count(
    connection: &Connection,
    table: &str,
    audit_id: &str,
) -> Result<usize, AppError> {
    let query = format!("SELECT COUNT(*) FROM {table} WHERE audit_id = ?1");
    let count: i64 = connection.query_row(&query, [audit_id], |row| row.get(0))?;
    Ok(count.max(0) as usize)
}

fn ip_sort_key(value: &str) -> u32 {
    value
        .parse::<std::net::Ipv4Addr>()
        .map_or(u32::MAX, u32::from)
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn handshake_from_row(row: &Row<'_>) -> rusqlite::Result<HandshakeRecord> {
    let channel: Option<i64> = row.get(5)?;
    let size_bytes: i64 = row.get(11)?;
    let cracked: i64 = row.get(14)?;
    Ok(HandshakeRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        name: row.get(2)?,
        bssid: row.get(3)?,
        ssid: row.get(4)?,
        channel: channel.and_then(|value| u8::try_from(value).ok()),
        kind: row.get(6)?,
        hash_type: row.get(7)?,
        source: row.get(8)?,
        path: row.get(9)?,
        sha256: row.get(10)?,
        size_bytes: u64::try_from(size_bytes).unwrap_or(0),
        status: row.get(12)?,
        verify_detail: row.get(13)?,
        cracked: cracked != 0,
        passphrase: row.get(15)?,
        crack_status: row.get(16)?,
        crack_tool: row.get(17)?,
        crack_message: row.get(18)?,
        created_at: row.get(19)?,
        updated_at: row.get(20)?,
        cracked_at: row.get(21)?,
    })
}

fn wordlist_from_row(row: &Row<'_>) -> rusqlite::Result<WordlistRecord> {
    let size_bytes: i64 = row.get(5)?;
    let line_count: i64 = row.get(6)?;
    Ok(WordlistRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        path: row.get(2)?,
        source: row.get(3)?,
        sha256: row.get(4)?,
        size_bytes: u64::try_from(size_bytes).unwrap_or(0),
        line_count: usize::try_from(line_count).unwrap_or(0),
        created_at: row.get(7)?,
    })
}

fn validate_handshake(record: &HandshakeRecord) -> Result<(), AppError> {
    validate_audit_id("handshake id", &record.id)?;
    validate_audit_text("handshake project", &record.project_id, 1, 128)?;
    validate_audit_text("handshake name", &record.name, 1, MAX_HANDSHAKE_NAME_CHARS)?;
    if let Some(bssid) = &record.bssid {
        validate_mac_text("handshake bssid", bssid)?;
    }
    if let Some(ssid) = &record.ssid
        && (ssid.chars().count() > 128 || ssid.chars().any(char::is_control))
    {
        return Err(AppError::invalid("handshake ssid is invalid"));
    }
    if let Some(channel) = record.channel
        && !(1..=233).contains(&channel)
    {
        return Err(AppError::invalid("handshake channel is invalid"));
    }
    for (label, value, max) in [
        ("handshake kind", &record.kind, 32),
        ("handshake hash type", &record.hash_type, 80),
        ("handshake source", &record.source, 32),
        ("handshake status", &record.status, 32),
        ("handshake crack status", &record.crack_status, 32),
        ("handshake verify detail", &record.verify_detail, 2000),
    ] {
        validate_audit_text(label, value, 1, max)?;
    }
    validate_audit_text("handshake path", &record.path, 1, 1024)?;
    if record
        .path
        .chars()
        .any(|character| character == '\0' || character == '\n' || character == '\r')
    {
        return Err(AppError::invalid("handshake path is invalid"));
    }
    if record.sha256.len() != 64 || !record.sha256.chars().all(|value| value.is_ascii_hexdigit()) {
        return Err(AppError::invalid("handshake hash is invalid"));
    }
    if let Some(passphrase) = &record.passphrase {
        validate_handshake_secret(passphrase)?;
    }
    if let Some(tool) = &record.crack_tool {
        validate_audit_text("handshake crack tool", tool, 1, 64)?;
    }
    if let Some(message) = &record.crack_message
        && (message.chars().count() > MAX_HANDSHAKE_TEXT_CHARS
            || message.chars().any(char::is_control))
    {
        return Err(AppError::invalid("handshake crack message is invalid"));
    }
    if record.created_at <= 0 || record.updated_at < record.created_at {
        return Err(AppError::invalid("handshake timestamps are invalid"));
    }
    if let Some(cracked_at) = record.cracked_at
        && cracked_at < record.created_at
    {
        return Err(AppError::invalid("handshake cracked time is invalid"));
    }
    Ok(())
}

fn validate_handshake_secret(value: &str) -> Result<(), AppError> {
    let length = value.chars().count();
    if !(8..=63).contains(&length) || value.chars().any(char::is_control) {
        return Err(AppError::invalid("handshake passphrase is invalid"));
    }
    Ok(())
}

fn validate_mac_text(label: &str, value: &str) -> Result<(), AppError> {
    let valid = value.len() == 17
        && value.bytes().enumerate().all(|(index, byte)| {
            if index % 3 == 2 {
                byte == b':'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    if !valid {
        return Err(AppError::invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn validate_wordlist(record: &WordlistRecord) -> Result<(), AppError> {
    validate_audit_id("wordlist id", &record.id)?;
    validate_audit_text("wordlist name", &record.name, 1, MAX_HANDSHAKE_NAME_CHARS)?;
    validate_audit_text("wordlist path", &record.path, 1, 1024)?;
    validate_audit_text("wordlist source", &record.source, 1, 32)?;
    if record.sha256.len() != 64 || !record.sha256.chars().all(|value| value.is_ascii_hexdigit()) {
        return Err(AppError::invalid("wordlist hash is invalid"));
    }
    if record.created_at <= 0 {
        return Err(AppError::invalid("wordlist timestamp is invalid"));
    }
    Ok(())
}

fn validate_arsenal_run(record: &ArsenalRunRecord) -> Result<(), AppError> {
    validate_audit_id("arsenal run id", &record.id)?;
    validate_audit_id("arsenal run job id", &record.job_id)?;
    validate_audit_text("arsenal run project", &record.project_id, 1, 128)?;
    validate_audit_text("arsenal run template", &record.template_id, 1, 64)?;
    validate_audit_text("arsenal run name", &record.name, 1, MAX_INDEX_TITLE_CHARS)?;
    validate_audit_text("arsenal run tool", &record.tool, 1, 64)?;
    if record.args.len() > 64 {
        return Err(AppError::invalid("arsenal run has too many arguments"));
    }
    for argument in &record.args {
        if argument.chars().count() > 4096 || argument.chars().any(char::is_control) {
            return Err(AppError::invalid("arsenal run argument is invalid"));
        }
    }
    if record.started_at <= 0 {
        return Err(AppError::invalid("arsenal run timestamp is invalid"));
    }
    Ok(())
}

fn validate_msf_module(record: &MsfModuleRecord) -> Result<(), AppError> {
    validate_audit_id("msf module id", &record.id)?;
    validate_audit_text("msf module name", &record.name, 1, 256)?;
    validate_audit_text("msf module kind", &record.kind, 1, 32)?;
    validate_audit_text("msf module relative path", &record.relative_path, 1, 512)?;
    validate_audit_text("msf module path", &record.path, 1, 2048)?;
    validate_sha256_text("msf module hash", &record.sha256)?;
    validate_audit_text("msf module source", &record.source_path, 1, 2048)?;
    if record.installed_at <= 0 {
        return Err(AppError::invalid("msf module timestamp is invalid"));
    }
    Ok(())
}

fn validate_msf_payload(record: &MsfPayloadRecord) -> Result<(), AppError> {
    validate_audit_id("msf payload id", &record.id)?;
    validate_audit_id("msf payload job id", &record.job_id)?;
    validate_audit_text("msf payload project", &record.project_id, 1, 128)?;
    validate_audit_text("msf payload name", &record.payload, 1, 160)?;
    validate_audit_text("msf payload format", &record.format, 1, 32)?;
    if let Some(lhost) = &record.lhost {
        validate_audit_text("msf payload lhost", lhost, 1, 253)?;
    }
    if record.lport == 0 {
        return Err(AppError::invalid("msf payload lport is invalid"));
    }
    validate_audit_text("msf payload path", &record.path, 1, 2048)?;
    if !["running", "verified", "failed"].contains(&record.status.as_str()) {
        return Err(AppError::invalid("msf payload status is invalid"));
    }
    match (&record.sha256, record.size_bytes, record.status.as_str()) {
        (Some(hash), Some(size), "verified") => {
            validate_sha256_text("msf payload hash", hash)?;
            if size == 0 {
                return Err(AppError::invalid("msf payload size is invalid"));
            }
            if record.verified_at.is_none_or(|at| at <= 0) {
                return Err(AppError::invalid(
                    "msf payload verification timestamp is invalid",
                ));
            }
        }
        (None, None, "running" | "failed") => {}
        _ => {
            return Err(AppError::invalid(
                "msf payload hash and status are inconsistent",
            ));
        }
    }
    if record.created_at <= 0 {
        return Err(AppError::invalid("msf payload timestamp is invalid"));
    }
    Ok(())
}

fn validate_msf_lab_session(record: &MsfLabSessionRecord) -> Result<(), AppError> {
    validate_audit_id("msf lab session id", &record.id)?;
    validate_audit_id("msf lab run id", &record.run_id)?;
    validate_audit_text("msf lab project", &record.project_id, 1, 128)?;
    validate_audit_text("msf lab exercise", &record.exercise_id, 1, 64)?;
    validate_audit_text("msf lab target host", &record.target_host, 1, 253)?;
    if record.target_port == 0 {
        return Err(AppError::invalid("msf lab target port is invalid"));
    }
    if !["active", "reset", "replayed"].contains(&record.status.as_str()) {
        return Err(AppError::invalid("msf lab session status is invalid"));
    }
    if record.transcript.len() > MAX_MSF_LAB_TRANSCRIPT_BYTES || record.transcript.contains('\0') {
        return Err(AppError::invalid("msf lab transcript is invalid"));
    }
    if record.code_json.len() > 128 * 1024 {
        return Err(AppError::invalid("msf lab code snapshot is too large"));
    }
    let code: serde_json::Value = serde_json::from_str(&record.code_json)
        .map_err(|_| AppError::invalid("msf lab code snapshot must be JSON"))?;
    if !code.is_array() {
        return Err(AppError::invalid(
            "msf lab code snapshot must be a JSON array",
        ));
    }
    if record.created_at <= 0 || record.updated_at < record.created_at {
        return Err(AppError::invalid("msf lab session timestamps are invalid"));
    }
    if record.reset_at.is_some_and(|at| at <= 0) {
        return Err(AppError::invalid("msf lab reset timestamp is invalid"));
    }
    Ok(())
}

fn validate_lab_session(record: &LabSessionRecord) -> Result<(), AppError> {
    validate_audit_id("lab session id", &record.id)?;
    validate_audit_id("lab run id", &record.run_id)?;
    validate_audit_text("lab project", &record.project_id, 1, 128)?;
    validate_audit_id("lab id", &record.lab_id)?;
    if !["vulnerable", "patched"].contains(&record.variant.as_str()) {
        return Err(AppError::invalid("lab session variant is invalid"));
    }
    if ![
        "running",
        "stopped",
        "reset",
        "replayed",
        "failed",
        "cleanup_failed",
    ]
    .contains(&record.status.as_str())
    {
        return Err(AppError::invalid("lab session status is invalid"));
    }
    if !["none", "exploited", "patched_held", "failed"].contains(&record.result.as_str()) {
        return Err(AppError::invalid("lab session result is invalid"));
    }
    for (label, value, max) in [
        ("network name", record.network_name.as_str(), 128),
        ("container name", record.container_name.as_str(), 128),
        ("nft table", record.nft_table.as_str(), 128),
        ("image reference", record.image_ref.as_str(), 512),
        ("subnet", record.subnet.as_str(), 64),
        ("target ip", record.target_ip.as_str(), 64),
        ("target host", record.target_host.as_str(), 253),
    ] {
        validate_audit_text(label, value, 1, max)?;
    }
    if record.target_port == 0 {
        return Err(AppError::invalid("lab target port is invalid"));
    }
    if record.transcript.len() > MAX_LAB_TRANSCRIPT_BYTES || record.transcript.contains('\0') {
        return Err(AppError::invalid("lab transcript is invalid"));
    }
    if record.result_detail.chars().count() > MAX_LAB_DETAIL_CHARS
        || record.result_detail.contains('\0')
    {
        return Err(AppError::invalid("lab result detail is invalid"));
    }
    for (label, text) in [
        ("lab limits", record.limits_json.as_str()),
        ("lab progress", record.progress_json.as_str()),
    ] {
        if text.len() > MAX_LAB_JSON_BYTES {
            return Err(AppError::invalid(format!("{label} is too large")));
        }
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|_| AppError::invalid(format!("{label} must be JSON")))?;
        if !value.is_object() {
            return Err(AppError::invalid(format!("{label} must be a JSON object")));
        }
    }
    if record.created_at <= 0 || record.updated_at < record.created_at {
        return Err(AppError::invalid("lab session timestamps are invalid"));
    }
    if record.reset_at.is_some_and(|at| at <= 0) {
        return Err(AppError::invalid("lab reset timestamp is invalid"));
    }
    if let Some(replayed_from) = &record.replayed_from {
        validate_audit_id("lab replayed_from", replayed_from)?;
    }
    Ok(())
}

pub(crate) fn validate_lab_version(version: &str) -> Result<(), AppError> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.is_empty()
        || parts.len() > 3
        || parts.iter().any(|part| {
            part.is_empty()
                || part.len() > 6
                || !part.chars().all(|character| character.is_ascii_digit())
        })
    {
        return Err(AppError::invalid(
            "lab package version must be numeric dot form",
        ));
    }
    Ok(())
}

pub(crate) fn validate_lab_public_key(public_key: &str) -> Result<(), AppError> {
    if public_key.len() != 64
        || !public_key
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
    {
        return Err(AppError::invalid(
            "lab public key must be 32 lowercase hex bytes",
        ));
    }
    Ok(())
}

fn validate_lab_package(record: &LabPackageRecord) -> Result<(), AppError> {
    validate_audit_id("lab package lab id", &record.lab_id)?;
    validate_lab_version(&record.version)?;
    validate_audit_text("lab package title", &record.title, 1, 160)?;
    validate_audit_text("lab package author", &record.author, 1, 100)?;
    validate_audit_text("lab package license", &record.license, 1, 200)?;
    validate_sha256_text("lab package sha256", &record.package_sha256)?;
    if let Some(key) = &record.signer_public_key {
        validate_lab_public_key(key)?;
    }
    if !matches!(record.signature_status.as_str(), "signed" | "unsigned") {
        return Err(AppError::invalid("lab package signature status is invalid"));
    }
    if record.signature_status == "signed" && record.signer_public_key.is_none() {
        return Err(AppError::invalid(
            "signed lab package needs a signer public key",
        ));
    }
    if !matches!(record.source.as_str(), "imported" | "authored") {
        return Err(AppError::invalid("lab package source is invalid"));
    }
    if record.installed_at <= 0 {
        return Err(AppError::invalid(
            "lab package installed timestamp is invalid",
        ));
    }
    Ok(())
}

fn validate_lab_image(record: &LabImageRecord) -> Result<(), AppError> {
    validate_audit_text("lab image reference", &record.image_ref, 1, 512)?;
    if record.digest.len() != 71
        || !record.digest.starts_with("sha256:")
        || !record.digest[7..]
            .chars()
            .all(|character| character.is_ascii_hexdigit() || ('a'..='f').contains(&character))
    {
        return Err(AppError::invalid("lab image digest is invalid"));
    }
    if !record.image_ref.ends_with(&format!("@{}", record.digest)) {
        return Err(AppError::invalid(
            "lab image digest must match the pinned reference",
        ));
    }
    if record.approved_at <= 0 {
        return Err(AppError::invalid("lab image approval timestamp is invalid"));
    }
    Ok(())
}

fn validate_sha256_text(label: &str, value: &str) -> Result<(), AppError> {
    if value.len() != 64 || !value.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(AppError::invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn validate_cve_pack_update(record: &CvePackUpdateRecord) -> Result<(), AppError> {
    validate_audit_version("CVE pack version", &record.pack_version)?;
    validate_audit_version("CVE pack minimum app version", &record.min_app_version)?;
    for (label, value) in [
        ("CVE pack published date", &record.published_at),
        ("CVE pack sources date", &record.sources_fetched_at),
    ] {
        if value.len() != 10
            || value.as_bytes()[4] != b'-'
            || value.as_bytes()[7] != b'-'
            || !value
                .bytes()
                .enumerate()
                .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit())
        {
            return Err(AppError::invalid(format!("{label} is invalid")));
        }
    }
    validate_sha256_text("CVE pack entries digest", &record.entries_sha256)?;
    if !(1..=500).contains(&record.entry_count) {
        return Err(AppError::invalid("CVE pack entry count is invalid"));
    }
    validate_sha256_text("CVE pack digest", &record.pack_sha256)?;
    if record.signature.len() != 128
        || !record
            .signature
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(AppError::invalid("CVE pack signature is invalid"));
    }
    validate_lab_public_key(&record.signer_public_key)?;
    if record.file_name.is_empty()
        || record.file_name.len() > 128
        || record.file_name.contains("..")
        || !record.file_name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        return Err(AppError::invalid("CVE pack file name is invalid"));
    }
    if record.installed_at <= 0 {
        return Err(AppError::invalid("CVE pack install timestamp is invalid"));
    }
    Ok(())
}

fn validate_crack_run(record: &CrackRunRecord) -> Result<(), AppError> {
    validate_audit_id("crack run id", &record.id)?;
    validate_audit_id("crack run handshake id", &record.handshake_id)?;
    if let Some(wordlist_id) = &record.wordlist_id {
        validate_audit_id("crack run wordlist id", wordlist_id)?;
    }
    validate_audit_text("crack run tool", &record.tool, 1, 64)?;
    validate_audit_text("crack run hash type", &record.hash_type, 1, 80)?;
    validate_audit_text("crack run status", &record.status, 1, 32)?;
    if record.message.chars().count() > MAX_HANDSHAKE_TEXT_CHARS
        || record.message.chars().any(char::is_control)
    {
        return Err(AppError::invalid("crack run message is invalid"));
    }
    if record.started_at <= 0 || record.finished_at < record.started_at {
        return Err(AppError::invalid("crack run timestamps are invalid"));
    }
    Ok(())
}

fn validate_audit(record: &AuditRecord) -> Result<(), AppError> {
    validate_audit_id("audit id", &record.id)?;
    validate_audit_text("project id", &record.project_id, 1, 128)?;
    validate_audit_interface(&record.interface)?;
    crate::lan::validate_subnet(&record.subnet)?;
    if let Some(gateway) = &record.gateway {
        let gateway: std::net::Ipv4Addr = gateway
            .parse()
            .map_err(|_| AppError::invalid("audit gateway must be an IPv4 address"))?;
        let (network, prefix) = crate::lan::validate_subnet(&record.subnet)?;
        if !audit_ipv4_in_network(gateway, network, prefix) {
            return Err(AppError::invalid(
                "audit gateway must be inside the audit subnet",
            ));
        }
    }
    if let Some(reason) = &record.abort_reason {
        validate_audit_text("abort reason", reason, 1, MAX_AUDIT_REASON_CHARS)?;
    }
    if let Some(retest_of) = &record.retest_of {
        validate_audit_id("audit retest reference", retest_of)?;
    }
    validate_audit_version("pack version", &record.pack_version)?;
    validate_audit_version("app version", &record.app_version)?;
    if record.attestation_at <= 0 || record.started_at <= 0 {
        return Err(AppError::invalid("audit timestamps are invalid"));
    }
    if let Some(finished_at) = record.finished_at
        && finished_at < record.started_at
    {
        return Err(AppError::invalid("audit finish time precedes its start"));
    }
    Ok(())
}

fn validate_audit_device(device: &AuditDevice) -> Result<(), AppError> {
    validate_audit_id("audit device id", &device.id)?;
    validate_audit_id("audit device audit id", &device.audit_id)?;
    let ip: std::net::Ipv4Addr = device
        .ip
        .parse()
        .map_err(|_| AppError::invalid("audit device address must be IPv4"))?;
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(AppError::invalid("audit device address is not allowed"));
    }
    if let Some(mac) = &device.mac {
        let valid = mac.len() == 17
            && mac.bytes().enumerate().all(|(index, byte)| {
                if index % 3 == 2 {
                    byte == b':'
                } else {
                    byte.is_ascii_hexdigit()
                }
            });
        if !valid {
            return Err(AppError::invalid("audit device MAC is invalid"));
        }
    }
    if let Some(oui) = &device.oui {
        validate_audit_text("device OUI", oui, 1, 64)?;
    }
    if let Some(hostname) = &device.hostname {
        validate_audit_text("device hostname", hostname, 1, 253)?;
    }
    if !AUDIT_DEVICE_CLASSES.contains(&device.device_class.as_str()) {
        return Err(AppError::invalid("audit device class is invalid"));
    }
    for (label, value, limit) in [
        ("device vendor", &device.vendor, 120),
        ("device model", &device.model, 160),
        ("device firmware", &device.firmware, 120),
    ] {
        if let Some(value) = value {
            validate_audit_text(label, value, 1, limit)?;
        }
    }
    if device.first_seen <= 0 || device.last_seen < device.first_seen {
        return Err(AppError::invalid("audit device timestamps are invalid"));
    }
    Ok(())
}

fn validate_audit_observation(observation: &AuditObservation) -> Result<(), AppError> {
    validate_audit_id("audit observation id", &observation.id)?;
    validate_audit_id("audit observation audit id", &observation.audit_id)?;
    validate_audit_id("audit observation device id", &observation.device_id)?;
    validate_audit_text("observation protocol", &observation.protocol, 1, 32)?;
    validate_audit_text("observation field", &observation.field, 1, 64)?;
    validate_audit_text("observation value", &observation.value, 1, 1000)?;
    validate_audit_text("observation source", &observation.source, 1, 64)?;
    if observation.observed_at <= 0 {
        return Err(AppError::invalid("observation timestamp is invalid"));
    }
    Ok(())
}

fn validate_audit_check(check: &AuditCheck) -> Result<(), AppError> {
    validate_audit_id("audit check id", &check.id)?;
    validate_audit_id("audit check audit id", &check.audit_id)?;
    validate_audit_id("audit check device id", &check.device_id)?;
    validate_audit_text("audit check entry", &check.entry_id, 1, 128)?;
    validate_audit_text("audit check variant", &check.variant_id, 1, 128)?;
    if check.reason.chars().count() > MAX_AUDIT_REASON_CHARS
        || check.reason.chars().any(char::is_control)
    {
        return Err(AppError::invalid("audit check reason is invalid"));
    }
    if check.started_at <= 0 || check.finished_at < check.started_at {
        return Err(AppError::invalid("audit check timestamps are invalid"));
    }
    if check
        .evidence
        .content_type
        .as_deref()
        .is_some_and(|value| value.chars().count() > 128 || value.chars().any(char::is_control))
    {
        return Err(AppError::invalid(
            "audit check evidence content type is invalid",
        ));
    }
    if check
        .evidence
        .body_sha256
        .as_deref()
        .is_some_and(|value| value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(AppError::invalid("audit check body hash is invalid"));
    }
    Ok(())
}

fn validate_audit_finding(finding: &AuditFinding) -> Result<(), AppError> {
    validate_audit_id("audit finding id", &finding.id)?;
    validate_audit_id("audit finding audit id", &finding.audit_id)?;
    validate_audit_id("audit finding device id", &finding.device_id)?;
    validate_audit_text("finding source key", &finding.source_key, 1, 128)?;
    if let Some(entry_id) = &finding.entry_id {
        validate_audit_text("finding entry", entry_id, 1, 128)?;
    }
    if let Some(cve) = &finding.cve {
        validate_audit_text("finding CVE", cve, 1, 128)?;
    }
    validate_audit_text("finding category", &finding.category, 1, 32)?;
    if !AUDIT_FINDING_SEVERITIES.contains(&finding.severity.as_str()) {
        return Err(AppError::invalid("finding severity is invalid"));
    }
    validate_audit_text("finding status", &finding.status, 1, 32)?;
    validate_audit_text("finding title", &finding.title, 1, 200)?;
    validate_audit_text_allow_newline("finding evidence", &finding.evidence, 1, 4000)?;
    validate_audit_text_allow_newline("finding remediation", &finding.remediation, 1, 2000)?;
    validate_audit_text("finding exposure", &finding.exposure, 1, 32)?;
    if finding.first_seen <= 0 || finding.last_seen < finding.first_seen {
        return Err(AppError::invalid("finding timestamps are invalid"));
    }
    if let Some(retest_of) = &finding.retest_of {
        validate_audit_text("finding retest reference", retest_of, 1, 128)?;
    }
    Ok(())
}

fn validate_audit_event(event: &AuditEvent) -> Result<(), AppError> {
    validate_audit_id("audit event id", &event.id)?;
    validate_audit_id("audit event audit id", &event.audit_id)?;
    validate_audit_text("audit event kind", &event.kind, 1, 64)?;
    if event.payload.len() > 4000 {
        return Err(AppError::invalid("audit event payload is too large"));
    }
    serde_json::from_str::<serde_json::Value>(&event.payload)
        .map_err(|_| AppError::invalid("audit event payload must be JSON"))?;
    if event.at <= 0 {
        return Err(AppError::invalid("audit event timestamp is invalid"));
    }
    Ok(())
}

fn validate_audit_id(label: &str, value: &str) -> Result<(), AppError> {
    if value.len() < 3
        || value.len() > 128
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(AppError::invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn validate_audit_interface(value: &str) -> Result<(), AppError> {
    if value.is_empty()
        || value.len() > 64
        || !value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        })
    {
        return Err(AppError::invalid("audit interface is invalid"));
    }
    Ok(())
}

fn validate_audit_version(label: &str, version: &str) -> Result<(), AppError> {
    if version.is_empty()
        || version.len() > 20
        || version.starts_with('.')
        || version.ends_with('.')
        || version.contains("..")
        || !version
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
        || !version.split('.').all(|part| part.parse::<u64>().is_ok())
    {
        return Err(AppError::invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn validate_audit_text(
    label: &str,
    value: &str,
    minimum: usize,
    maximum: usize,
) -> Result<(), AppError> {
    let length = value.chars().count();
    if length < minimum || length > maximum || value.chars().any(char::is_control) {
        return Err(AppError::invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn validate_audit_text_allow_newline(
    label: &str,
    value: &str,
    minimum: usize,
    maximum: usize,
) -> Result<(), AppError> {
    let length = value.chars().count();
    if length < minimum
        || length > maximum
        || value
            .chars()
            .any(|character| character != '\n' && character.is_control())
    {
        return Err(AppError::invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn audit_ipv4_in_network(
    address: std::net::Ipv4Addr,
    network: std::net::Ipv4Addr,
    prefix: u8,
) -> bool {
    if prefix > 32 {
        return false;
    }
    let shift = 32_u32.saturating_sub(u32::from(prefix));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    (u32::from(address) & mask) == (u32::from(network) & mask)
}

fn ble_run_from_row(row: &Row<'_>) -> rusqlite::Result<BleRunRecord> {
    Ok(BleRunRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        address: row.get(2)?,
        address_type: row.get(3)?,
        kind: row.get(4)?,
        mode: row.get(5)?,
        verdict: row.get(6)?,
        reason: row.get(7)?,
        evidence_json: row.get(8)?,
        adapter: row.get(9)?,
        bluez_version: row.get(10)?,
        model_id: row.get::<_, Option<i64>>(11)?.map(|value| value as u32),
        model_name: row.get(12)?,
        started_at: row.get(13)?,
        finished_at: row.get(14)?,
    })
}

fn validate_ble_address(address: &str) -> Result<(), AppError> {
    let parts: Vec<&str> = address.split(':').collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|part| part.len() != 2 || !part.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(AppError::invalid(
            "BLE address must be six colon-separated hex octets",
        ));
    }
    Ok(())
}

fn validate_ble_run(record: &BleRunRecord) -> Result<(), AppError> {
    validate_audit_id("BLE run id", &record.id)?;
    validate_ble_address(&record.address)?;
    validate_audit_text("BLE address type", &record.address_type, 1, 32)?;
    validate_audit_text("BLE run kind", &record.kind, 1, 32)?;
    validate_audit_text("BLE run mode", &record.mode, 1, 32)?;
    validate_audit_text("BLE run verdict", &record.verdict, 1, 32)?;
    if record.reason.chars().count() > MAX_BLE_REASON_CHARS
        || record.reason.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(AppError::invalid("BLE run reason is invalid or too long"));
    }
    if record.evidence_json.len() > MAX_BLE_EVIDENCE_BYTES {
        return Err(AppError::invalid("BLE run evidence is too large"));
    }
    let parsed: serde_json::Value = serde_json::from_str(&record.evidence_json)
        .map_err(|_| AppError::invalid("BLE run evidence must be valid JSON"))?;
    if !parsed.is_object() {
        return Err(AppError::invalid("BLE run evidence must be a JSON object"));
    }
    if let Some(adapter) = &record.adapter {
        validate_audit_text("BLE adapter", adapter, 1, 64)?;
    }
    if let Some(version) = &record.bluez_version {
        validate_audit_text("BlueZ version", version, 1, 64)?;
    }
    if let Some(model_name) = &record.model_name {
        validate_audit_text("BLE model name", model_name, 1, 120)?;
    }
    Ok(())
}

fn ble_hfp_from_row(row: &Row<'_>) -> rusqlite::Result<BleHfpRecordingRecord> {
    Ok(BleHfpRecordingRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        address: row.get(2)?,
        address_type: row.get(3)?,
        file_name: row.get(4)?,
        source_node: row.get(5)?,
        card: row.get(6)?,
        profile: row.get(7)?,
        codec: row.get(8)?,
        sample_rate: row.get(9)?,
        duration_ms: row.get(10)?,
        bytes: row.get(11)?,
        sha256: row.get(12)?,
        kept: row.get(13)?,
        deleted: row.get(14)?,
        encrypted: row.get(15)?,
        privacy_level: row.get(16)?,
        upload_status: row.get(17)?,
        upload_host: row.get(18)?,
        upload_at: row.get(19)?,
        started_at: row.get(20)?,
        finished_at: row.get(21)?,
    })
}

fn validate_ble_hfp_recording(record: &BleHfpRecordingRecord) -> Result<(), AppError> {
    validate_audit_id("BLE HFP recording id", &record.id)?;
    validate_ble_address(&record.address)?;
    validate_audit_text("BLE HFP address type", &record.address_type, 1, 32)?;
    validate_audit_text("BLE HFP source node", &record.source_node, 1, 160)?;
    validate_audit_text("BLE HFP card", &record.card, 1, 160)?;
    validate_audit_text("BLE HFP profile", &record.profile, 1, 120)?;
    validate_audit_text("BLE HFP codec", &record.codec, 1, 32)?;
    if let Some(name) = &record.file_name {
        validate_audit_text("BLE HFP file name", name, 1, MAX_BLE_HFP_FILE_NAME_CHARS)?;
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(AppError::invalid("BLE HFP file name must be a flat name"));
        }
    }
    if !(8_000..=48_000).contains(&record.sample_rate) {
        return Err(AppError::invalid("BLE HFP sample rate is out of range"));
    }
    if !(0..=60_000).contains(&record.duration_ms) || record.duration_ms <= 0 {
        return Err(AppError::invalid("BLE HFP duration is out of range"));
    }
    if !(44..=8 * 1024 * 1024).contains(&record.bytes) {
        return Err(AppError::invalid("BLE HFP recording size is out of range"));
    }
    if record.sha256.len() != 64
        || !record
            .sha256
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(AppError::invalid("BLE HFP sha256 must be 64 hex digits"));
    }
    if record.kept && record.deleted {
        return Err(AppError::invalid(
            "a deleted BLE HFP recording cannot be kept",
        ));
    }
    if record.kept != record.file_name.is_some() {
        return Err(AppError::invalid(
            "a kept BLE HFP recording must have a file and deleted rows must not",
        ));
    }
    if record.deleted && record.encrypted {
        return Err(AppError::invalid(
            "a deleted BLE HFP recording cannot claim encrypted storage",
        ));
    }
    if record.encrypted && record.file_name.is_some() {
        let Some(name) = &record.file_name else {
            return Err(AppError::invalid("encrypted recording needs a file"));
        };
        if !name.ends_with(".cruhfp") {
            return Err(AppError::invalid(
                "encrypted BLE HFP files must use the .cruhfp extension",
            ));
        }
    }
    if !["a", "b", "c"].contains(&record.privacy_level.as_str()) {
        return Err(AppError::invalid("BLE HFP privacy level is invalid"));
    }
    if !["none", "uploaded", "failed"].contains(&record.upload_status.as_str()) {
        return Err(AppError::invalid("BLE HFP upload status is invalid"));
    }
    if record.upload_status == "none"
        && (record.upload_host.is_some() || record.upload_at.is_some())
    {
        return Err(AppError::invalid(
            "BLE HFP upload metadata requires an upload status",
        ));
    }
    if let Some(host) = &record.upload_host {
        validate_audit_text("BLE HFP upload host", host, 1, 253)?;
    }
    if record.started_at < 0 || record.finished_at < record.started_at {
        return Err(AppError::invalid("BLE HFP timestamps are invalid"));
    }
    Ok(())
}

fn validate_geomac_pin(pin: &GeomacPinRecord) -> Result<(), AppError> {
    validate_audit_id("GeoMac pin id", &pin.id)?;
    validate_audit_text("GeoMac label", &pin.label, 1, MAX_GEOMAC_LABEL_CHARS)?;
    if !pin.latitude.is_finite() || !(-90.0..=90.0).contains(&pin.latitude) {
        return Err(AppError::invalid(
            "GeoMac latitude must be between -90 and 90",
        ));
    }
    if !pin.longitude.is_finite() || !(-180.0..=180.0).contains(&pin.longitude) {
        return Err(AppError::invalid(
            "GeoMac longitude must be between -180 and 180",
        ));
    }
    if ![
        "manual",
        "lookup",
        "scan",
        "scan_import",
        "cracked_handshake",
        "cracked_pixie",
        "import",
    ]
    .contains(&pin.source.as_str())
    {
        return Err(AppError::invalid("GeoMac pin source is invalid"));
    }
    if ![
        "manual",
        "lookup",
        "scan",
        "cracked_handshake",
        "cracked_pixie",
        "import",
    ]
    .contains(&pin.category.as_str())
    {
        return Err(AppError::invalid("GeoMac pin category is invalid"));
    }
    if let Some(bssid) = &pin.bssid {
        validate_ble_address(bssid)?;
    }
    if let Some(accuracy) = pin.accuracy_m
        && !(0..=100_000).contains(&accuracy)
    {
        return Err(AppError::invalid(
            "GeoMac accuracy must be 0 to 100000 metres",
        ));
    }
    if pin.notes.chars().count() > MAX_GEOMAC_NOTES_CHARS
        || pin.notes.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(AppError::invalid(
            "GeoMac notes are too long or contain control characters",
        ));
    }
    Ok(())
}

fn configure_database(connection: &Connection) -> Result<(), AppError> {
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;",
    )?;
    Ok(())
}

fn migrate(connection: &Connection) -> Result<(), AppError> {
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(AppError::new(
            "database schema is newer than this build understands",
        ));
    }
    connection.execute_batch(SCHEMA)?;
    ensure_column(connection, "jobs", "audit_id", "TEXT")?;
    ensure_column(connection, "jobs", "audit_stage", "TEXT")?;
    ensure_column(connection, "audits", "retest_of", "TEXT")?;
    connection.execute_batch(
        "CREATE INDEX IF NOT EXISTS jobs_audit_idx ON jobs(audit_id, started_at DESC);",
    )?;
    connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    seed_scratch(connection)?;
    Ok(())
}

fn ensure_column(
    connection: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), AppError> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    for name in rows {
        if name? == column {
            return Ok(());
        }
    }
    connection.execute_batch(&format!(
        "ALTER TABLE {table} ADD COLUMN {column} {definition}"
    ))?;
    Ok(())
}

fn seed_scratch(connection: &Connection) -> Result<(), AppError> {
    let transaction = connection.unchecked_transaction()?;
    let now = now_millis();
    transaction.execute(
        "INSERT OR IGNORE INTO projects (id, name, scope, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![SCRATCH_PROJECT_ID, SCRATCH_PROJECT_NAME, "", now, now],
    )?;
    write_document(
        &transaction,
        SearchKind::Project,
        SCRATCH_PROJECT_ID,
        Some(SCRATCH_PROJECT_ID),
        SCRATCH_PROJECT_NAME,
        "",
    )?;
    transaction.commit()?;
    Ok(())
}

const SECRET_FLAGS: &[&str] = &[
    "--password",
    "--pass",
    "--token",
    "--secret",
    "--api-key",
    "--apikey",
    "--script-args",
];

pub(crate) fn secret_arg_values(tool: &str, args: &[String]) -> Vec<String> {
    let mut secrets = Vec::new();
    let mut secret_next = false;
    for argument in args {
        if secret_next {
            if !argument.is_empty() {
                secrets.push(argument.clone());
            }
            secret_next = false;
            continue;
        }
        let lower = argument.to_ascii_lowercase();
        let hydra_secret = tool == "hydra" && lower == "-p";
        if hydra_secret || SECRET_FLAGS.iter().any(|flag| lower == *flag) {
            secret_next = true;
            continue;
        }
        for flag in SECRET_FLAGS {
            if let Some(value) = lower
                .strip_prefix(&format!("{flag}="))
                .and_then(|_| argument.split_once('=').map(|(_, value)| value))
                && !value.is_empty()
            {
                secrets.push(value.to_string());
            }
        }
    }
    secrets
}

pub(crate) fn redacted_args(tool: &str, args: &[String]) -> Vec<String> {
    let mut output = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for argument in args {
        if redact_next {
            output.push("[redacted]".to_string());
            redact_next = false;
            continue;
        }
        let lower = argument.to_ascii_lowercase();
        let hydra_secret = tool == "hydra" && matches!(lower.as_str(), "-p" | "-P");
        if hydra_secret || SECRET_FLAGS.iter().any(|flag| lower == *flag) {
            output.push(argument.clone());
            redact_next = true;
            continue;
        }
        if SECRET_FLAGS
            .iter()
            .any(|flag| lower.starts_with(&format!("{flag}=")))
        {
            output.push("[redacted]".to_string());
            continue;
        }
        output.push(argument.clone());
    }
    output
}

fn write_job_document(
    connection: &Connection,
    record: &JobRecord,
    project: &Project,
) -> rusqlite::Result<()> {
    let args = redacted_args(&record.tool, &record.args);
    let title = if args.is_empty() {
        record.tool.clone()
    } else {
        format!("{} {}", record.tool, args.join(" "))
    };
    let body = format!(
        "{} job {} project {} {}",
        record.status.as_str(),
        record.id,
        project.id,
        project.name
    );
    write_document(
        connection,
        SearchKind::Job,
        &record.id,
        Some(&record.project_id),
        &title,
        &body,
    )
}

fn write_audit_document(connection: &Connection, record: &AuditRecord) -> rusqlite::Result<()> {
    let title = format!("Home audit {}", record.subnet);
    let body = format!(
        "audit {} project {} interface {} subnet {} gateway {} level {} status {} retest {}",
        record.id,
        record.project_id,
        record.interface,
        record.subnet,
        record.gateway.as_deref().unwrap_or("none"),
        record.level.as_str(),
        record.status.as_str(),
        record.retest_of.as_deref().unwrap_or("none")
    );
    write_document(
        connection,
        SearchKind::Audit,
        &record.id,
        Some(&record.project_id),
        &title,
        &body,
    )
}

fn audit_project_id(connection: &Connection, audit_id: &str) -> rusqlite::Result<Option<String>> {
    connection
        .query_row(
            "SELECT project_id FROM audits WHERE id = ?1",
            [audit_id],
            |row| row.get(0),
        )
        .optional()
}

fn write_device_document(connection: &Connection, device: &AuditDevice) -> rusqlite::Result<()> {
    let project_id = audit_project_id(connection, &device.audit_id)?;
    let title = match &device.hostname {
        Some(hostname) => format!("Device {} {}", device.ip, hostname),
        None => format!("Device {}", device.ip),
    };
    let body = format!(
        "device {} class {} vendor {} model {} identity {} gateway {} critical {} spare {} intrusive {} fragile {} included {}",
        device.ip,
        device.device_class,
        device.vendor.as_deref().unwrap_or("unknown"),
        device.model.as_deref().unwrap_or("unknown"),
        device.identity_confidence.as_str(),
        device.is_gateway,
        device.critical,
        device.spare,
        device.intrusive,
        device.fragile,
        device.included
    );
    write_document(
        connection,
        SearchKind::Device,
        &device.id,
        project_id.as_deref(),
        &title,
        &body,
    )
}

fn write_finding_document(connection: &Connection, finding: &AuditFinding) -> rusqlite::Result<()> {
    let project_id = audit_project_id(connection, &finding.audit_id)?;
    let title = format!("{} {}", finding.severity, finding.title);
    let body = format!(
        "finding {} {} category {} confidence {} status {} exposure {} kev {} remediation {} evidence {}",
        finding.cve.as_deref().unwrap_or("configuration"),
        finding.entry_id.as_deref().unwrap_or("hygiene"),
        finding.category,
        finding.confidence.as_str(),
        finding.status,
        finding.exposure,
        finding.kev,
        finding.remediation,
        finding.evidence
    );
    write_document(
        connection,
        SearchKind::Finding,
        &finding.id,
        project_id.as_deref(),
        &title,
        &body,
    )
}

fn delete_document(
    connection: &Connection,
    kind: SearchKind,
    ref_id: &str,
) -> rusqlite::Result<()> {
    connection.execute(
        "DELETE FROM search_fts WHERE kind = ?1 AND ref_id = ?2",
        params![kind.as_str(), ref_id],
    )?;
    Ok(())
}

fn write_document(
    connection: &Connection,
    kind: SearchKind,
    ref_id: &str,
    project_id: Option<&str>,
    title: &str,
    body: &str,
) -> rusqlite::Result<()> {
    connection.execute(
        "DELETE FROM search_fts WHERE kind = ?1 AND ref_id = ?2",
        params![kind.as_str(), ref_id],
    )?;
    connection.execute(
        "INSERT INTO search_fts (kind, ref_id, project_id, title, body) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            kind.as_str(),
            ref_id,
            project_id,
            truncate_chars(title, MAX_INDEX_TITLE_CHARS),
            truncate_chars(body, MAX_INDEX_BODY_CHARS)
        ],
    )?;
    Ok(())
}

fn msf_module_from_row(row: &Row<'_>) -> rusqlite::Result<MsfModuleRecord> {
    Ok(MsfModuleRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: row.get(2)?,
        relative_path: row.get(3)?,
        path: row.get(4)?,
        sha256: row.get(5)?,
        source_path: row.get(6)?,
        installed_at: row.get(7)?,
    })
}

fn msf_payload_from_row(row: &Row<'_>) -> rusqlite::Result<MsfPayloadRecord> {
    let size_bytes: Option<i64> = row.get(9)?;
    let size_bytes = match size_bytes {
        Some(value) if value >= 0 => Some(value as u64),
        Some(_) => {
            return Err(rusqlite::Error::InvalidColumnType(
                9,
                "size_bytes".to_string(),
                Type::Integer,
            ));
        }
        None => None,
    };
    Ok(MsfPayloadRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        job_id: row.get(2)?,
        payload: row.get(3)?,
        format: row.get(4)?,
        lhost: row.get(5)?,
        lport: row.get(6)?,
        path: row.get(7)?,
        sha256: row.get(8)?,
        size_bytes,
        status: row.get(10)?,
        created_at: row.get(11)?,
        verified_at: row.get(12)?,
    })
}

fn msf_lab_session_from_row(row: &Row<'_>) -> rusqlite::Result<MsfLabSessionRecord> {
    Ok(MsfLabSessionRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        exercise_id: row.get(2)?,
        run_id: row.get(3)?,
        target_host: row.get(4)?,
        target_port: row.get(5)?,
        status: row.get(6)?,
        transcript: row.get(7)?,
        code_json: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        reset_at: row.get(11)?,
    })
}

fn lab_session_from_row(row: &Row<'_>) -> rusqlite::Result<LabSessionRecord> {
    Ok(LabSessionRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        lab_id: row.get(2)?,
        variant: row.get(3)?,
        run_id: row.get(4)?,
        status: row.get(5)?,
        result: row.get(6)?,
        network_name: row.get(7)?,
        container_name: row.get(8)?,
        nft_table: row.get(9)?,
        image_ref: row.get(10)?,
        subnet: row.get(11)?,
        target_ip: row.get(12)?,
        target_host: row.get(13)?,
        target_port: row.get(14)?,
        limits_json: row.get(15)?,
        transcript: row.get(16)?,
        progress_json: row.get(17)?,
        result_detail: row.get(18)?,
        created_at: row.get(19)?,
        updated_at: row.get(20)?,
        reset_at: row.get(21)?,
        replayed_from: row.get(22)?,
    })
}

fn project_from_row(row: &Row<'_>) -> rusqlite::Result<Project> {
    Ok(Project {
        id: row.get(0)?,
        name: row.get(1)?,
        scope: row.get(2)?,
        created_at: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

fn job_from_row(row: &Row<'_>) -> rusqlite::Result<JobRecord> {
    let args_json: String = row.get(3)?;
    let args: Vec<String> = serde_json::from_str(&args_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, Type::Text, Box::new(error))
    })?;
    Ok(JobRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        tool: row.get(2)?,
        args,
        cwd: row.get(4)?,
        status: row.get(5)?,
        exit_code: row.get(6)?,
        started_at: row.get(7)?,
        finished_at: row.get(8)?,
        output_path: row.get(9)?,
        audit_id: row.get(10)?,
        audit_stage: row.get(11)?,
    })
}

fn cve_run_from_row(row: &Row<'_>) -> rusqlite::Result<CveRunRecord> {
    let evidence_json: String = row.get(9)?;
    let evidence: CveEvidence = serde_json::from_str(&evidence_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(9, Type::Text, Box::new(error))
    })?;
    let mode: String = row.get(4)?;
    let variant_mode: String = row.get(5)?;
    Ok(CveRunRecord {
        id: row.get(0)?,
        entry_id: row.get(1)?,
        variant_id: row.get(2)?,
        target: row.get(3)?,
        mode: crate::settings::SafetyMode::parse(&mode)
            .ok_or_else(|| rusqlite::Error::InvalidColumnType(4, mode, Type::Text))?,
        variant_mode: crate::settings::SafetyMode::parse(&variant_mode)
            .ok_or_else(|| rusqlite::Error::InvalidColumnType(5, variant_mode, Type::Text))?,
        status: row.get(6)?,
        confidence: row.get(7)?,
        reason: row.get(8)?,
        evidence,
        started_at: row.get(10)?,
        finished_at: row.get(11)?,
        project_id: row.get(12)?,
    })
}

fn validate_cve_run(run: &CveRunRecord) -> Result<(), AppError> {
    for (label, value) in [
        ("id", run.id.as_str()),
        ("entry id", run.entry_id.as_str()),
        ("variant id", run.variant_id.as_str()),
        ("target", run.target.as_str()),
        ("project id", run.project_id.as_str()),
    ] {
        if value.is_empty() || value.chars().count() > 128 || value.chars().any(char::is_control) {
            return Err(AppError::invalid(format!("CVE run {label} is invalid")));
        }
    }
    if run.reason.chars().count() > MAX_CVE_REASON_CHARS || run.reason.chars().any(char::is_control)
    {
        return Err(AppError::invalid("CVE run reason is invalid"));
    }
    if run.started_at <= 0 || run.finished_at < run.started_at {
        return Err(AppError::invalid("CVE run timestamps are invalid"));
    }
    if run
        .evidence
        .content_type
        .as_deref()
        .is_some_and(|value| value.chars().count() > 128 || value.chars().any(char::is_control))
    {
        return Err(AppError::invalid("CVE evidence content type is invalid"));
    }
    if run
        .evidence
        .body_sha256
        .as_deref()
        .is_some_and(|value| value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(AppError::invalid("CVE evidence body hash is invalid"));
    }
    Ok(())
}

fn project_by_id(connection: &Connection, project_id: &str) -> rusqlite::Result<Option<Project>> {
    connection
        .query_row(
            "SELECT id, name, scope, created_at, updated_at FROM projects WHERE id = ?1",
            [project_id],
            project_from_row,
        )
        .optional()
}

fn ensure_project(connection: &Connection, project_id: &str) -> Result<Project, AppError> {
    project_by_id(connection, project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))
}

fn job_by_id(connection: &Connection, job_id: &str) -> rusqlite::Result<Option<JobRecord>> {
    connection
        .query_row(
            "SELECT id, project_id, tool, args_json, cwd, status, exit_code, started_at, \
             finished_at, output_path, audit_id, audit_stage FROM jobs WHERE id = ?1",
            [job_id],
            job_from_row,
        )
        .optional()
}

fn ensure_job(connection: &Connection, job_id: &str) -> Result<JobRecord, AppError> {
    job_by_id(connection, job_id)?.ok_or_else(|| AppError::new(format!("unknown job: {job_id}")))
}

fn validate_project_name(name: &str) -> Result<String, AppError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_PROJECT_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(AppError::invalid(format!(
            "project name must be 1 to {MAX_PROJECT_NAME_CHARS} printable characters"
        )));
    }
    Ok(name.to_string())
}

fn validate_project_scope(scope: &str) -> Result<String, AppError> {
    let scope = scope.trim();
    if scope.chars().count() > MAX_PROJECT_SCOPE_CHARS {
        return Err(AppError::invalid(format!(
            "project scope must be at most {MAX_PROJECT_SCOPE_CHARS} characters"
        )));
    }
    Ok(scope.to_string())
}

fn clamp_limit(limit: usize) -> usize {
    limit.clamp(1, MAX_LIMIT)
}

fn fts_query(query: &str) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    for term in query.split(|character: char| !character.is_alphanumeric()) {
        if term.is_empty() {
            continue;
        }
        let term: String = term.chars().take(MAX_TERM_CHARS).collect();
        let quoted = format!("\"{term}\"");
        if terms.contains(&quoted) {
            continue;
        }
        terms.push(quoted);
        if terms.len() >= MAX_QUERY_TERMS {
            break;
        }
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" AND "))
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

fn safe_file_stem(value: &str) -> String {
    let mut stem: String = value
        .chars()
        .take(96)
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if stem.is_empty() {
        stem.push_str("job");
    }
    stem
}

fn new_project_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let millis = now_millis();
    format!("p-{millis:x}-{}-{counter:x}", std::process::id())
}

pub(crate) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

fn open_database_file(path: &Path) -> Result<Connection, AppError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    create_private_dir(&parent)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(AppError::new(format!(
                "database path is not a regular file: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) => return Err(error.into()),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(Connection::open(path)?)
}

pub(crate) fn set_private_file_permissions(path: &Path) -> Result<(), AppError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub(crate) fn create_private_dir(path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(AppError::new(format!(
            "directory path is a symlink: {}",
            path.display()
        ))),
        Ok(metadata) if metadata.is_dir() => {
            let effective = nix::unistd::geteuid().as_raw();
            if metadata.uid() != effective {
                return Err(AppError::new(format!(
                    "directory is not owned by the current user: {}",
                    path.display()
                )));
            }
            let mode = metadata.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(AppError::new(format!(
                    "directory is writable by group or others: {}",
                    path.display()
                )));
            }
            if mode & 0o077 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Ok(_) => Err(AppError::new(format!(
            "not a directory: {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn data_home() -> Result<PathBuf, AppError> {
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME");
    let home = std::env::var_os("HOME");
    resolve_data_home(xdg_data_home.as_deref(), home.as_deref())
}

fn state_home() -> Result<PathBuf, AppError> {
    let xdg_state_home = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    resolve_state_home(xdg_state_home.as_deref(), home.as_deref())
}

fn resolve_data_home(
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    resolve_xdg_home(xdg_data_home, home, ".local/share")
}

fn resolve_state_home(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    resolve_xdg_home(xdg_state_home, home, ".local/state")
}

fn resolve_xdg_home(
    xdg_home: Option<&OsStr>,
    home: Option<&OsStr>,
    fallback: &str,
) -> Result<PathBuf, AppError> {
    if let Some(xdg_home) = xdg_home {
        let candidate = Path::new(xdg_home);
        if candidate.is_absolute() {
            return Ok(candidate.to_path_buf());
        }
    }
    let home = home.ok_or_else(|| {
        AppError::new("HOME is not set and the XDG directory is not an absolute path")
    })?;
    let home = Path::new(home);
    if !home.is_absolute() {
        return Err(AppError::new("HOME must be an absolute path"));
    }
    Ok(home.join(fallback))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_directories_prefer_absolute_values_and_fall_back_to_home() {
        assert_eq!(
            resolve_data_home(Some(OsStr::new("/custom/data")), None).expect("xdg data"),
            PathBuf::from("/custom/data")
        );
        assert_eq!(
            resolve_data_home(
                Some(OsStr::new("relative")),
                Some(OsStr::new("/home/tester"))
            )
            .expect("home data"),
            PathBuf::from("/home/tester/.local/share")
        );
        assert!(resolve_data_home(Some(OsStr::new("relative")), None).is_err());
        assert_eq!(
            resolve_state_home(Some(OsStr::new("/custom/state")), None).expect("xdg state"),
            PathBuf::from("/custom/state")
        );
        assert_eq!(
            resolve_state_home(
                Some(OsStr::new("relative")),
                Some(OsStr::new("/home/tester"))
            )
            .expect("home state"),
            PathBuf::from("/home/tester/.local/state")
        );
        assert!(resolve_state_home(None, None).is_err());
    }

    #[test]
    fn fts_query_quotes_terms_and_drops_punctuation() {
        assert_eq!(fts_query(""), None);
        assert_eq!(fts_query("   !!! ???   "), None);
        assert_eq!(
            fts_query("nmap -sT \"127.0.0.1\""),
            Some("\"nmap\" AND \"sT\" AND \"127\" AND \"0\" AND \"1\"".to_string())
        );
        assert_eq!(fts_query("nmap nmap"), Some("\"nmap\"".to_string()));
        assert_eq!(
            fts_query("OR NEAR *"),
            Some("\"OR\" AND \"NEAR\"".to_string())
        );
    }

    #[test]
    fn job_status_serde_and_storage_values_agree() {
        for (status, raw) in [
            (JobStatus::Running, "\"running\""),
            (JobStatus::Exited, "\"exited\""),
            (JobStatus::Cancelled, "\"cancelled\""),
            (JobStatus::Failed, "\"failed\""),
        ] {
            assert_eq!(serde_json::to_string(&status).expect("serialize"), raw);
            assert_eq!(
                serde_json::from_str::<JobStatus>(raw).expect("parse"),
                status
            );
            assert_eq!(JobStatus::parse(status.as_str()), Some(status));
        }
        assert!(serde_json::from_str::<JobStatus>("\"paused\"").is_err());
    }

    #[test]
    fn frontend_structs_serialize_with_camel_case_keys() {
        let project = Project {
            id: "scratch".to_string(),
            name: "Scratch".to_string(),
            scope: String::new(),
            created_at: 1,
            updated_at: 2,
        };
        let value = serde_json::to_value(&project).expect("project json");
        assert!(value.get("createdAt").is_some());
        assert!(value.get("created_at").is_none());

        let job = JobRecord {
            id: "job-1".to_string(),
            project_id: "scratch".to_string(),
            tool: "nmap".to_string(),
            args: vec!["127.0.0.1".to_string()],
            cwd: None,
            status: JobStatus::Running,
            exit_code: None,
            started_at: 1,
            finished_at: None,
            output_path: None,
            audit_id: None,
            audit_stage: None,
        };
        let value = serde_json::to_value(&job).expect("job json");
        for key in [
            "projectId",
            "exitCode",
            "startedAt",
            "finishedAt",
            "outputPath",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }

        let hit = SearchHit {
            kind: SearchKind::Job,
            id: "job-1".to_string(),
            title: "nmap".to_string(),
            snippet: "[nmap]".to_string(),
            project_id: Some("scratch".to_string()),
            audit_id: None,
        };
        let value = serde_json::to_value(&hit).expect("hit json");
        assert_eq!(
            value.get("projectId").and_then(|value| value.as_str()),
            Some("scratch")
        );
        assert_eq!(
            value.get("kind").and_then(|value| value.as_str()),
            Some("job")
        );
    }

    #[test]
    fn schema_migration_is_idempotent() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("open store");
        assert_eq!(store.list_projects().expect("projects").len(), 1);
        assert_eq!(store.count_indexed().expect("indexed"), 1);
        drop(store);

        let reopened = Store::open(&path).expect("reopen store");
        assert_eq!(reopened.list_projects().expect("projects").len(), 1);
        assert_eq!(reopened.count_indexed().expect("indexed"), 1);
    }

    #[test]
    fn schema_v3_database_migrates_to_current_without_losing_rows() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        {
            let connection = Connection::open(&path).expect("open v3");
            connection
                .execute_batch(
                    "CREATE TABLE jobs (
                        id TEXT PRIMARY KEY,
                        project_id TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        args_json TEXT NOT NULL,
                        cwd TEXT,
                        status TEXT NOT NULL,
                        exit_code INTEGER,
                        started_at INTEGER NOT NULL,
                        finished_at INTEGER,
                        output_path TEXT
                    );
                    CREATE TABLE audits (
                        id TEXT PRIMARY KEY,
                        project_id TEXT NOT NULL,
                        interface TEXT NOT NULL,
                        subnet TEXT NOT NULL,
                        gateway TEXT,
                        level TEXT NOT NULL,
                        global_mode_start TEXT NOT NULL,
                        global_mode_end TEXT,
                        status TEXT NOT NULL,
                        abort_reason TEXT,
                        attestation_at INTEGER NOT NULL,
                        pack_version TEXT NOT NULL,
                        app_version TEXT NOT NULL,
                        started_at INTEGER NOT NULL,
                        finished_at INTEGER
                    );
                    INSERT INTO jobs (id, project_id, tool, args_json, cwd, status, exit_code, started_at, finished_at, output_path)
                    VALUES ('job-old', 'scratch', 'nmap', '[\"-sn\"]', NULL, 'exited', 0, 10, 20, NULL);
                    INSERT INTO audits (id, project_id, interface, subnet, gateway, level, global_mode_start, status, attestation_at, pack_version, app_version, started_at)
                    VALUES ('audit-old', 'scratch', 'test0', '192.168.1.0/24', '192.168.1.1', 'safe', 'safe', 'review', 10, '2026.12.1', '0.1.0', 10);
                    PRAGMA user_version = 3;",
                )
                .expect("seed v3 schema");
        }
        let store = Store::open(&path).expect("migrate v3 to current");
        let jobs = store.list_jobs(Some("scratch"), 20).expect("jobs");
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, "job-old");
        assert_eq!(jobs[0].audit_id, None);
        assert_eq!(jobs[0].audit_stage, None);
        let old_audit = store
            .get_audit("audit-old")
            .expect("load migrated audit")
            .expect("old audit preserved");
        assert_eq!(old_audit.retest_of, None);
        store
            .with_connection(|connection| {
                let version: i64 =
                    connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                assert_eq!(version, SCHEMA_VERSION);
                let index_count: i64 = connection.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'jobs_audit_idx'",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(index_count, 1);
                Ok(())
            })
            .expect("migration checks");
        let mut new_job = JobRecord::with_id(
            "job-new",
            "scratch",
            "crucible-audit",
            vec!["scan".to_string()],
            None,
        )
        .in_audit("audit-old", "scan");
        new_job.status = JobStatus::Exited;
        new_job.exit_code = Some(0);
        new_job.finished_at = Some(new_job.started_at + 1);
        store.insert_job(&new_job).expect("insert migrated job");
    }

    #[test]
    fn schema_v4_adds_retest_and_audit_job_columns() {
        let store = Store::open_in_memory().expect("store");
        store
            .with_connection(|connection| {
                let version: i64 =
                    connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                assert_eq!(version, SCHEMA_VERSION);
                let columns = |table: &str| -> Result<Vec<String>, AppError> {
                    let mut statement =
                        connection.prepare(&format!("PRAGMA table_info({table})"))?;
                    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
                    let mut names = Vec::new();
                    for name in rows {
                        names.push(name?);
                    }
                    Ok(names)
                };
                assert!(columns("jobs")?.contains(&"audit_id".to_string()));
                assert!(columns("jobs")?.contains(&"audit_stage".to_string()));
                assert!(columns("audits")?.contains(&"retest_of".to_string()));
                Ok(())
            })
            .expect("schema columns");
    }

    #[test]
    fn schema_v4_database_migrates_to_current_and_adds_wifi_tables() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        {
            let connection = Connection::open(&path).expect("open v4");
            connection
                .execute_batch(
                    "CREATE TABLE projects (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        scope TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    );
                    CREATE TABLE jobs (
                        id TEXT PRIMARY KEY,
                        project_id TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        args_json TEXT NOT NULL,
                        cwd TEXT,
                        status TEXT NOT NULL,
                        exit_code INTEGER,
                        started_at INTEGER NOT NULL,
                        finished_at INTEGER,
                        output_path TEXT,
                        audit_id TEXT,
                        audit_stage TEXT
                    );
                    CREATE TABLE audits (
                        id TEXT PRIMARY KEY,
                        project_id TEXT NOT NULL,
                        interface TEXT NOT NULL,
                        subnet TEXT NOT NULL,
                        gateway TEXT,
                        level TEXT NOT NULL,
                        global_mode_start TEXT NOT NULL,
                        global_mode_end TEXT,
                        status TEXT NOT NULL,
                        abort_reason TEXT,
                        attestation_at INTEGER NOT NULL,
                        pack_version TEXT NOT NULL,
                        app_version TEXT NOT NULL,
                        started_at INTEGER NOT NULL,
                        finished_at INTEGER,
                        retest_of TEXT
                    );
                    INSERT INTO projects (id, name, scope, created_at, updated_at)
                    VALUES ('scratch', 'Scratch', '', 1, 1);
                    INSERT INTO jobs (id, project_id, tool, args_json, cwd, status, exit_code, started_at, finished_at, output_path, audit_id, audit_stage)
                    VALUES ('job-v4', 'scratch', 'nmap', '[\"-sn\"]', NULL, 'exited', 0, 10, 20, NULL, NULL, NULL);
                    INSERT INTO audits (id, project_id, interface, subnet, gateway, level, global_mode_start, status, attestation_at, pack_version, app_version, started_at, retest_of)
                    VALUES ('audit-v4', 'scratch', 'lan0', '192.168.1.0/24', '192.168.1.1', 'safe', 'safe', 'completed', 10, '2026.12.1', '0.1.0', 10, NULL);
                    PRAGMA user_version = 4;",
                )
                .expect("seed v4 schema");
        }
        let store = Store::open(&path).expect("migrate v4 to v5");
        assert_eq!(store.list_jobs(Some("scratch"), 20).expect("jobs").len(), 1);
        assert!(store.get_audit("audit-v4").expect("audit").is_some());
        store
            .with_connection(|connection| {
                let version: i64 =
                    connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                assert_eq!(version, SCHEMA_VERSION);
                for table in ["wifi_handshakes", "wordlists", "crack_runs", "arsenal_runs"] {
                    let count: i64 = connection.query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                        [table],
                        |row| row.get(0),
                    )?;
                    assert_eq!(count, 1, "missing table {table}");
                }
                Ok(())
            })
            .expect("schema v5 tables");
    }

    #[test]
    fn schema_v5_database_migrates_to_v6_without_losing_wifi_rows() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("create schema");
        drop(store);
        {
            let connection = Connection::open(&path).expect("open v5");
            connection
                .execute_batch(
                    "DROP TABLE arsenal_runs;
                     INSERT INTO wifi_handshakes (id, project_id, name, bssid, ssid, channel, kind,
                        hash_type, source, path, sha256, size_bytes, status, verify_detail, cracked,
                        passphrase, crack_status, crack_tool, crack_message, created_at, updated_at, cracked_at)
                     VALUES ('hs-v5', 'scratch', 'Lab handshake', '02:00:00:00:00:01', 'Lab', 6, 'pcap',
                        'wpa-handshake', 'import', '/tmp/hs-v5.cap', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                        512, 'verified', '1 handshake', 0, NULL, 'idle', NULL, NULL, 100, 100, NULL);
                     INSERT INTO wordlists (id, name, path, source, sha256, size_bytes, line_count, created_at)
                     VALUES ('wl-v5', 'Lab list', '/tmp/wl-v5.txt', 'import', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 32, 3, 100);
                     PRAGMA user_version = 5;",
                )
                .expect("seed v5 wifi rows");
        }
        let store = Store::open(&path).expect("migrate v5 to v6");
        let handshakes = store.list_handshakes(Some("scratch")).expect("handshakes");
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].id, "hs-v5");
        let wordlists = store.list_wordlists().expect("wordlists");
        assert_eq!(wordlists.len(), 1);
        assert_eq!(wordlists[0].id, "wl-v5");
        let run = ArsenalRunRecord {
            id: "arsenal-v6".to_string(),
            project_id: "scratch".to_string(),
            template_id: "tcp-port-check".to_string(),
            name: "TCP port check".to_string(),
            mode: SafetyMode::Safe,
            tool: "nmap".to_string(),
            args: vec![
                "-sT".to_string(),
                "-p".to_string(),
                "80".to_string(),
                "127.0.0.1".to_string(),
            ],
            job_id: "job-v6".to_string(),
            started_at: 100,
        };
        store
            .insert_arsenal_run(&run)
            .expect("insert run after migration");
        assert_eq!(
            store.list_arsenal_runs(Some("scratch"), 20).expect("runs"),
            vec![run]
        );
        store
            .with_connection(|connection| {
                let version: i64 =
                    connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                assert_eq!(version, SCHEMA_VERSION);
                Ok(())
            })
            .expect("version");
    }

    #[test]
    fn schema_v6_database_migrates_to_v7_without_losing_rows() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("create schema");
        drop(store);
        {
            let connection = Connection::open(&path).expect("open v6");
            connection
                .execute_batch(
                    "DROP TABLE msf_modules;
                     DROP TABLE msf_payloads;
                     DROP TABLE msf_lab_sessions;
                     INSERT INTO arsenal_runs (id, project_id, template_id, name, mode, tool,
                        args_json, job_id, started_at)
                     VALUES ('arsenal-v6', 'scratch', 'tcp-port-check', 'TCP port check', 'safe',
                        'nmap', '[\"-sT\",\"127.0.0.1\"]', 'job-v6', 100);
                     INSERT INTO wifi_handshakes (id, project_id, name, bssid, ssid, channel, kind,
                        hash_type, source, path, sha256, size_bytes, status, verify_detail, cracked,
                        passphrase, crack_status, crack_tool, crack_message, created_at, updated_at, cracked_at)
                     VALUES ('hs-v6', 'scratch', 'Lab handshake', '02:00:00:00:00:01', 'Lab', 6, 'pcap',
                        'wpa-handshake', 'import', '/tmp/hs-v6.cap', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                        512, 'verified', '1 handshake', 0, NULL, 'idle', NULL, NULL, 100, 100, NULL);
                     PRAGMA user_version = 6;",
                )
                .expect("seed v6 rows");
        }
        let store = Store::open(&path).expect("migrate v6 to v7");
        assert_eq!(
            store
                .list_arsenal_runs(Some("scratch"), 20)
                .expect("runs")
                .len(),
            1
        );
        assert_eq!(
            store.list_handshakes(Some("scratch")).expect("handshakes")[0].id,
            "hs-v6"
        );
        let module = MsfModuleRecord {
            id: "msf-mod-v7".to_string(),
            name: "custom.rb".to_string(),
            kind: "exploits".to_string(),
            relative_path: "exploits/custom/custom.rb".to_string(),
            path: "/tmp/private/msf/modules/exploits/custom/custom.rb".to_string(),
            sha256: "c".repeat(64),
            source_path: "/tmp/source/custom.rb".to_string(),
            installed_at: 200,
        };
        store.insert_msf_module(&module).expect("insert module");
        assert_eq!(store.list_msf_modules(20).expect("modules"), vec![module]);
        let payload = MsfPayloadRecord {
            id: "msf-payload-v7".to_string(),
            project_id: "scratch".to_string(),
            job_id: "job-payload-v7".to_string(),
            payload: "linux/x64/meterpreter/reverse_tcp".to_string(),
            format: "elf".to_string(),
            lhost: Some("127.0.0.1".to_string()),
            lport: 4444,
            path: "/tmp/private/payloads/payload.elf".to_string(),
            sha256: None,
            size_bytes: None,
            status: "running".to_string(),
            created_at: 200,
            verified_at: None,
        };
        store.insert_msf_payload(&payload).expect("insert payload");
        assert_eq!(
            store
                .list_msf_payloads(Some("scratch"), 20)
                .expect("payloads"),
            vec![payload.clone()]
        );
        let mut verified = payload;
        verified.sha256 = Some("d".repeat(64));
        verified.size_bytes = Some(128);
        verified.status = "verified".to_string();
        verified.verified_at = Some(300);
        store.update_msf_payload(&verified).expect("update payload");
        assert_eq!(
            store
                .get_msf_payload("msf-payload-v7")
                .expect("get payload"),
            Some(verified)
        );
        let lab = MsfLabSessionRecord {
            id: "msf-lab-v7".to_string(),
            project_id: "scratch".to_string(),
            exercise_id: "http-version-scan".to_string(),
            run_id: "msf-run-v7".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 45678,
            status: "active".to_string(),
            transcript: "msf6 > sessions -l\n".to_string(),
            code_json: "[]".to_string(),
            created_at: 200,
            updated_at: 200,
            reset_at: None,
        };
        store
            .insert_msf_lab_session(&lab)
            .expect("insert lab session");
        let mut saved = lab.clone();
        saved.transcript = "msf6 > sessions -l\nsaved\n".to_string();
        store
            .update_msf_lab_session(&saved)
            .expect("update lab session");
        assert_eq!(
            store.get_msf_lab_session("msf-lab-v7").expect("get lab"),
            Some(saved.clone())
        );
        assert_eq!(
            store
                .list_msf_lab_sessions(Some("scratch"), 20)
                .expect("list lab"),
            vec![saved]
        );
        let mut bad = lab;
        bad.id = "msf-lab-bad".to_string();
        bad.transcript = "bad\0value".to_string();
        assert!(store.insert_msf_lab_session(&bad).is_err());
        bad.id = "msf-lab-bad-2".to_string();
        bad.transcript = String::new();
        bad.code_json = "not-json".to_string();
        assert!(store.insert_msf_lab_session(&bad).is_err());
        bad.code_json = "[]".to_string();
        bad.target_port = 0;
        assert!(store.insert_msf_lab_session(&bad).is_err());
    }

    fn sample_handshake(project_id: &str) -> HandshakeRecord {
        HandshakeRecord {
            id: "hs-test-1".to_string(),
            project_id: project_id.to_string(),
            name: "Lab handshake".to_string(),
            bssid: Some("02:00:00:00:00:01".to_string()),
            ssid: Some("Lab".to_string()),
            channel: Some(6),
            kind: "pcap".to_string(),
            hash_type: "wpa-handshake".to_string(),
            source: "import".to_string(),
            path: "/tmp/private/handshakes/hs-test-1.cap".to_string(),
            sha256: "a".repeat(64),
            size_bytes: 512,
            status: "verified".to_string(),
            verify_detail: "1 handshake".to_string(),
            cracked: false,
            passphrase: None,
            crack_status: "idle".to_string(),
            crack_tool: None,
            crack_message: None,
            created_at: 100,
            updated_at: 100,
            cracked_at: None,
        }
    }

    #[test]
    fn wordlists_and_handshakes_round_trip_with_validation() {
        let store = Store::open_in_memory().expect("store");
        let mut handshake = sample_handshake("scratch");
        store
            .insert_handshake(&handshake)
            .expect("insert handshake");
        assert_eq!(
            store.list_handshakes(Some("scratch")).expect("list").len(),
            1
        );
        assert_eq!(
            store
                .list_handshakes(Some("missing"))
                .expect("filtered")
                .len(),
            0
        );

        handshake.cracked = true;
        handshake.passphrase = Some("correcthorse".to_string());
        handshake.crack_status = "found".to_string();
        handshake.crack_tool = Some("aircrack-ng".to_string());
        handshake.crack_message = Some("key recovered".to_string());
        handshake.cracked_at = Some(200);
        handshake.updated_at = 200;
        store
            .update_handshake(&handshake)
            .expect("update handshake");
        let loaded = store
            .get_handshake("hs-test-1")
            .expect("get")
            .expect("present");
        assert!(loaded.cracked);
        assert_eq!(loaded.passphrase.as_deref(), Some("correcthorse"));

        let mut bad = sample_handshake("scratch");
        bad.id = "hs-bad".to_string();
        bad.passphrase = Some("short".to_string());
        bad.cracked = true;
        assert!(store.insert_handshake(&bad).is_err());
        bad.passphrase = None;
        bad.sha256 = "not-a-hash".to_string();
        assert!(store.insert_handshake(&bad).is_err());
        bad.sha256 = "a".repeat(64);
        bad.project_id = "missing".to_string();
        assert!(store.insert_handshake(&bad).is_err());

        let wordlist = WordlistRecord {
            id: "wl-test-1".to_string(),
            name: "Lab words".to_string(),
            path: "/tmp/private/wordlists/wl-test-1.txt".to_string(),
            source: "import".to_string(),
            sha256: "b".repeat(64),
            size_bytes: 32,
            line_count: 4,
            created_at: 100,
        };
        store.insert_wordlist(&wordlist).expect("insert wordlist");
        assert_eq!(store.list_wordlists().expect("wordlists").len(), 1);
        assert_eq!(
            store
                .get_wordlist("wl-test-1")
                .expect("get")
                .expect("present")
                .line_count,
            4
        );

        let run = CrackRunRecord {
            id: "crack-1".to_string(),
            handshake_id: "hs-test-1".to_string(),
            wordlist_id: Some("wl-test-1".to_string()),
            tool: "aircrack-ng".to_string(),
            hash_type: "wpa-handshake".to_string(),
            status: "found".to_string(),
            message: "key recovered".to_string(),
            started_at: 300,
            finished_at: 400,
        };
        store.insert_crack_run(&run).expect("insert crack run");
        assert_eq!(store.list_crack_runs("hs-test-1").expect("runs").len(), 1);
        assert!(
            store
                .delete_handshake("hs-test-1")
                .expect("delete")
                .is_some()
        );
        assert!(
            store
                .list_crack_runs("hs-test-1")
                .expect("cascade")
                .is_empty()
        );
        assert!(
            store
                .delete_wordlist("wl-test-1")
                .expect("delete wordlist")
                .is_some()
        );
    }

    #[test]
    fn reindex_tools_replaces_the_tool_documents() {
        let store = Store::open_in_memory().expect("store");
        let installed = ToolReport {
            id: "nmap".to_string(),
            binary: "/usr/bin/nmap".to_string(),
            installed: true,
            version: Some("7.95".to_string()),
            required: true,
        };
        assert_eq!(store.reindex_tools(&[installed]).expect("reindex"), 1);
        let hits = store.search("nmap", None, 10).expect("search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, SearchKind::Tool);

        let missing = ToolReport {
            id: "hydra".to_string(),
            binary: "hydra".to_string(),
            installed: false,
            version: None,
            required: false,
        };
        assert_eq!(store.reindex_tools(&[missing]).expect("replace"), 1);
        assert!(store.search("nmap", None, 10).expect("search").is_empty());
        assert_eq!(store.search("hydra", None, 10).expect("search").len(), 1);
    }

    #[test]
    fn store_creates_private_directories_and_files() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("crucible/crucible.sqlite3");
        let store = Store::open(&path).expect("open store");

        for directory in [store.data_dir(), store.reports_dir(), store.jobs_dir()] {
            let mode = fs::metadata(directory)
                .expect("directory metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{} is not private", directory.display());
        }
        let mode = fs::metadata(&path)
            .expect("database metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", path.display()));
            if sidecar.exists() {
                let mode = fs::metadata(&sidecar)
                    .expect("sidecar metadata")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o077, 0, "{} is not private", sidecar.display());
            }
        }

        let log = store.open_job_log("job-private").expect("job log");
        drop(log);
        let mode = fs::metadata(store.job_output_path("job-private"))
            .expect("log metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn private_directories_reject_symlinks_and_shared_write() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp dir");
        let shared = directory.path().join("shared");
        fs::create_dir(&shared).expect("create shared");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).expect("mode");
        assert!(create_private_dir(&shared).is_err());

        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).expect("mode");
        create_private_dir(&shared).expect("tighten mode");
        let mode = fs::metadata(&shared)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);

        let target = directory.path().join("target");
        fs::create_dir(&target).expect("target");
        let link = directory.path().join("link");
        symlink(&target, &link).expect("symlink");
        assert!(create_private_dir(&link).is_err());
    }

    #[test]
    fn job_output_paths_cannot_escape_the_jobs_directory() {
        let store = Store::open_in_memory().expect("store");
        let path = store.job_output_path("../../etc/passwd");
        assert_eq!(path.parent(), Some(store.jobs_dir()));
        assert!(path.starts_with(store.jobs_dir()));
        assert!(!path.to_string_lossy().contains(".."));
    }

    #[test]
    fn schema_v7_database_migrates_to_v8_without_losing_rows() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("create schema");
        drop(store);
        {
            let connection = Connection::open(&path).expect("open v7");
            connection
                .execute_batch(
                    "DROP TABLE lab_sessions;
                     DROP TABLE lab_images;
                     INSERT INTO msf_lab_sessions (id, project_id, exercise_id, run_id, target_host,
                        target_port, status, transcript, code_json, created_at, updated_at, reset_at)
                     VALUES ('msf-lab-v7', 'scratch', 'http-version-scan', 'msf-run-v7', '127.0.0.1',
                        45678, 'active', 'msf6 > ', '[]', 100, 100, NULL);
                     PRAGMA user_version = 7;",
                )
                .expect("seed v7 rows");
        }
        let store = Store::open(&path).expect("migrate v7 to v8");
        let version: i64 = store
            .with_connection(|connection| {
                Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
            })
            .expect("version");
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(
            store
                .get_msf_lab_session("msf-lab-v7")
                .expect("msf session")
                .expect("exists")
                .run_id,
            "msf-run-v7"
        );
        let session = LabSessionRecord {
            id: "lab-v8".to_string(),
            project_id: "scratch".to_string(),
            lab_id: "reflected-xss".to_string(),
            variant: "vulnerable".to_string(),
            run_id: "lab-run-v8".to_string(),
            status: "running".to_string(),
            result: "none".to_string(),
            network_name: "crucible-lab-reflected-xss-1".to_string(),
            container_name: "crucible-lab-reflected-xss-1-target".to_string(),
            nft_table: "crucible_lab_1".to_string(),
            image_ref: "localhost/crucible-lab-reflected-xss-vulnerable:local".to_string(),
            subnet: "10.42.50.0/24".to_string(),
            target_ip: "10.42.50.2".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 32768,
            limits_json: "{\"cpus\":0.5,\"memoryMb\":192}".to_string(),
            transcript: String::new(),
            progress_json: "{\"targetStarted\":true}".to_string(),
            result_detail: String::new(),
            created_at: 200,
            updated_at: 200,
            reset_at: None,
            replayed_from: None,
        };
        store
            .insert_lab_session(&session)
            .expect("insert lab session");
        assert_eq!(
            store.get_lab_session("lab-v8").expect("lab session"),
            Some(session.clone())
        );
        let mut reset = session;
        reset.status = "reset".to_string();
        reset.reset_at = Some(300);
        reset.updated_at = 300;
        store
            .update_lab_session(&reset)
            .expect("update lab session");
        assert_eq!(
            store
                .list_lab_sessions(Some("scratch"), 20)
                .expect("list")
                .len(),
            1
        );
        let image_ref = "docker.io/library/python@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8";
        let image = LabImageRecord {
            image_ref: image_ref.to_string(),
            digest: "sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8"
                .to_string(),
            approved_at: 400,
        };
        store.approve_lab_image(&image).expect("approve image");
        assert_eq!(store.get_lab_image(image_ref).expect("image"), Some(image));
        let bad = LabImageRecord {
            image_ref: "docker.io/library/python:3.12-alpine".to_string(),
            digest: "sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8"
                .to_string(),
            approved_at: 1,
        };
        assert!(store.approve_lab_image(&bad).is_err());
    }
    #[test]
    fn schema_v9_database_migrates_to_v10_and_round_trips_hfp_recordings() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("create schema");
        let project = store
            .create_project("HFP proof", "owned headset")
            .expect("project");
        drop(store);
        {
            let connection = Connection::open(&path).expect("open v9");
            connection
                .execute_batch(
                    "DROP TABLE ble_hfp_recordings;
                     PRAGMA user_version = 9;",
                )
                .expect("seed v9");
        }
        let store = Store::open(&path).expect("migrate v9 to v10");
        let version: i64 = store
            .with_connection(|connection| {
                Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
            })
            .expect("version");
        assert_eq!(version, SCHEMA_VERSION);
        assert!(
            store
                .list_ble_hfp_recordings(Some(&project.id), 10)
                .expect("empty list")
                .is_empty()
        );
        let record = BleHfpRecordingRecord {
            id: "hfp-1".to_string(),
            project_id: project.id.clone(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            address_type: "random".to_string(),
            file_name: Some("hfp-1.cruhfp".to_string()),
            source_node: "bluez_input.AA_BB_CC_DD_EE_FF.0".to_string(),
            card: "bluez_card.AA_BB_CC_DD_EE_FF".to_string(),
            profile: "headset-audio-gateway".to_string(),
            codec: "msbc".to_string(),
            sample_rate: 16_000,
            duration_ms: 1_250,
            bytes: 40_044,
            sha256: "ab".repeat(32),
            kept: true,
            deleted: false,
            encrypted: true,
            privacy_level: "b".to_string(),
            upload_status: "none".to_string(),
            upload_host: None,
            upload_at: None,
            started_at: 1_000,
            finished_at: 2_250,
        };
        store
            .insert_ble_hfp_recording(&record)
            .expect("insert recording");
        assert_eq!(
            store
                .get_ble_hfp_recording("hfp-1")
                .expect("get")
                .expect("row"),
            record
        );
        assert_eq!(
            store
                .list_ble_hfp_recordings(Some(&project.id), 10)
                .expect("list")
                .len(),
            1
        );
        let mut unkept = record.clone();
        unkept.id = "hfp-2".to_string();
        unkept.file_name = None;
        unkept.kept = false;
        unkept.deleted = true;
        unkept.encrypted = false;
        store
            .insert_ble_hfp_recording(&unkept)
            .expect("insert deleted");
        let mut bad = record.clone();
        bad.id = "hfp-bad".to_string();
        bad.sha256 = "zz".to_string();
        assert!(store.insert_ble_hfp_recording(&bad).is_err());
        let mut bad_key = record.clone();
        bad_key.id = "hfp-bad-file".to_string();
        bad_key.file_name = Some("../escape.cruhfp".to_string());
        assert!(store.insert_ble_hfp_recording(&bad_key).is_err());
        let mut bad_project = record.clone();
        bad_project.id = "hfp-bad-project".to_string();
        bad_project.project_id = "missing-project".to_string();
        assert!(store.insert_ble_hfp_recording(&bad_project).is_err());
        store
            .update_ble_hfp_upload("hfp-1", "uploaded", Some("upload.example.test"), 5_000)
            .expect("upload metadata");
        let uploaded = store
            .get_ble_hfp_recording("hfp-1")
            .expect("get")
            .expect("row");
        assert_eq!(uploaded.upload_status, "uploaded");
        assert_eq!(uploaded.upload_host.as_deref(), Some("upload.example.test"));
        assert!(
            store
                .update_ble_hfp_upload("hfp-2", "uploaded", None, 1)
                .is_err()
        );
        assert!(
            store
                .mark_ble_hfp_recording_deleted("hfp-1")
                .expect("delete")
        );
        let deleted = store
            .get_ble_hfp_recording("hfp-1")
            .expect("get")
            .expect("row");
        assert!(deleted.deleted);
        assert!(!deleted.kept);
        assert!(deleted.file_name.is_none());
        assert!(
            !store
                .mark_ble_hfp_recording_deleted("hfp-1")
                .expect("second delete")
        );
        assert!(
            store
                .update_ble_hfp_upload("hfp-1", "uploaded", None, 1)
                .is_err()
        );
    }

    #[test]
    fn schema_v8_database_migrates_to_v9_and_round_trips_ble_and_geomac() {
        use crate::ble::adv::FAST_PAIR_SERVICE_UUID;
        use crate::ble::observation::ObservedAdvertisement;
        use std::collections::BTreeMap;

        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("create schema");
        store
            .create_project("Field survey", "owned devices")
            .expect("project");
        drop(store);
        {
            let connection = Connection::open(&path).expect("open v8");
            connection
                .execute_batch(
                    "DROP TABLE geomac_pins;
                     DROP TABLE ble_runs;
                     DROP TABLE ble_advertisements;
                     DROP TABLE ble_devices;
                     PRAGMA user_version = 8;",
                )
                .expect("seed v8");
        }
        let store = Store::open(&path).expect("migrate v8 to v9");
        let version: i64 = store
            .with_connection(|connection| {
                Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
            })
            .expect("version");
        assert_eq!(version, SCHEMA_VERSION);

        let mut observation = ObservedAdvertisement {
            address: "aa:bb:cc:dd:ee:ff".to_string(),
            address_type: "random".to_string(),
            name: Some("Buds".to_string()),
            rssi: Some(-50),
            tx_power: Some(-4),
            connectable: Some(true),
            scannable: Some(false),
            uuids: vec![FAST_PAIR_SERVICE_UUID.to_string()],
            service_data: BTreeMap::from([(
                FAST_PAIR_SERVICE_UUID.to_string(),
                vec![0x1d, 0x41, 0xcd],
            )]),
            manufacturer_data: BTreeMap::from([(0x004c, vec![1, 2])]),
            raw: vec![0x02, 0x01, 0x06],
            ts: 10_000,
        };
        observation.sanitize();
        assert!(
            store
                .record_ble_observation(&observation)
                .expect("insert device")
        );
        observation.ts = 11_000;
        observation.rssi = Some(-52);
        assert!(
            !store
                .record_ble_observation(&observation)
                .expect("dedupe rssi bucket")
        );
        observation.ts = 12_000;
        observation.rssi = Some(-70);
        assert!(
            store
                .record_ble_observation(&observation)
                .expect("new rssi bucket")
        );
        let devices = store.list_ble_devices(20).expect("devices");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].address, "AA:BB:CC:DD:EE:FF");
        assert_eq!(devices[0].model_id, Some(1917389));
        assert_eq!(devices[0].rssi, Some(-70));
        let advertisements = store
            .list_ble_advertisements("AA:BB:CC:DD:EE:FF", 20)
            .expect("ads");
        assert_eq!(advertisements.len(), 2);
        assert!(store.purge_ble_advertisements(11_500).expect("purge") >= 1);
        assert_eq!(
            store
                .list_ble_advertisements("AA:BB:CC:DD:EE:FF", 20)
                .expect("ads")
                .len(),
            1
        );

        let project_id = store.list_projects().expect("projects")[1].id.clone();
        let run = BleRunRecord {
            id: "ble-run-1".to_string(),
            project_id: project_id.clone(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            address_type: "random".to_string(),
            kind: "probe".to_string(),
            mode: "intrusive".to_string(),
            verdict: "vulnerable".to_string(),
            reason: "KBP accepted outside pairing mode".to_string(),
            evidence_json: "{\"transport\":\"simulator\"}".to_string(),
            adapter: Some("hci0".to_string()),
            bluez_version: Some("5.88".to_string()),
            model_id: Some(1917389),
            model_name: Some("JBL Clip 5".to_string()),
            started_at: 100,
            finished_at: 200,
        };
        store.insert_ble_run(&run).expect("insert run");
        assert_eq!(
            store.get_ble_run("ble-run-1").expect("get"),
            Some(run.clone())
        );
        assert_eq!(
            store
                .list_ble_runs(Some(&project_id), 10)
                .expect("list")
                .len(),
            1
        );
        let mut bad_run = run.clone();
        bad_run.id = "ble-run-bad".to_string();
        bad_run.evidence_json = "not json".to_string();
        assert!(store.insert_ble_run(&bad_run).is_err());

        let pin = GeomacPinRecord {
            id: "pin-1".to_string(),
            project_id: project_id.clone(),
            label: "Office AP".to_string(),
            bssid: Some("AA:BB:CC:DD:EE:FF".to_string()),
            latitude: 38.7223,
            longitude: -9.1393,
            source: "lookup".to_string(),
            category: "lookup".to_string(),
            accuracy_m: Some(35),
            notes: "fixture".to_string(),
            created_at: 100,
            updated_at: 100,
        };
        store.insert_geomac_pin(&pin).expect("insert pin");
        assert_eq!(
            store.get_geomac_pin("pin-1").expect("get"),
            Some(pin.clone())
        );
        assert_eq!(
            store
                .list_geomac_pins(Some(&project_id), 10)
                .expect("list")
                .len(),
            1
        );
        let mut bad_pin = pin.clone();
        bad_pin.id = "pin-bad".to_string();
        bad_pin.latitude = 120.0;
        assert!(store.insert_geomac_pin(&bad_pin).is_err());
        let mut bad_category = pin.clone();
        bad_category.id = "pin-bad-category".to_string();
        bad_category.category = "unknown".to_string();
        assert!(store.insert_geomac_pin(&bad_category).is_err());
        assert!(store.delete_geomac_pin("pin-1").expect("delete"));
        assert!(!store.delete_geomac_pin("pin-1").expect("delete missing"));
        assert!(store.purge_ble_history().expect("purge history") >= 1);
        assert!(store.list_ble_devices(20).expect("devices").is_empty());
    }
    #[test]
    fn schema_v10_database_migrates_to_v11_and_round_trips_packages_trust_and_media_acks() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("create schema");
        let project = store
            .create_project("Lab library", "package proof")
            .expect("project");
        drop(store);
        {
            let connection = Connection::open(&path).expect("open v10");
            connection
                .execute_batch(
                    "DROP TABLE lab_packages;
                     DROP TABLE lab_trusted_keys;
                     DROP TABLE lab_media_acks;
                     PRAGMA user_version = 10;",
                )
                .expect("seed v10");
        }
        let store = Store::open(&path).expect("migrate v10 to v11");
        let version: i64 = store
            .with_connection(|connection| {
                Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
            })
            .expect("version");
        assert_eq!(version, SCHEMA_VERSION);
        assert!(store.get_project(&project.id).expect("project").is_some());
        assert!(store.list_lab_packages().expect("packages").is_empty());
        let package = LabPackageRecord {
            lab_id: "migrated-lab".to_string(),
            version: "1.0.0".to_string(),
            title: "Migrated lab".to_string(),
            author: "Author".to_string(),
            license: "GPL-3.0-or-later".to_string(),
            package_sha256: "ab".repeat(32),
            signer_public_key: Some("cd".repeat(32)),
            signature_status: "signed".to_string(),
            source: "imported".to_string(),
            installed_at: 100,
        };
        store.insert_lab_package(&package).expect("insert package");
        assert_eq!(
            store
                .get_lab_package("migrated-lab", "1.0.0")
                .expect("get")
                .expect("row"),
            package
        );
        assert!(store.insert_lab_package(&package).is_err());
        let mut bad = package.clone();
        bad.lab_id = "bad-lab".to_string();
        bad.signature_status = "signed".to_string();
        bad.signer_public_key = None;
        assert!(store.insert_lab_package(&bad).is_err());
        store
            .pin_lab_trusted_key("Author", &"cd".repeat(32), 200)
            .expect("pin");
        assert!(
            store
                .is_lab_key_pinned("Author", &"cd".repeat(32))
                .expect("pinned")
        );
        assert!(
            !store
                .is_lab_key_pinned("Other", &"cd".repeat(32))
                .expect("not pinned")
        );
        store
            .acknowledge_lab_media("teamcity-bypass", &"ef".repeat(32), 300)
            .expect("ack");
        assert!(
            store
                .is_lab_media_acknowledged("teamcity-bypass", &"ef".repeat(32))
                .expect("acked")
        );
        assert!(
            !store
                .is_lab_media_acknowledged("teamcity-bypass", &"00".repeat(32))
                .expect("notice changed")
        );
        store
            .delete_lab_package("migrated-lab", "1.0.0")
            .expect("delete");
        assert!(store.list_lab_packages().expect("packages").is_empty());
    }

    #[test]
    fn schema_v11_database_migrates_to_v12_and_round_trips_cve_pack_updates() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("db.sqlite3");
        let store = Store::open(&path).expect("create schema");
        let project = store
            .create_project("Pack update", "update proof")
            .expect("project");
        drop(store);
        {
            let connection = Connection::open(&path).expect("open v11");
            connection
                .execute_batch(
                    "DROP TABLE cve_pack_updates;
                     PRAGMA user_version = 11;",
                )
                .expect("seed v11");
        }
        let store = Store::open(&path).expect("migrate v11 to v12");
        let version: i64 = store
            .with_connection(|connection| {
                Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
            })
            .expect("version");
        assert_eq!(version, 12);
        assert!(store.get_project(&project.id).expect("project").is_some());
        assert!(store.get_cve_pack_update().expect("row").is_none());
        let record = CvePackUpdateRecord {
            pack_version: "2026.12.2".to_string(),
            min_app_version: "0.1.0".to_string(),
            published_at: "2026-12-17".to_string(),
            sources_fetched_at: "2026-12-17".to_string(),
            entries_sha256: "ab".repeat(32),
            entry_count: 12,
            pack_sha256: "cd".repeat(32),
            signature: "ef".repeat(64),
            signer_public_key: "12".repeat(32),
            file_name: "pack-2026.12.2-abcdef.json".to_string(),
            installed_at: 100,
        };
        store
            .replace_cve_pack_update(&record)
            .expect("insert update");
        assert_eq!(
            store.get_cve_pack_update().expect("row"),
            Some(record.clone())
        );
        let mut replacement = record.clone();
        replacement.pack_version = "2026.12.3".to_string();
        replacement.file_name = "pack-2026.12.3-abcdef.json".to_string();
        store
            .replace_cve_pack_update(&replacement)
            .expect("replace");
        assert_eq!(
            store.get_cve_pack_update().expect("row"),
            Some(replacement.clone())
        );
        let cleared = store.clear_cve_pack_update().expect("clear").expect("row");
        assert_eq!(cleared, replacement);
        assert!(store.get_cve_pack_update().expect("row").is_none());
    }
}

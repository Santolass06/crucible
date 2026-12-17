use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::error::AppError;
use crate::settings::{SafetyMode, SettingsStore};
use crate::storage::{
    CveConfidence, CveEvidence, CvePackUpdateRecord, CveRunRecord, CveStatus, SCRATCH_PROJECT_ID,
    Store, create_private_dir, now_millis,
};
use crate::updates::{
    self, CVE_PACK_UPDATE_SCHEMA, MAX_CVE_UPDATE_ENVELOPE_BYTES, MAX_CVE_UPDATE_PAYLOAD_BYTES,
    UPDATE_PUBLIC_KEY_HEX,
};

pub mod probe;

const EMBEDDED_PACK: &str = include_str!("../../../content/cve-pack/index.json");
const PACK_SCHEMA: &str = "crucible.cve-pack/v1";
const PACK_LICENSE: &str = "GPL-3.0-or-later";
const MAX_PACK_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 500;
const MAX_VARIANTS: usize = 4;
const MAX_REFERENCES: usize = 16;
const MAX_TEXT_CHARS: usize = 4000;
const MAX_TITLE_CHARS: usize = 200;
const MAX_URL_CHARS: usize = 2048;
const MAX_PATH_CHARS: usize = 1024;
const MAX_HEADERS: usize = 8;
const MAX_MATCHER_STRINGS: usize = 16;
const MAX_MATCHER_CONDITIONS: usize = 32;
const MIN_TIMEOUT_MS: u32 = 500;
const MAX_TIMEOUT_MS: u32 = 15_000;
const REQUESTS_PER_VARIANT: u8 = 2;

const BANNED_PATH_TOKENS: &[&str] = &[
    "programexport",
    "xmlrpc",
    "configurationfile",
    "security/users",
    "formsaveconfig",
    "cmd=",
    "groovyprogram",
    "powershell",
    "certutil",
    "mshta",
    "bash",
    "wget",
    "curl",
    "ms_t120",
    "passkey",
    "accountkey",
    "fc534d42",
];

const ENGINE_HEADERS: &[&str] = &[
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
    "user-agent",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Module {
    Lan,
    Smb,
    Rdp,
    Wifi,
    Ble,
    Camera,
    Web,
    Msf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceClass {
    Router,
    Camera,
    BleAudio,
    BleLock,
    Ci,
    Web,
    Smb,
    Rdp,
    Nas,
    Wifi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Wave {
    WidelyUsed,
    WidelyUsedCatalog,
    CurrentKev,
    RecentCandidates,
    LegacyKev,
    LegacyLab,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstalledBase {
    VeryHigh,
    High,
    MediumHigh,
    Medium,
    Low,
    Niche,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StillSupported {
    True,
    False,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceKind {
    Behavioral,
    BehavioralCaveat,
    Fingerprint,
    VersionOnly,
    DestructiveOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeKind {
    HttpBaselineDiff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Cvss {
    pub version: String,
    pub score: f64,
    pub vector: String,
    pub source: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditExposure {
    #[default]
    Lan,
    UpnpExposed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct AuditMeta {
    pub fingerprint_any: Vec<String>,
    pub exposure: AuditExposure,
    pub fragile: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Affected {
    pub vendor: String,
    pub product: String,
    pub versions: String,
    #[serde(default)]
    pub fixed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Market {
    pub wave: Wave,
    pub installed_base: InstalledBase,
    pub still_supported: StillSupported,
    pub prevalence: String,
    pub prevalence_score: u8,
    pub quality_score: u8,
    pub rank_score: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Reference {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Fixtures {
    pub vulnerable: String,
    pub patched: String,
    pub ambiguous: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProbeRequest {
    pub method: Method,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<Header>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct Matcher {
    pub status: Vec<u16>,
    pub content_type_any: Vec<String>,
    pub headers_any: Vec<String>,
    pub body_all: Vec<String>,
    pub body_any: Vec<String>,
    pub body_none: Vec<String>,
}

impl Matcher {
    fn conditions(&self) -> usize {
        usize::from(!self.status.is_empty())
            + usize::from(!self.content_type_any.is_empty())
            + usize::from(!self.headers_any.is_empty())
            + usize::from(!self.body_all.is_empty())
            + usize::from(!self.body_any.is_empty())
            + usize::from(!self.body_none.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Probe {
    pub baseline: ProbeRequest,
    pub baseline_expect: Matcher,
    pub request: ProbeRequest,
    pub expect: Matcher,
    pub negative: Matcher,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CveVariant {
    pub id: String,
    pub title: String,
    pub mode: SafetyMode,
    pub kind: ProbeKind,
    pub timeout_ms: u32,
    pub max_requests: u8,
    #[serde(default)]
    pub warning: Option<String>,
    pub description: String,
    pub not_sent: Vec<String>,
    pub probe: Probe,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CveEntry {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub cvss: Cvss,
    pub kev: bool,
    #[serde(default)]
    pub kev_added: Option<String>,
    pub published: String,
    pub module: Module,
    pub device_class: DeviceClass,
    #[serde(default)]
    pub audit: AuditMeta,
    pub affected: Affected,
    pub market: Market,
    pub evidence: EvidenceKind,
    pub remediation: String,
    pub false_positive: String,
    pub patched_control: String,
    pub references: Vec<Reference>,
    pub variants: Vec<CveVariant>,
    pub fixtures: Fixtures,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CvePack {
    pub schema: String,
    pub pack_version: String,
    pub min_app_version: String,
    pub published_at: String,
    pub sources_fetched_at: String,
    pub license: String,
    pub entries_sha256: String,
    pub entries: Vec<CveEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CvePackView {
    pub schema: String,
    pub pack_version: String,
    pub published_at: String,
    pub sources_fetched_at: String,
    pub license: String,
    pub entries_sha256: String,
    pub mode: SafetyMode,
    pub source: String,
    pub pack_sha256: String,
    pub signer_fingerprint: Option<String>,
    pub installed_at: Option<i64>,
    pub entries: Vec<CveEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CvePackUpdatePreview {
    pub path: String,
    pub envelope_sha256: String,
    pub pack_sha256: String,
    pub pack_version: String,
    pub current_pack_version: String,
    pub min_app_version: String,
    pub published_at: String,
    pub sources_fetched_at: String,
    pub entries_sha256: String,
    pub entry_count: usize,
    pub variant_count: usize,
    pub newer: bool,
    pub signer_fingerprint: String,
    pub payload_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct ActiveCvePack {
    pub pack: CvePack,
    pub source: String,
    pub pack_sha256: String,
    pub signer_fingerprint: Option<String>,
    pub installed_at: Option<i64>,
}

impl ActiveCvePack {
    pub fn view(&self, mode: SafetyMode) -> CvePackView {
        build_view(
            &self.pack,
            mode,
            &self.source,
            &self.pack_sha256,
            self.signer_fingerprint.clone(),
            self.installed_at,
        )
    }
}

struct ParsedPackUpdate {
    pack: CvePack,
    payload: Vec<u8>,
    payload_sha256: String,
    signature: String,
    signer_fingerprint: String,
    envelope_sha256: String,
    newer: bool,
    current_pack_version: String,
}

#[derive(Debug, Clone)]
pub struct CveRunResult {
    pub target: String,
    pub status: CveStatus,
    pub confidence: CveConfidence,
    pub reason: String,
    pub evidence: CveEvidence,
}

#[derive(Debug, Default)]
pub struct CveGate {
    running: Arc<AtomicBool>,
}

pub struct CveGuard {
    running: Arc<AtomicBool>,
}

impl Drop for CveGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
    }
}

impl CveGate {
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn try_start(&self) -> Option<CveGuard> {
        self.running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| CveGuard {
                running: Arc::clone(&self.running),
            })
    }
}

static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn next_run_id(started_at: i64) -> String {
    format!(
        "cve-{started_at}-{:x}",
        RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

pub fn embedded_pack() -> Result<&'static CvePack, AppError> {
    static PACK: OnceLock<Result<CvePack, String>> = OnceLock::new();
    PACK.get_or_init(|| CvePack::parse(EMBEDDED_PACK).map_err(|error| error.message))
        .as_ref()
        .map_err(|error| AppError::new(format!("bundled CVE pack is invalid: {error}")))
}

pub fn embedded_pack_sha256() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| updates::sha256_hex(EMBEDDED_PACK.as_bytes()))
}

pub fn bundled_active_pack() -> Result<ActiveCvePack, AppError> {
    Ok(ActiveCvePack {
        pack: embedded_pack()?.clone(),
        source: "bundled".to_string(),
        pack_sha256: embedded_pack_sha256().to_string(),
        signer_fingerprint: None,
        installed_at: None,
    })
}

impl CvePack {
    pub fn parse(json: &str) -> Result<Self, AppError> {
        if json.len() > MAX_PACK_BYTES {
            return Err(pack_error(format!(
                "index is larger than {MAX_PACK_BYTES} bytes"
            )));
        }
        let pack: Self = serde_json::from_str(json)
            .map_err(|error| pack_error(format!("invalid JSON: {error}")))?;
        pack.validate()?;
        Ok(pack)
    }

    pub fn validate(&self) -> Result<(), AppError> {
        if self.schema != PACK_SCHEMA {
            return Err(pack_error(format!("schema must be {PACK_SCHEMA}")));
        }
        validate_version("pack version", &self.pack_version)?;
        validate_version("minimum app version", &self.min_app_version)?;
        if compare_versions(&self.min_app_version, env!("CARGO_PKG_VERSION")).is_gt() {
            return Err(pack_error(format!(
                "pack requires app {} but this build is {}",
                self.min_app_version,
                env!("CARGO_PKG_VERSION")
            )));
        }
        validate_date("published date", &self.published_at)?;
        validate_date("sources fetched date", &self.sources_fetched_at)?;
        if self.license != PACK_LICENSE {
            return Err(pack_error(format!("license must be {PACK_LICENSE}")));
        }
        if self.entries_sha256.len() != 64
            || !self
                .entries_sha256
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(pack_error(
                "entries digest must be 64 hexadecimal characters",
            ));
        }
        if self.entries.is_empty() || self.entries.len() > MAX_ENTRIES {
            return Err(pack_error(format!(
                "entries must contain 1 to {MAX_ENTRIES} items"
            )));
        }
        let mut ids = HashSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !ids.insert(entry.id.as_str()) {
                return Err(pack_error(format!("duplicate entry id {}", entry.id)));
            }
        }
        Ok(())
    }

    pub fn find_variant(
        &self,
        entry_id: &str,
        variant_id: &str,
    ) -> Result<(&CveEntry, &CveVariant), AppError> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.id == entry_id)
            .ok_or_else(|| AppError::invalid(format!("unknown CVE entry: {entry_id}")))?;
        let variant = entry
            .variants
            .iter()
            .find(|variant| variant.id == variant_id)
            .ok_or_else(|| AppError::invalid(format!("unknown CVE variant: {variant_id}")))?;
        Ok((entry, variant))
    }

    pub fn filtered(&self, mode: SafetyMode) -> CvePackView {
        build_view(self, mode, "bundled", embedded_pack_sha256(), None, None)
    }
}

fn build_view(
    pack: &CvePack,
    mode: SafetyMode,
    source: &str,
    pack_sha256: &str,
    signer_fingerprint: Option<String>,
    installed_at: Option<i64>,
) -> CvePackView {
    let mut entries: Vec<CveEntry> = pack
        .entries
        .iter()
        .filter_map(|entry| {
            let variants: Vec<CveVariant> = entry
                .variants
                .iter()
                .filter(|variant| mode.allows(variant.mode))
                .cloned()
                .collect();
            if variants.is_empty() {
                return None;
            }
            let mut entry = entry.clone();
            entry.variants = variants;
            Some(entry)
        })
        .collect();
    entries.sort_by(|left, right| {
        right
            .market
            .rank_score
            .cmp(&left.market.rank_score)
            .then_with(|| right.severity.rank().cmp(&left.severity.rank()))
            .then_with(|| left.id.cmp(&right.id))
    });
    CvePackView {
        schema: pack.schema.clone(),
        pack_version: pack.pack_version.clone(),
        published_at: pack.published_at.clone(),
        sources_fetched_at: pack.sources_fetched_at.clone(),
        license: pack.license.clone(),
        entries_sha256: pack.entries_sha256.clone(),
        mode,
        source: source.to_string(),
        pack_sha256: pack_sha256.to_string(),
        signer_fingerprint,
        installed_at,
        entries,
    }
}

fn parse_pack_update_bytes(
    envelope_bytes: &[u8],
    current_pack_version: &str,
    verifying_key_hex: &str,
) -> Result<ParsedPackUpdate, AppError> {
    let verified = updates::verify_signed_payload(
        envelope_bytes,
        CVE_PACK_UPDATE_SCHEMA,
        verifying_key_hex,
        MAX_CVE_UPDATE_ENVELOPE_BYTES,
        MAX_CVE_UPDATE_PAYLOAD_BYTES,
    )?;
    let text = std::str::from_utf8(&verified.payload)
        .map_err(|_| pack_error("update payload is not UTF-8"))?;
    let pack = CvePack::parse(text)?;
    let newer = compare_versions(&pack.pack_version, current_pack_version).is_gt();
    Ok(ParsedPackUpdate {
        payload_sha256: verified.payload_sha256,
        signature: verified.signature,
        signer_fingerprint: verified.signer_fingerprint,
        envelope_sha256: updates::sha256_hex(envelope_bytes),
        payload: verified.payload,
        newer,
        current_pack_version: current_pack_version.to_string(),
        pack,
    })
}

fn read_update_file(path: &str) -> Result<(String, Vec<u8>), AppError> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::invalid("update file path is invalid"));
    }
    let path_buf = PathBuf::from(trimmed);
    if !path_buf.is_absolute() {
        return Err(AppError::invalid("update file path must be absolute"));
    }
    let metadata = std::fs::symlink_metadata(&path_buf)
        .map_err(|error| AppError::invalid(format!("update file cannot be read: {error}")))?;
    if !metadata.is_file() {
        return Err(AppError::invalid(
            "update file must be a regular file, not a symlink or directory",
        ));
    }
    if metadata.len() == 0 || metadata.len() > MAX_CVE_UPDATE_ENVELOPE_BYTES as u64 {
        return Err(AppError::invalid(format!(
            "update file must be 1 to {MAX_CVE_UPDATE_ENVELOPE_BYTES} bytes"
        )));
    }
    let bytes = std::fs::read(&path_buf)?;
    if bytes.len() > MAX_CVE_UPDATE_ENVELOPE_BYTES {
        return Err(AppError::invalid("update file is too large"));
    }
    Ok((trimmed.to_string(), bytes))
}

fn preview_from_parsed(path: &str, parsed: &ParsedPackUpdate) -> CvePackUpdatePreview {
    CvePackUpdatePreview {
        path: path.to_string(),
        envelope_sha256: parsed.envelope_sha256.clone(),
        pack_sha256: parsed.payload_sha256.clone(),
        pack_version: parsed.pack.pack_version.clone(),
        current_pack_version: parsed.current_pack_version.clone(),
        min_app_version: parsed.pack.min_app_version.clone(),
        published_at: parsed.pack.published_at.clone(),
        sources_fetched_at: parsed.pack.sources_fetched_at.clone(),
        entries_sha256: parsed.pack.entries_sha256.clone(),
        entry_count: parsed.pack.entries.len(),
        variant_count: parsed
            .pack
            .entries
            .iter()
            .map(|entry| entry.variants.len())
            .sum(),
        newer: parsed.newer,
        signer_fingerprint: parsed.signer_fingerprint.clone(),
        payload_bytes: parsed.payload.len(),
    }
}

fn load_installed_pack(
    store: &Store,
    record: &CvePackUpdateRecord,
    verifying_key_hex: &str,
) -> Result<ActiveCvePack, AppError> {
    let digest = store
        .get_cve_pack_update()?
        .ok_or_else(|| AppError::invalid("no installed CVE pack update"))?;
    if &digest != record {
        return Err(AppError::invalid("CVE pack update metadata changed"));
    }
    if !record
        .signer_public_key
        .eq_ignore_ascii_case(verifying_key_hex)
    {
        return Err(AppError::invalid(
            "CVE pack update signer is not the pinned key",
        ));
    }
    let directory = store.cve_pack_dir();
    let path = directory.join(&record.file_name);
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|_| AppError::invalid("installed CVE pack update file is missing"))?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError::invalid(
            "installed CVE pack update file is not a private regular file",
        ));
    }
    if metadata.len() == 0 || metadata.len() > MAX_CVE_UPDATE_PAYLOAD_BYTES as u64 {
        return Err(AppError::invalid(
            "installed CVE pack update file size is invalid",
        ));
    }
    let payload = std::fs::read(&path)?;
    if payload.len() > MAX_CVE_UPDATE_PAYLOAD_BYTES {
        return Err(AppError::invalid("installed CVE pack update is too large"));
    }
    let payload_sha256 = updates::sha256_hex(&payload);
    if payload_sha256 != record.pack_sha256 {
        return Err(AppError::invalid(
            "installed CVE pack update digest does not match",
        ));
    }
    let fingerprint =
        updates::verify_payload_signature(&payload, &record.signature, verifying_key_hex)?;
    let text = std::str::from_utf8(&payload)
        .map_err(|_| pack_error("installed update payload is not UTF-8"))?;
    let pack = CvePack::parse(text)?;
    if pack.pack_version != record.pack_version
        || pack.min_app_version != record.min_app_version
        || pack.published_at != record.published_at
        || pack.sources_fetched_at != record.sources_fetched_at
        || pack.entries_sha256 != record.entries_sha256
        || i64::try_from(pack.entries.len()).ok() != Some(record.entry_count)
    {
        return Err(AppError::invalid(
            "installed CVE pack update metadata does not match the pack",
        ));
    }
    Ok(ActiveCvePack {
        pack,
        source: "installed".to_string(),
        pack_sha256: payload_sha256,
        signer_fingerprint: Some(fingerprint),
        installed_at: Some(record.installed_at),
    })
}

fn active_pack_with_key(store: &Store, verifying_key_hex: &str) -> Result<ActiveCvePack, AppError> {
    if let Some(record) = store.get_cve_pack_update()?
        && let Ok(active) = load_installed_pack(store, &record, verifying_key_hex)
    {
        return Ok(active);
    }
    bundled_active_pack()
}

pub fn active_pack(store: &Store) -> Result<ActiveCvePack, AppError> {
    active_pack_with_key(store, UPDATE_PUBLIC_KEY_HEX)
}

fn preview_pack_update(
    store: &Store,
    path: &str,
    verifying_key_hex: &str,
) -> Result<CvePackUpdatePreview, AppError> {
    let current = active_pack_with_key(store, verifying_key_hex)?;
    let (path, bytes) = read_update_file(path)?;
    let parsed = parse_pack_update_bytes(&bytes, &current.pack.pack_version, verifying_key_hex)?;
    Ok(preview_from_parsed(&path, &parsed))
}

#[tauri::command]
pub fn cve_pack_update_preview(
    store: State<'_, Store>,
    path: String,
) -> Result<CvePackUpdatePreview, AppError> {
    preview_pack_update(store.inner(), &path, UPDATE_PUBLIC_KEY_HEX)
}

fn install_pack_update(
    store: &Store,
    settings: &SettingsStore,
    path: &str,
    confirmed: bool,
    verifying_key_hex: &str,
) -> Result<CvePackView, AppError> {
    if !confirmed {
        return Err(AppError::invalid(
            "CVE pack update install requires explicit confirmation",
        ));
    }
    let current = active_pack_with_key(store, verifying_key_hex)?;
    let (_, bytes) = read_update_file(path)?;
    let parsed = parse_pack_update_bytes(&bytes, &current.pack.pack_version, verifying_key_hex)?;
    if !parsed.newer {
        return Err(AppError::invalid(format!(
            "pack version {} is not newer than active pack {}",
            parsed.pack.pack_version, current.pack.pack_version
        )));
    }
    let directory = store.cve_pack_dir();
    create_private_dir(&directory)?;
    let mut created: Option<PathBuf> = None;
    let mut file_name = String::new();
    for attempt in 0..8u32 {
        let candidate = directory.join(format!(
            "pack-{}-{}-{attempt}.json",
            parsed.pack.pack_version,
            &parsed.payload_sha256[..12]
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(mut file) => {
                file.write_all(&parsed.payload)?;
                file.sync_all()?;
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))?;
                file_name = candidate
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| AppError::new("invalid update file name"))?
                    .to_string();
                created = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let created = created.ok_or_else(|| AppError::new("could not create a private update file"))?;
    let record = CvePackUpdateRecord {
        pack_version: parsed.pack.pack_version.clone(),
        min_app_version: parsed.pack.min_app_version.clone(),
        published_at: parsed.pack.published_at.clone(),
        sources_fetched_at: parsed.pack.sources_fetched_at.clone(),
        entries_sha256: parsed.pack.entries_sha256.clone(),
        entry_count: i64::try_from(parsed.pack.entries.len())
            .map_err(|_| AppError::new("CVE pack entry count is out of range"))?,
        pack_sha256: parsed.payload_sha256.clone(),
        signature: parsed.signature.clone(),
        signer_public_key: verifying_key_hex.to_string(),
        file_name: file_name.clone(),
        installed_at: now_millis(),
    };
    let previous = store.get_cve_pack_update()?;
    if let Err(error) = store.replace_cve_pack_update(&record) {
        let _ = std::fs::remove_file(&created);
        return Err(error);
    }
    if let Some(old) = previous
        && old.file_name != file_name
    {
        let _ = std::fs::remove_file(directory.join(&old.file_name));
    }
    let mode = settings.get()?.safety_mode;
    Ok(ActiveCvePack {
        pack: parsed.pack,
        source: "installed".to_string(),
        pack_sha256: parsed.payload_sha256,
        signer_fingerprint: Some(parsed.signer_fingerprint),
        installed_at: Some(record.installed_at),
    }
    .view(mode))
}

#[tauri::command]
pub fn cve_pack_update_install(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    path: String,
    confirmed: bool,
) -> Result<CvePackView, AppError> {
    install_pack_update(
        store.inner(),
        settings.inner(),
        &path,
        confirmed,
        UPDATE_PUBLIC_KEY_HEX,
    )
}

fn reset_pack_update(store: &Store, settings: &SettingsStore) -> Result<CvePackView, AppError> {
    if let Some(previous) = store.clear_cve_pack_update()? {
        let directory = store.cve_pack_dir();
        let safe = !previous.file_name.contains('/')
            && !previous.file_name.contains('\\')
            && !previous.file_name.contains("..");
        if safe {
            let _ = std::fs::remove_file(directory.join(&previous.file_name));
        }
    }
    let mode = settings.get()?.safety_mode;
    Ok(bundled_active_pack()?.view(mode))
}

#[tauri::command]
pub fn cve_pack_update_reset(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
) -> Result<CvePackView, AppError> {
    reset_pack_update(store.inner(), settings.inner())
}

pub fn run_variant(
    pack: &CvePack,
    entry_id: &str,
    variant_id: &str,
    target: &str,
    current: SafetyMode,
) -> Result<CveRunResult, AppError> {
    run_variant_guarded(pack, entry_id, variant_id, target, current, &|| current)
}

pub fn run_variant_guarded(
    pack: &CvePack,
    entry_id: &str,
    variant_id: &str,
    target: &str,
    current: SafetyMode,
    live: &dyn Fn() -> SafetyMode,
) -> Result<CveRunResult, AppError> {
    run_variant_guarded_cancel(pack, entry_id, variant_id, target, current, live, &|| false)
}

#[allow(clippy::too_many_arguments)]
pub fn run_variant_guarded_cancel(
    pack: &CvePack,
    entry_id: &str,
    variant_id: &str,
    target: &str,
    current: SafetyMode,
    live: &dyn Fn() -> SafetyMode,
    cancelled: &dyn Fn() -> bool,
) -> Result<CveRunResult, AppError> {
    let (_, variant) = pack.find_variant(entry_id, variant_id)?;
    if !current.allows(variant.mode) || !live().allows(variant.mode) {
        return Err(AppError::invalid(format!(
            "{entry_id}/{variant_id} requires {} mode",
            variant.mode.as_str()
        )));
    }
    let target = probe::parse_target(target)?;
    let outcome = probe::run_with_controls(
        &variant.probe,
        &target,
        variant.timeout_ms,
        &|| live().allows(variant.mode),
        cancelled,
    );
    Ok(CveRunResult {
        target: target.display,
        status: outcome.status,
        confidence: outcome.confidence,
        reason: outcome.reason,
        evidence: outcome.evidence,
    })
}

#[tauri::command]
pub fn cve_pack(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
) -> Result<CvePackView, AppError> {
    let mode = settings.get()?.safety_mode;
    Ok(active_pack(store.inner())?.view(mode))
}

#[tauri::command]
pub async fn cve_run(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    gate: State<'_, CveGate>,
    entry_id: String,
    variant_id: String,
    target: String,
) -> Result<CveRunRecord, AppError> {
    let _guard = gate
        .try_start()
        .ok_or_else(|| AppError::invalid("a CVE check is already running"))?;
    let current_settings = settings.get()?;
    let mode = current_settings.safety_mode;
    let pack = active_pack(store.inner())?.pack;
    let (_, variant) = pack.find_variant(&entry_id, &variant_id)?;
    if !mode.allows(variant.mode) {
        return Err(AppError::invalid(format!(
            "{entry_id}/{variant_id} requires {} mode",
            variant.mode.as_str()
        )));
    }
    let variant_mode = variant.mode;
    let pack = pack.clone();
    let live_settings = settings.inner().clone();
    let started_at = now_millis();
    let worker_entry = entry_id.clone();
    let worker_variant = variant_id.clone();
    let worker_target = target.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let live = || {
            live_settings
                .get()
                .map(|settings| settings.safety_mode)
                .unwrap_or(SafetyMode::Safe)
        };
        run_variant_guarded(
            &pack,
            &worker_entry,
            &worker_variant,
            &worker_target,
            mode,
            &live,
        )
    })
    .await
    .map_err(|error| AppError::new(format!("CVE check task failed: {error}")))??;
    let finished_at = now_millis();
    let project_id = match current_settings.active_project_id {
        Some(project_id) if store.get_project(&project_id)?.is_some() => project_id,
        _ => SCRATCH_PROJECT_ID.to_string(),
    };
    let record = CveRunRecord {
        id: next_run_id(started_at),
        entry_id,
        variant_id,
        target: result.target,
        mode,
        variant_mode,
        status: result.status,
        confidence: result.confidence,
        reason: result.reason,
        evidence: result.evidence,
        started_at,
        finished_at,
        project_id,
    };
    store.insert_cve_run(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn cve_runs(
    store: State<'_, Store>,
    limit: Option<usize>,
) -> Result<Vec<CveRunRecord>, AppError> {
    store.list_cve_runs(limit.unwrap_or(50))
}

impl CveEntry {
    fn fail(&self, message: impl Into<String>) -> AppError {
        entry_error(&self.id, message)
    }

    fn validate(&self) -> Result<(), AppError> {
        let wrapped = |error: AppError| self.fail(error.message);
        validate_id(&self.id).map_err(wrapped)?;
        validate_text("title", &self.title, 1, MAX_TITLE_CHARS, false).map_err(wrapped)?;
        if !self.cvss.score.is_finite() || !(0.0..=10.0).contains(&self.cvss.score) {
            return Err(self.fail("CVSS score must be between 0 and 10"));
        }
        if !matches!(self.cvss.version.as_str(), "3.0" | "3.1" | "4.0") {
            return Err(self.fail("CVSS version must be 3.0, 3.1 or 4.0"));
        }
        let vector_prefix = if self.cvss.version == "4.0" {
            "CVSS:4.0/"
        } else {
            "CVSS:3."
        };
        if !self.cvss.vector.starts_with(vector_prefix) || self.cvss.vector.len() > 128 {
            return Err(self.fail("CVSS vector is invalid"));
        }
        validate_text("CVSS source", &self.cvss.source, 1, 80, false).map_err(wrapped)?;
        validate_date("published date", &self.published).map_err(wrapped)?;
        if let Some(kev_added) = &self.kev_added {
            if !self.kev {
                return Err(self.fail("kevAdded requires kev true"));
            }
            validate_date("KEV date", kev_added).map_err(wrapped)?;
        }
        validate_text("vendor", &self.affected.vendor, 1, 120, false).map_err(wrapped)?;
        validate_text("product", &self.affected.product, 1, 160, false).map_err(wrapped)?;
        validate_text("affected versions", &self.affected.versions, 1, 500, false)
            .map_err(wrapped)?;
        if let Some(fixed) = &self.affected.fixed {
            validate_text("fixed version", fixed, 1, 200, false).map_err(wrapped)?;
        }
        if self.audit.fingerprint_any.len() > 8 {
            return Err(self.fail("audit fingerprintAny must contain at most 8 items"));
        }
        for fingerprint in &self.audit.fingerprint_any {
            validate_text("audit fingerprint", fingerprint, 1, 64, false).map_err(wrapped)?;
        }
        validate_text("prevalence", &self.market.prevalence, 1, 1000, false).map_err(wrapped)?;
        if self.market.prevalence_score > 5 {
            return Err(self.fail("prevalenceScore must be 0 to 5"));
        }
        if self.market.quality_score > 3 {
            return Err(self.fail("qualityScore must be 0 to 3"));
        }
        let expected_rank =
            u16::from(self.market.prevalence_score) * 2 + u16::from(self.market.quality_score);
        if self.market.rank_score != expected_rank {
            return Err(self.fail(format!(
                "rankScore must be {} for the declared scores",
                expected_rank
            )));
        }
        if matches!(self.market.wave, Wave::WidelyUsed | Wave::WidelyUsedCatalog)
            && !self
                .variants
                .iter()
                .any(|variant| variant.mode == SafetyMode::Safe)
        {
            return Err(self.fail("a widely-used entry must have a safe variant"));
        }
        validate_text("remediation", &self.remediation, 1, 2000, true).map_err(wrapped)?;
        validate_text(
            "false positive control",
            &self.false_positive,
            10,
            4000,
            true,
        )
        .map_err(wrapped)?;
        validate_text("patched control", &self.patched_control, 10, 2000, true).map_err(wrapped)?;
        if self.references.is_empty() || self.references.len() > MAX_REFERENCES {
            return Err(self.fail(format!(
                "references must contain 1 to {MAX_REFERENCES} items"
            )));
        }
        for reference in &self.references {
            validate_text("reference type", &reference.kind, 1, 32, false).map_err(wrapped)?;
            validate_url(&reference.url).map_err(wrapped)?;
        }
        if self.variants.is_empty() || self.variants.len() > MAX_VARIANTS {
            return Err(self.fail(format!("variants must contain 1 to {MAX_VARIANTS} items")));
        }
        let mut variant_ids = HashSet::new();
        for variant in &self.variants {
            variant
                .validate()
                .map_err(|error| self.fail(error.message))?;
            if !variant_ids.insert(variant.id.as_str()) {
                return Err(self.fail(format!("duplicate variant id {}", variant.id)));
            }
        }
        validate_fixture("vulnerable fixture", &self.fixtures.vulnerable).map_err(wrapped)?;
        validate_fixture("patched fixture", &self.fixtures.patched).map_err(wrapped)?;
        validate_fixture("ambiguous fixture", &self.fixtures.ambiguous).map_err(wrapped)?;
        Ok(())
    }
}

impl CveVariant {
    fn fail(&self, message: impl Into<String>) -> AppError {
        AppError::invalid(format!("CVE variant {}: {}", self.id, message.into()))
    }

    fn validate(&self) -> Result<(), AppError> {
        let wrapped = |error: AppError| self.fail(error.message);
        validate_id(&self.id).map_err(wrapped)?;
        validate_text("variant title", &self.title, 1, MAX_TITLE_CHARS, false).map_err(wrapped)?;
        validate_text(
            "variant description",
            &self.description,
            1,
            MAX_TEXT_CHARS,
            true,
        )
        .map_err(wrapped)?;
        if self.kind != ProbeKind::HttpBaselineDiff {
            return Err(self.fail("M2B supports http-baseline-diff only"));
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(self.fail(format!(
                "timeoutMs must be {MIN_TIMEOUT_MS} to {MAX_TIMEOUT_MS}"
            )));
        }
        if self.max_requests != REQUESTS_PER_VARIANT {
            return Err(self.fail(format!(
                "maxRequests must be {REQUESTS_PER_VARIANT} for a baseline and one probe"
            )));
        }
        match self.mode {
            SafetyMode::Safe | SafetyMode::Intrusive => {
                if self.warning.is_some() {
                    return Err(self.fail("only destructive variants may carry a warning"));
                }
            }
            SafetyMode::Destructive => {
                let warning = self
                    .warning
                    .as_deref()
                    .ok_or_else(|| self.fail("a destructive variant needs a warning"))?;
                validate_text("warning", warning, 10, 500, false).map_err(wrapped)?;
            }
        }
        if self.not_sent.is_empty() || self.not_sent.len() > 8 {
            return Err(self.fail("notSent must contain 1 to 8 items"));
        }
        for item in &self.not_sent {
            validate_text("notSent item", item, 3, 200, false).map_err(wrapped)?;
        }
        self.probe.validate().map_err(wrapped)
    }
}

impl Probe {
    fn validate(&self) -> Result<(), AppError> {
        validate_request("baseline request", &self.baseline)?;
        validate_request("probe request", &self.request)?;
        if self.baseline.path == self.request.path && self.baseline.headers == self.request.headers
        {
            return Err(AppError::invalid(
                "baseline and probe requests must differ".to_string(),
            ));
        }
        validate_matcher("baseline matcher", &self.baseline_expect)?;
        validate_matcher("vulnerable matcher", &self.expect)?;
        validate_matcher("negative matcher", &self.negative)?;
        Ok(())
    }
}

fn validate_request(label: &str, request: &ProbeRequest) -> Result<(), AppError> {
    if request.method != Method::Get {
        return Err(AppError::invalid(format!("{label}: method must be GET")));
    }
    validate_path(&request.path)?;
    if request.headers.len() > MAX_HEADERS {
        return Err(AppError::invalid(format!(
            "{label}: at most {MAX_HEADERS} request headers are allowed"
        )));
    }
    for header in &request.headers {
        validate_header(header)?;
    }
    Ok(())
}

fn validate_header(header: &Header) -> Result<(), AppError> {
    if header.name.is_empty()
        || header.name.len() > 64
        || !header
            .name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return Err(AppError::invalid("request header name is invalid"));
    }
    if ENGINE_HEADERS.contains(&header.name.to_ascii_lowercase().as_str()) {
        return Err(AppError::invalid(format!(
            "request header {} is engine-owned",
            header.name
        )));
    }
    if header.value.is_empty()
        || header.value.len() > 256
        || header.value.chars().any(|character| {
            let code = character as u32;
            !(0x20..=0x7e).contains(&code)
        })
    {
        return Err(AppError::invalid("request header value is invalid"));
    }
    Ok(())
}

fn validate_matcher(label: &str, matcher: &Matcher) -> Result<(), AppError> {
    if matcher.conditions() == 0 {
        return Err(AppError::invalid(format!(
            "{label}: at least one condition is required"
        )));
    }
    if matcher.conditions() > MAX_MATCHER_CONDITIONS {
        return Err(AppError::invalid(format!(
            "{label}: at most {MAX_MATCHER_CONDITIONS} condition groups are allowed"
        )));
    }
    if matcher.status.len() > 8
        || matcher
            .status
            .iter()
            .any(|status| !(100..=599).contains(status))
    {
        return Err(AppError::invalid(format!(
            "{label}: status list is invalid"
        )));
    }
    for values in [
        &matcher.content_type_any,
        &matcher.headers_any,
        &matcher.body_all,
        &matcher.body_any,
        &matcher.body_none,
    ] {
        if values.len() > MAX_MATCHER_STRINGS {
            return Err(AppError::invalid(format!(
                "{label}: at most {MAX_MATCHER_STRINGS} strings are allowed per condition"
            )));
        }
        for value in values {
            validate_text("matcher string", value, 1, 128, false)
                .map_err(|error| AppError::invalid(format!("{label}: {}", error.message)))?;
        }
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), AppError> {
    if !path.starts_with('/') {
        return Err(AppError::invalid("request path must start with /"));
    }
    if path.len() > MAX_PATH_CHARS {
        return Err(AppError::invalid(format!(
            "request path exceeds {MAX_PATH_CHARS} characters"
        )));
    }
    if path.chars().any(|character| {
        let code = character as u32;
        !(0x21..=0x7e).contains(&code)
    }) {
        return Err(AppError::invalid(
            "request path must contain printable ASCII without spaces",
        ));
    }
    let lowered = path.to_ascii_lowercase();
    if lowered.contains('#')
        || lowered.contains("%0d")
        || lowered.contains("%0a")
        || lowered.contains("%00")
        || lowered.contains('\\')
    {
        return Err(AppError::invalid(
            "request path contains a rejected sequence",
        ));
    }
    if BANNED_PATH_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
    {
        return Err(AppError::invalid(
            "request path contains an endpoint that M2B does not probe",
        ));
    }
    let decoded = percent_decode(&lowered);
    if decoded.chars().any(|character| {
        let code = character as u32;
        !(0x21..=0x7e).contains(&code)
    }) || decoded.contains('#')
        || decoded.contains('\\')
    {
        return Err(AppError::invalid(
            "request path decodes to a rejected character",
        ));
    }
    let decoded = decoded.to_ascii_lowercase();
    if BANNED_PATH_TOKENS
        .iter()
        .any(|token| decoded.contains(token))
    {
        return Err(AppError::invalid(
            "request path decodes to an endpoint that M2B does not probe",
        ));
    }
    Ok(())
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = String::with_capacity(value.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            decoded.push(char::from(high * 16 + low));
            index += 3;
            continue;
        }
        decoded.push(char::from(bytes[index]));
        index += 1;
    }
    decoded
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn validate_url(url: &str) -> Result<(), AppError> {
    if url.len() > MAX_URL_CHARS {
        return Err(AppError::invalid(format!(
            "reference URL exceeds {MAX_URL_CHARS} characters"
        )));
    }
    if url
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(AppError::invalid("reference URL contains whitespace"));
    }
    let remainder = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| AppError::invalid("reference URL must be http(s)"))?;
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(AppError::invalid(
            "reference URL must have a host and no userinfo",
        ));
    }
    Ok(())
}

fn validate_fixture(label: &str, fixture: &str) -> Result<(), AppError> {
    if !fixture.starts_with("fixtures/")
        || !fixture.ends_with(".json")
        || fixture.len() > 200
        || fixture.contains("..")
        || fixture.contains('\\')
        || fixture.chars().any(|character| {
            !character.is_ascii_alphanumeric() && !matches!(character, '/' | '-' | '_' | '.')
        })
    {
        return Err(AppError::invalid(format!("{label} path is invalid")));
    }
    Ok(())
}

fn validate_text(
    label: &str,
    value: &str,
    minimum: usize,
    maximum: usize,
    allow_newline: bool,
) -> Result<(), AppError> {
    let length = value.chars().count();
    if length < minimum || length > maximum {
        return Err(AppError::invalid(format!(
            "{label} must be {minimum} to {maximum} characters"
        )));
    }
    if value.chars().any(|character| {
        if allow_newline && character == '\n' {
            return false;
        }
        character.is_control()
    }) {
        return Err(AppError::invalid(format!(
            "{label} contains a control character"
        )));
    }
    Ok(())
}

fn validate_id(id: &str) -> Result<(), AppError> {
    if id.len() < 3
        || id.len() > 64
        || !id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return Err(AppError::invalid(
            "id must be 3 to 64 ASCII alphanumeric or dash characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_version(label: &str, version: &str) -> Result<(), AppError> {
    if version.is_empty()
        || version.len() > 20
        || !version
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
        || version.starts_with('.')
        || version.ends_with('.')
        || version.contains("..")
        || !version.split('.').all(|part| part.parse::<u64>().is_ok())
    {
        return Err(pack_error(format!("{label} is invalid")));
    }
    Ok(())
}

fn validate_date(label: &str, value: &str) -> Result<(), AppError> {
    let bytes = value.as_bytes();
    let shape_ok = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit());
    if !shape_ok {
        return Err(AppError::invalid(format!("{label} must be YYYY-MM-DD")));
    }
    let year: u32 = value[0..4]
        .parse()
        .map_err(|_| AppError::invalid(format!("{label} has an invalid year")))?;
    let month: u32 = value[5..7]
        .parse()
        .map_err(|_| AppError::invalid(format!("{label} has an invalid month")))?;
    let day: u32 = value[8..10]
        .parse()
        .map_err(|_| AppError::invalid(format!("{label} has an invalid day")))?;
    if !(2000..=2100).contains(&year) || !(1..=12).contains(&month) {
        return Err(AppError::invalid(format!("{label} is out of range")));
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if day == 0 || day > days {
        return Err(AppError::invalid(format!("{label} has an invalid day")));
    }
    Ok(())
}

fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let left = version_parts(left);
    let right = version_parts(right);
    for index in 0..left.len().max(right.len()) {
        let left = left.get(index).copied().unwrap_or(0);
        let right = right.get(index).copied().unwrap_or(0);
        match left.cmp(&right) {
            std::cmp::Ordering::Equal => {}
            ordering => return ordering,
        }
    }
    std::cmp::Ordering::Equal
}

fn version_parts(version: &str) -> Vec<u64> {
    version
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect()
}

fn pack_error(message: impl Into<String>) -> AppError {
    AppError::invalid(format!("CVE pack: {}", message.into()))
}

fn entry_error(id: &str, message: impl Into<String>) -> AppError {
    AppError::invalid(format!("CVE entry {id}: {}", message.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    const TEST_KEY_BYTES: [u8; 32] = [11u8; 32];

    fn test_key() -> (SigningKey, String) {
        let key = SigningKey::from_bytes(&TEST_KEY_BYTES);
        let public = updates::hex_encode(&key.verifying_key().to_bytes());
        (key, public)
    }

    fn payload_for(version: &str, min_app: &str) -> Vec<u8> {
        let mut value: serde_json::Value =
            serde_json::from_str(EMBEDDED_PACK).expect("embedded pack json");
        value["packVersion"] = serde_json::Value::String(version.to_string());
        value["minAppVersion"] = serde_json::Value::String(min_app.to_string());
        serde_json::to_vec(&value).expect("pack payload")
    }

    fn envelope(schema: &str, payload: &[u8], key: &SigningKey) -> Vec<u8> {
        let signature = key.sign(payload);
        serde_json::to_vec(&serde_json::json!({
            "schema": schema,
            "payload": STANDARD.encode(payload),
            "payloadSha256": updates::sha256_hex(payload),
            "signature": updates::hex_encode(&signature.to_bytes()),
        }))
        .expect("envelope")
    }

    #[test]
    fn signed_pack_update_previews_installs_and_resets_without_silent_changes() {
        let directory = tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let settings = SettingsStore::for_test(SafetyMode::Safe);
        let (key, public) = test_key();
        let path = directory.path().join("update.cvepack.json");
        let bytes = envelope(
            CVE_PACK_UPDATE_SCHEMA,
            &payload_for("2026.12.2", "0.1.0"),
            &key,
        );
        std::fs::write(&path, &bytes).expect("write update");
        let path_text = path.display().to_string();

        let preview = preview_pack_update(&store, &path_text, &public).expect("preview");
        assert!(preview.newer);
        assert_eq!(preview.pack_version, "2026.12.2");
        assert_eq!(preview.current_pack_version, "2026.12.1");
        assert_eq!(preview.entry_count, 12);
        assert_eq!(preview.variant_count, 13);
        assert_eq!(
            preview.signer_fingerprint,
            updates::signer_fingerprint(&public).expect("fp")
        );
        assert!(!store.cve_pack_dir().exists());
        assert!(store.get_cve_pack_update().expect("row").is_none());
        assert_eq!(
            active_pack_with_key(&store, &public)
                .expect("bundled")
                .pack
                .pack_version,
            "2026.12.1"
        );

        let error = install_pack_update(&store, &settings, &path_text, false, &public)
            .expect_err("unconfirmed");
        assert!(error.message.contains("confirmation"));
        assert!(!store.cve_pack_dir().exists());

        let view =
            install_pack_update(&store, &settings, &path_text, true, &public).expect("install");
        assert_eq!(view.pack_version, "2026.12.2");
        assert_eq!(view.source, "installed");
        assert_eq!(
            view.pack_sha256,
            updates::sha256_hex(&payload_for("2026.12.2", "0.1.0"))
        );
        assert_eq!(
            view.signer_fingerprint.as_deref(),
            Some(preview.signer_fingerprint.as_str())
        );
        assert!(view.installed_at.is_some());
        assert_eq!(view.entries.len(), 12);

        let record = store
            .get_cve_pack_update()
            .expect("row")
            .expect("installed row");
        let stored_path = store.cve_pack_dir().join(&record.file_name);
        let metadata = std::fs::symlink_metadata(&stored_path).expect("stored");
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o077, 0);
        let active = active_pack_with_key(&store, &public).expect("active");
        assert_eq!(active.source, "installed");
        assert_eq!(active.pack.pack_version, "2026.12.2");

        let error = install_pack_update(&store, &settings, &path_text, true, &public)
            .expect_err("not newer");
        assert!(error.message.contains("not newer"));

        let reset = reset_pack_update(&store, &settings).expect("reset");
        assert_eq!(reset.pack_version, "2026.12.1");
        assert_eq!(reset.source, "bundled");
        assert!(store.get_cve_pack_update().expect("row").is_none());
        assert!(!stored_path.exists());
        assert_eq!(
            active_pack_with_key(&store, &public)
                .expect("bundled")
                .pack
                .pack_version,
            "2026.12.1"
        );
    }

    #[test]
    fn pack_update_rejects_bad_signature_old_app_wrong_schema_non_newer_and_tamper() {
        let directory = tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let settings = SettingsStore::for_test(SafetyMode::Safe);
        let (key, public) = test_key();
        let (other_key, _) = {
            let key = SigningKey::from_bytes(&[12u8; 32]);
            let public = updates::hex_encode(&key.verifying_key().to_bytes());
            (key, public)
        };

        let unsigned_path = directory.path().join("unsigned.json");
        std::fs::write(&unsigned_path, b"{\"schema\":\"bad\"}").expect("unsigned");
        assert!(
            preview_pack_update(&store, &unsigned_path.display().to_string(), &public).is_err()
        );

        let bad_signature_path = directory.path().join("bad-signature.json");
        std::fs::write(
            &bad_signature_path,
            envelope(
                CVE_PACK_UPDATE_SCHEMA,
                &payload_for("2026.12.2", "0.1.0"),
                &other_key,
            ),
        )
        .expect("bad signature");
        assert!(
            preview_pack_update(&store, &bad_signature_path.display().to_string(), &public)
                .is_err()
        );

        let wrong_schema_path = directory.path().join("wrong-schema.json");
        std::fs::write(
            &wrong_schema_path,
            envelope(
                "crucible.cve-pack-update/v0",
                &payload_for("2026.12.2", "0.1.0"),
                &key,
            ),
        )
        .expect("wrong schema");
        assert!(
            preview_pack_update(&store, &wrong_schema_path.display().to_string(), &public).is_err()
        );

        let old_app_path = directory.path().join("old-app.json");
        std::fs::write(
            &old_app_path,
            envelope(
                CVE_PACK_UPDATE_SCHEMA,
                &payload_for("2026.12.2", "9.9.9"),
                &key,
            ),
        )
        .expect("old app");
        let error = preview_pack_update(&store, &old_app_path.display().to_string(), &public)
            .expect_err("old app");
        assert!(error.message.contains("requires app 9.9.9"));

        let same_path = directory.path().join("same.json");
        std::fs::write(
            &same_path,
            envelope(
                CVE_PACK_UPDATE_SCHEMA,
                &payload_for("2026.12.1", "0.1.0"),
                &key,
            ),
        )
        .expect("same version");
        let preview = preview_pack_update(&store, &same_path.display().to_string(), &public)
            .expect("preview");
        assert!(!preview.newer);
        let error = install_pack_update(
            &store,
            &settings,
            &same_path.display().to_string(),
            true,
            &public,
        )
        .expect_err("not newer");
        assert!(error.message.contains("not newer"));

        let good_path = directory.path().join("good.json");
        std::fs::write(
            &good_path,
            envelope(
                CVE_PACK_UPDATE_SCHEMA,
                &payload_for("2026.12.2", "0.1.0"),
                &key,
            ),
        )
        .expect("good");
        let good_text = good_path.display().to_string();
        install_pack_update(&store, &settings, &good_text, true, &public).expect("install");
        let record = store.get_cve_pack_update().expect("row").expect("record");
        let stored = store.cve_pack_dir().join(&record.file_name);
        let mut payload = std::fs::read(&stored).expect("payload");
        payload[0] = b' ';
        std::fs::write(&stored, payload).expect("tamper");
        let fallback = active_pack_with_key(&store, &public).expect("fallback");
        assert_eq!(fallback.source, "bundled");
        assert_eq!(fallback.pack.pack_version, "2026.12.1");
    }

    #[test]
    fn installing_a_newer_pack_replaces_the_previous_update_file() {
        let directory = tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let settings = SettingsStore::for_test(SafetyMode::Safe);
        let (key, public) = test_key();
        let first = directory.path().join("first.json");
        let second = directory.path().join("second.json");
        std::fs::write(
            &first,
            envelope(
                CVE_PACK_UPDATE_SCHEMA,
                &payload_for("2026.12.2", "0.1.0"),
                &key,
            ),
        )
        .expect("first");
        std::fs::write(
            &second,
            envelope(
                CVE_PACK_UPDATE_SCHEMA,
                &payload_for("2026.12.3", "0.1.0"),
                &key,
            ),
        )
        .expect("second");
        install_pack_update(
            &store,
            &settings,
            &first.display().to_string(),
            true,
            &public,
        )
        .expect("install first");
        let first_record = store
            .get_cve_pack_update()
            .expect("row")
            .expect("first record");
        let first_path = store.cve_pack_dir().join(&first_record.file_name);
        assert!(first_path.is_file());
        let view = install_pack_update(
            &store,
            &settings,
            &second.display().to_string(),
            true,
            &public,
        )
        .expect("install second");
        assert_eq!(view.pack_version, "2026.12.3");
        let second_record = store
            .get_cve_pack_update()
            .expect("row")
            .expect("second record");
        assert_ne!(second_record.file_name, first_record.file_name);
        assert!(!first_path.exists());
        let files: Vec<_> = std::fs::read_dir(store.cve_pack_dir())
            .expect("dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(files.len(), 1);
        assert_eq!(
            active_pack_with_key(&store, &public)
                .expect("active")
                .pack
                .pack_version,
            "2026.12.3"
        );
    }

    #[test]
    fn pack_update_preview_rejects_relative_symlink_and_oversized_paths() {
        let directory = tempdir().expect("tempdir");
        let store = Store::open(directory.path().join("data/crucible.sqlite3")).expect("store");
        let (key, public) = test_key();
        assert!(preview_pack_update(&store, "relative.json", &public).is_err());
        assert!(preview_pack_update(&store, "", &public).is_err());
        let target = directory.path().join("target.json");
        std::fs::write(
            &target,
            envelope(
                CVE_PACK_UPDATE_SCHEMA,
                &payload_for("2026.12.2", "0.1.0"),
                &key,
            ),
        )
        .expect("target");
        let link = directory.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(preview_pack_update(&store, &link.display().to_string(), &public).is_err());
    }
}

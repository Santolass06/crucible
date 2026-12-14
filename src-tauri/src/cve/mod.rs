use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::error::AppError;
use crate::settings::{SafetyMode, SettingsStore};
use crate::storage::{
    CveConfidence, CveEvidence, CveRunRecord, CveStatus, SCRATCH_PROJECT_ID, Store, now_millis,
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
    pub entries: Vec<CveEntry>,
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
        let mut entries: Vec<CveEntry> = self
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
            schema: self.schema.clone(),
            pack_version: self.pack_version.clone(),
            published_at: self.published_at.clone(),
            sources_fetched_at: self.sources_fetched_at.clone(),
            license: self.license.clone(),
            entries_sha256: self.entries_sha256.clone(),
            mode,
            entries,
        }
    }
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
pub fn cve_pack(settings: State<'_, SettingsStore>) -> Result<CvePackView, AppError> {
    let mode = settings.get()?.safety_mode;
    Ok(embedded_pack()?.filtered(mode))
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
    let pack = embedded_pack()?;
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

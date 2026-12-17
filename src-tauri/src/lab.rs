use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};

use crate::command::{capture_argv_blocking, capture_argv_blocking_with_input};
use crate::error::AppError;
use crate::lab_content::{
    LabContent, LabExpected, LabFile, LabManifest, LabPath, catalog, lab_contents,
    load_lab_content_dir, pinned_digest, validate_target_file_name,
};
use crate::storage::{
    LabImageRecord, LabSessionRecord, SCRATCH_PROJECT_ID, Store, create_private_dir, now_millis,
};

const PODMAN_SHORT_PATIENCE: Duration = Duration::from_secs(5);
const PODMAN_MEDIUM_PATIENCE: Duration = Duration::from_secs(30);
const PODMAN_BUILD_PATIENCE: Duration = Duration::from_secs(600);
const PODMAN_PULL_PATIENCE: Duration = Duration::from_secs(900);
const PODMAN_OUTPUT_LIMIT: usize = 256 * 1024;
const MAX_TRANSCRIPT_BYTES: usize = 256 * 1024;
const MAX_INPUT_TRANSCRIPT_BYTES: usize = 512 * 1024;
const MAX_EXPLOIT_OUTPUT_BYTES: usize = 128 * 1024;
const MAX_DETAIL_CHARS: usize = 4000;
const MAX_PROGRESS_JSON_BYTES: usize = 16 * 1024;
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(100);
const HEALTH_CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const PORT_CLOSE_PATIENCE: Duration = Duration::from_secs(3);
const PORT_CLOSE_POLL_INTERVAL: Duration = Duration::from_millis(50);
const SUBDOMAIN_NETWORK_BASE: u16 = 100;
const SUBDOMAIN_NETWORK_RANGE: u16 = 150;
const LAB_GUARD_MESSAGE: &str = "the lab runner only accepts a target inside the current lab network; public addresses, host interfaces and the default gateway are refused";

static LAB_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabHostInfo {
    pub arch: String,
    pub cpus: f64,
    pub memory_mb: u64,
    pub cpu_budget: f64,
    pub memory_budget_mb: u64,
    pub podman_version: Option<String>,
    pub podman_available: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabCatalogEntry {
    pub id: String,
    pub source: String,
    pub version: Option<String>,
    pub user_supplied_media: bool,
    pub license_notice: Option<String>,
    pub title: String,
    pub concept_id: String,
    pub track: String,
    pub tier: String,
    pub catalog_tier: u8,
    pub difficulty: String,
    pub effort: String,
    pub time_minutes: u32,
    pub recommended: bool,
    pub prerequisites: Vec<String>,
    pub cves: Vec<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub category: String,
    pub summary: String,
    pub destructive: String,
    pub crash_expected: bool,
    pub warning: Option<String>,
    pub target_kind: String,
    pub runtime_state: String,
    pub runtime_note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabPathView {
    pub id: String,
    pub name: String,
    pub track: String,
    pub description: String,
    pub labs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabCatalogView {
    pub host: LabHostInfo,
    pub labs: Vec<LabCatalogEntry>,
    pub paths: Vec<LabPathView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabImagePlan {
    pub lab_id: String,
    pub variant: String,
    pub kind: String,
    pub reference: Option<String>,
    pub digest: Option<String>,
    pub local: bool,
    pub approved: bool,
    pub base_reference: Option<String>,
    pub base_digest: Option<String>,
    pub base_local: bool,
    pub built: bool,
    pub can_pull: bool,
    pub can_start: bool,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabImagePlans {
    pub vulnerable: LabImagePlan,
    pub patched: LabImagePlan,
    pub attacker: LabImagePlan,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabDetailView {
    pub entry: LabCatalogEntry,
    pub manifest: LabManifest,
    pub expected: LabExpected,
    pub readme: String,
    pub patch: String,
    pub detect: String,
    pub exploit: String,
    pub containerfile: String,
    pub images: LabImagePlans,
    pub source: String,
    pub version: Option<String>,
    pub author: Option<String>,
    pub signature_status: Option<String>,
    pub editable: bool,
    pub user_supplied_media: bool,
    pub license_notice: Option<String>,
    pub license_acknowledged: bool,
    pub files: Vec<LabFile>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct LabProgress {
    pub briefing: bool,
    pub target_started: bool,
    pub exploit_run: bool,
    pub patched_control: bool,
    pub reset: bool,
    pub isolation_checked: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabRuntimeLimits {
    pub cpus: f64,
    pub memory_mb: u32,
    pub pids: u32,
    pub nofile: u32,
    pub disk_mb: u32,
    pub runtime_max_sec: u64,
    pub stop_timeout_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabSessionView {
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
    pub limits: LabRuntimeLimits,
    pub transcript: String,
    pub progress: LabProgress,
    pub result_detail: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub reset_at: Option<i64>,
    pub replayed_from: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabIsolationReport {
    pub session_id: String,
    pub gateway_blocked: bool,
    pub public_blocked: bool,
    pub metadata_blocked: bool,
    pub dns_blocked: bool,
    pub caps_dropped: bool,
    pub no_host_mounts: bool,
    pub no_podman_socket: bool,
    pub no_privileged: bool,
    pub no_host_network: bool,
    pub loopback_published: bool,
    pub memory_limited: bool,
    pub pids_limited: bool,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabCleanupReport {
    pub containers_removed: usize,
    pub networks_removed: usize,
    pub volumes_removed: usize,
    pub ports_closed: bool,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabOrphanReport {
    pub containers_removed: usize,
    pub networks_removed: usize,
    pub volumes_removed: usize,
    pub sessions_marked: usize,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct CleanupTarget {
    session_id: String,
    container_name: String,
    network_name: String,
    nft_table: String,
    target_port: u16,
}

struct CleanupOutcome {
    ports_closed: bool,
    containers_gone: bool,
    network_gone: bool,
    volumes_gone: bool,
}

fn guard_error() -> AppError {
    AppError::invalid(LAB_GUARD_MESSAGE)
}

pub fn host_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

fn host_cpus() -> f64 {
    std::thread::available_parallelism()
        .map(|value| value.get() as f64)
        .unwrap_or(1.0)
}

fn parse_mem_total_mb(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok())?;
            return Some(kb / 1024);
        }
    }
    None
}

fn host_memory_mb() -> u64 {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|content| parse_mem_total_mb(&content))
        .unwrap_or(0)
}

fn cpu_budget(cpus: f64) -> f64 {
    (cpus * 0.75 * 100.0).floor() / 100.0
}

fn memory_budget_mb(memory_mb: u64) -> u64 {
    memory_mb * 3 / 4
}

pub fn podman_binary() -> Result<PathBuf, AppError> {
    let candidate = which::which("podman").map_err(|_| {
        AppError::new("rootless Podman is not installed; install Podman 5 or newer")
    })?;
    let canonical = fs::canonicalize(&candidate)
        .map_err(|error| AppError::new(format!("failed to resolve podman: {error}")))?;
    if !crate::tools::trusted_binary(&canonical) {
        return Err(AppError::new(
            "podman binary is not trusted (must be an executable not writable by group or others)",
        ));
    }
    Ok(canonical)
}

fn podman_version(podman: &Path) -> Option<String> {
    let captured =
        capture_argv_blocking(podman, &["--version"], PODMAN_SHORT_PATIENCE, 4096).ok()?;
    if captured.timed_out || captured.exit_code != Some(0) {
        return None;
    }
    let text = String::from_utf8_lossy(&captured.stdout);
    let version = text.split_whitespace().last()?.to_string();
    if version.is_empty() || version.len() > 32 {
        return None;
    }
    Some(version)
}

fn podman_major(version: &str) -> Option<u32> {
    version
        .split(|character: char| !character.is_ascii_digit())
        .find(|part| !part.is_empty())
        .and_then(|part| part.parse::<u32>().ok())
}

pub fn host_info(podman: Option<&Path>) -> LabHostInfo {
    let cpus = host_cpus().max(1.0);
    let memory_mb = host_memory_mb();
    let version = podman.and_then(podman_version);
    LabHostInfo {
        arch: host_arch(),
        cpus,
        memory_mb,
        cpu_budget: cpu_budget(cpus),
        memory_budget_mb: memory_budget_mb(memory_mb),
        podman_available: podman.is_some() && version.is_some(),
        podman_version: version,
    }
}

fn runtime_state(host: &LabHostInfo) -> (String, String) {
    match host.podman_version.as_deref() {
        None => (
            "runtime-missing".to_string(),
            "Rootless Podman 5 or newer is required. Install podman with your package manager."
                .to_string(),
        ),
        Some(version) if podman_major(version).is_none_or(|major| major < 5) => (
            "runtime-outdated".to_string(),
            format!("Podman 5 or newer is required; found {version}."),
        ),
        Some(version) => (
            "ready".to_string(),
            format!("Rootless Podman {version} is available."),
        ),
    }
}

fn entry_from_manifest(
    manifest: &LabManifest,
    host: &LabHostInfo,
    source: &str,
    version: Option<&str>,
) -> Option<LabCatalogEntry> {
    if !manifest.target.arch.iter().any(|arch| arch == &host.arch) {
        return None;
    }
    if manifest.limits.cpus > host.cpu_budget
        || manifest.limits.min_cpus > host.cpu_budget
        || u64::from(manifest.limits.memory_mb) >= host.memory_budget_mb
        || u64::from(manifest.limits.min_memory_mb) >= host.memory_budget_mb
    {
        return None;
    }
    let (state, note) = runtime_state(host);
    Some(LabCatalogEntry {
        id: manifest.id.clone(),
        source: source.to_string(),
        version: version.map(str::to_string),
        user_supplied_media: manifest.requires.user_supplied_media,
        license_notice: manifest.requires.license_notice.clone(),
        title: manifest.title.clone(),
        concept_id: manifest.concept_id.clone(),
        track: manifest.track.clone(),
        tier: manifest.tier.clone(),
        catalog_tier: manifest.catalog_tier,
        difficulty: manifest.difficulty.clone(),
        effort: manifest.effort.clone(),
        time_minutes: manifest.time_minutes,
        recommended: manifest.recommended,
        prerequisites: manifest.prerequisites.clone(),
        cves: manifest.cves.clone(),
        cvss: manifest.cvss,
        kev: manifest.kev,
        category: manifest.category.clone(),
        summary: manifest.summary.clone(),
        destructive: manifest.destructive.clone(),
        crash_expected: manifest.crash_expected,
        warning: manifest.warning.clone(),
        target_kind: manifest.target.kind.clone(),
        runtime_state: state,
        runtime_note: note,
    })
}

pub fn find_embedded_content(lab_id: &str) -> Result<LabContent, AppError> {
    lab_contents()?
        .into_iter()
        .find(|lab| lab.manifest.id == lab_id)
        .ok_or_else(|| AppError::invalid(format!("unknown lab: {lab_id}")))
}

fn installed_lab_contents(store: &Store) -> Result<Vec<LabContent>, AppError> {
    let records = store.list_lab_packages()?;
    let mut seen = std::collections::BTreeSet::new();
    let mut contents = Vec::new();
    for record in records {
        if !seen.insert(record.lab_id.clone()) {
            continue;
        }
        let root = store
            .data_dir()
            .join("lab")
            .join("installed")
            .join(&record.lab_id)
            .join(&record.version);
        let content = load_lab_content_dir(
            &root,
            &record.lab_id,
            &record.source,
            Some(record.version.clone()),
            Some(record.author.clone()),
            Some(record.signature_status.clone()),
        )?;
        contents.push(content);
    }
    Ok(contents)
}

pub fn all_lab_contents(store: &Store) -> Result<Vec<LabContent>, AppError> {
    let mut contents = lab_contents()?;
    for content in installed_lab_contents(store)? {
        if contents
            .iter()
            .any(|existing| existing.manifest.id == content.manifest.id)
        {
            return Err(AppError::invalid(format!(
                "installed lab {} conflicts with a bundled lab",
                content.manifest.id
            )));
        }
        contents.push(content);
    }
    Ok(contents)
}

pub fn find_content(store: &Store, lab_id: &str) -> Result<LabContent, AppError> {
    if let Some(content) = lab_contents()?
        .into_iter()
        .find(|lab| lab.manifest.id == lab_id)
    {
        return Ok(content);
    }
    installed_lab_contents(store)?
        .into_iter()
        .find(|lab| lab.manifest.id == lab_id)
        .ok_or_else(|| AppError::invalid(format!("unknown lab: {lab_id}")))
}

pub fn catalog_view(store: &Store, podman: Option<&Path>) -> Result<LabCatalogView, AppError> {
    let host = host_info(podman);
    let contents = all_lab_contents(store)?;
    let mut labs = Vec::new();
    for content in &contents {
        if let Some(entry) = entry_from_manifest(
            &content.manifest,
            &host,
            &content.source,
            content.version.as_deref(),
        ) {
            labs.push(entry);
        }
    }
    let paths = catalog()?
        .paths
        .into_iter()
        .filter_map(|path: LabPath| {
            let labs: Vec<String> = path
                .labs
                .into_iter()
                .filter(|lab_id| {
                    labs.iter()
                        .any(|entry: &LabCatalogEntry| &entry.id == lab_id)
                })
                .collect();
            if labs.is_empty() {
                None
            } else {
                Some(LabPathView {
                    id: path.id,
                    name: path.name,
                    track: path.track,
                    description: path.description,
                    labs,
                })
            }
        })
        .collect();
    Ok(LabCatalogView { host, labs, paths })
}

fn podman_capture<S: AsRef<std::ffi::OsStr>>(
    podman: &Path,
    args: &[S],
    patience: Duration,
    limit: usize,
) -> Result<crate::command::Captured, AppError> {
    capture_argv_blocking(podman, args, patience, limit)
}

fn captured_text(captured: &crate::command::Captured) -> String {
    let mut text = String::from_utf8_lossy(&captured.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&captured.stderr).trim().to_string();
    if !stderr.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&stderr);
    }
    text
}

fn ensure_podman_ok(captured: &crate::command::Captured, action: &str) -> Result<String, AppError> {
    if captured.timed_out {
        return Err(AppError::new(format!("podman {action} timed out")));
    }
    if captured.exit_code != Some(0) {
        let detail = captured_text(captured);
        return Err(AppError::new(format!(
            "podman {action} failed (exit {:?}): {}",
            captured.exit_code,
            detail.chars().take(400).collect::<String>()
        )));
    }
    Ok(String::from_utf8_lossy(&captured.stdout).trim().to_string())
}

fn podman_image_exists(podman: &Path, reference: &str) -> Result<bool, AppError> {
    let captured = podman_capture(
        podman,
        &["image", "exists", reference],
        PODMAN_SHORT_PATIENCE,
        4096,
    )?;
    if captured.timed_out {
        return Err(AppError::new("podman image exists timed out"));
    }
    Ok(captured.exit_code == Some(0))
}

fn is_approved(store: &Store, reference: &str, digest: &str) -> bool {
    store
        .get_lab_image(reference)
        .ok()
        .flatten()
        .is_some_and(|record| record.digest == digest)
}

fn build_tag(slug: &str, variant: &str) -> String {
    format!("localhost/crucible-lab-{slug}-{variant}:local")
}

fn image_plan_for(
    store: &Store,
    podman: Option<&Path>,
    content: &LabContent,
    variant: &str,
) -> Result<LabImagePlan, AppError> {
    let manifest = &content.manifest;
    let target = &manifest.target;
    let lab_id = manifest.id.clone();
    let user_supplied = manifest.requires.user_supplied_media;
    if variant == "attacker" {
        let reference = manifest.attacker.image.clone();
        let digest = pinned_digest(&reference)
            .ok_or_else(|| AppError::invalid("attacker image is not digest-pinned"))?;
        let local = match podman {
            Some(podman) => podman_image_exists(podman, &reference)?,
            None => false,
        };
        let approved = is_approved(store, &reference, &digest);
        return Ok(LabImagePlan {
            lab_id,
            variant: variant.to_string(),
            kind: "image".to_string(),
            reference: Some(reference.clone()),
            digest: Some(digest.clone()),
            local,
            approved,
            base_reference: None,
            base_digest: None,
            base_local: false,
            built: false,
            can_pull: !local,
            can_start: local,
            note: if local {
                "Attacker image is local.".to_string()
            } else {
                "Attacker image is not local; review the pinned digest and approve the pull."
                    .to_string()
            },
        });
    }
    if !matches!(variant, "vulnerable" | "patched") {
        return Err(AppError::invalid(format!("unknown lab variant: {variant}")));
    }
    match target.kind.as_str() {
        "image" => {
            let reference = if variant == "vulnerable" {
                target.image.clone()
            } else {
                target.patched_image.clone()
            };
            let Some(reference) = reference else {
                let recipe = target
                    .patched_recipe
                    .clone()
                    .unwrap_or_else(|| "patch.md".to_string());
                return Ok(LabImagePlan {
                    lab_id,
                    variant: variant.to_string(),
                    kind: "image".to_string(),
                    reference: None,
                    digest: None,
                    local: false,
                    approved: false,
                    base_reference: None,
                    base_digest: None,
                    base_local: false,
                    built: false,
                    can_pull: false,
                    can_start: false,
                    note: format!(
                        "No pinned patched image is published for this lab; build the patched control from {recipe} and pin it by digest."
                    ),
                });
            };
            let digest = pinned_digest(&reference)
                .ok_or_else(|| AppError::invalid("target image is not digest-pinned"))?;
            let local = match podman {
                Some(podman) => podman_image_exists(podman, &reference)?,
                None => false,
            };
            let approved = is_approved(store, &reference, &digest);
            let can_pull = !local && !user_supplied && manifest.licenses.redistributable;
            Ok(LabImagePlan {
                lab_id,
                variant: variant.to_string(),
                kind: "image".to_string(),
                reference: Some(reference),
                digest: Some(digest),
                local,
                approved,
                base_reference: None,
                base_digest: None,
                base_local: false,
                built: false,
                can_pull,
                can_start: local,
                note: if user_supplied {
                    if local {
                        "User-supplied licensed image is local; starting still requires the licence acknowledgement.".to_string()
                    } else {
                        "User-supplied licensed media: load this pinned image from your own media; Crucible never pulls or redistributes it.".to_string()
                    }
                } else if local {
                    "Pinned image is local.".to_string()
                } else if approved {
                    "Pull was approved; the image is not local yet.".to_string()
                } else {
                    "Image is not local; review the pinned digest and approve the pull.".to_string()
                },
            })
        }
        "build" => {
            let base = if variant == "patched" {
                target
                    .patched_base_image
                    .clone()
                    .or_else(|| target.base_image.clone())
            } else {
                target.base_image.clone()
            }
            .ok_or_else(|| AppError::invalid("build lab is missing baseImage"))?;
            let base_digest = pinned_digest(&base)
                .ok_or_else(|| AppError::invalid("base image is not digest-pinned"))?;
            let tag = build_tag(&manifest.id, variant);
            let base_local = match podman {
                Some(podman) => podman_image_exists(podman, &base)?,
                None => false,
            };
            let built = match podman {
                Some(podman) => podman_image_exists(podman, &tag)?,
                None => false,
            };
            let approved = is_approved(store, &base, &base_digest);
            Ok(LabImagePlan {
                lab_id,
                variant: variant.to_string(),
                kind: "build".to_string(),
                reference: Some(tag),
                digest: None,
                local: built,
                approved,
                base_reference: Some(base.clone()),
                base_digest: Some(base_digest),
                base_local,
                built,
                can_pull: !base_local,
                can_start: built || base_local,
                note: if built {
                    "Locally built image is cached.".to_string()
                } else if base_local {
                    "Pinned base image is local; start builds this variant offline with --pull=never."
                        .to_string()
                } else {
                    "Pinned base image is not local; review the digest and approve the pull before building."
                        .to_string()
                },
            })
        }
        _ => Err(AppError::invalid("unsupported lab target kind")),
    }
}

pub fn image_plan(
    store: &Store,
    podman: Option<&Path>,
    lab_id: &str,
    variant: &str,
) -> Result<LabImagePlan, AppError> {
    let content = find_content(store, lab_id)?;
    image_plan_for(store, podman, &content, variant)
}

pub fn pull_image(
    store: &Store,
    podman: &Path,
    lab_id: &str,
    variant: &str,
    digest: &str,
    confirmed: bool,
) -> Result<LabImagePlan, AppError> {
    if !confirmed {
        return Err(AppError::invalid(
            "image pull requires explicit confirmation after reviewing the pinned digest",
        ));
    }
    let content = find_content(store, lab_id)?;
    if content.manifest.requires.user_supplied_media || !content.manifest.licenses.redistributable {
        return Err(AppError::invalid(
            "user-supplied licensed media is never pulled or redistributed; load the pinned image locally",
        ));
    }
    let plan = image_plan_for(store, Some(podman), &content, variant)?;
    if plan.kind == "build" {
        let Some(base) = plan.base_reference.clone() else {
            return Err(AppError::invalid("build lab has no base image"));
        };
        let Some(expected_digest) = plan.base_digest.clone() else {
            return Err(AppError::invalid(
                "this lab variant has no pinned base digest to approve",
            ));
        };
        if digest != expected_digest {
            return Err(AppError::invalid(
                "the approved digest does not match the pinned base digest",
            ));
        }
        if pinned_digest(&base).as_deref() != Some(digest) {
            return Err(AppError::invalid("base image digest mismatch"));
        }
        let captured = podman_capture(
            podman,
            &["pull", &base],
            PODMAN_PULL_PATIENCE,
            PODMAN_OUTPUT_LIMIT,
        )?;
        ensure_podman_ok(&captured, "pull")?;
        if !podman_image_exists(podman, &base)? {
            return Err(AppError::new(
                "podman pull succeeded but the base image is not local",
            ));
        }
        store.approve_lab_image(&LabImageRecord {
            image_ref: base,
            digest: digest.to_string(),
            approved_at: now_millis(),
        })?;
        return image_plan_for(store, Some(podman), &content, variant);
    }
    let Some(reference) = plan.reference.clone() else {
        return Err(AppError::invalid(
            "this lab variant has no pinned image to pull",
        ));
    };
    let Some(expected_digest) = plan.digest.clone() else {
        return Err(AppError::invalid(
            "this lab variant has no pinned digest to approve",
        ));
    };
    if digest != expected_digest {
        return Err(AppError::invalid(
            "the approved digest does not match the pinned manifest digest",
        ));
    }
    if pinned_digest(&reference).as_deref() != Some(digest) {
        return Err(AppError::invalid("image reference digest mismatch"));
    }
    let captured = podman_capture(
        podman,
        &["pull", &reference],
        PODMAN_PULL_PATIENCE,
        PODMAN_OUTPUT_LIMIT,
    )?;
    ensure_podman_ok(&captured, "pull")?;
    if !podman_image_exists(podman, &reference)? {
        return Err(AppError::new(
            "podman pull succeeded but the image is not local",
        ));
    }
    store.approve_lab_image(&LabImageRecord {
        image_ref: reference,
        digest: digest.to_string(),
        approved_at: now_millis(),
    })?;
    image_plan_for(store, Some(podman), &content, variant)
}

fn view_from_record(record: LabSessionRecord) -> LabSessionView {
    let limits =
        serde_json::from_str::<LabRuntimeLimits>(&record.limits_json).unwrap_or(LabRuntimeLimits {
            cpus: 0.5,
            memory_mb: 128,
            pids: 64,
            nofile: 512,
            disk_mb: 64,
            runtime_max_sec: 600,
            stop_timeout_sec: 2,
        });
    let progress = serde_json::from_str::<LabProgress>(&record.progress_json).unwrap_or_default();
    LabSessionView {
        id: record.id,
        project_id: record.project_id,
        lab_id: record.lab_id,
        variant: record.variant,
        run_id: record.run_id,
        status: record.status,
        result: record.result,
        network_name: record.network_name,
        container_name: record.container_name,
        nft_table: record.nft_table,
        image_ref: record.image_ref,
        subnet: record.subnet,
        target_ip: record.target_ip,
        target_host: record.target_host,
        target_port: record.target_port,
        limits,
        transcript: record.transcript,
        progress,
        result_detail: record.result_detail,
        created_at: record.created_at,
        updated_at: record.updated_at,
        reset_at: record.reset_at,
        replayed_from: record.replayed_from,
    }
}

fn progress_json(progress: &LabProgress) -> Result<String, AppError> {
    let text = serde_json::to_string(progress)
        .map_err(|error| AppError::new(format!("failed to serialize lab progress: {error}")))?;
    if text.len() > MAX_PROGRESS_JSON_BYTES {
        return Err(AppError::invalid("lab progress is too large"));
    }
    Ok(text)
}

fn limits_json(limits: &LabRuntimeLimits) -> Result<String, AppError> {
    serde_json::to_string(limits)
        .map_err(|error| AppError::new(format!("failed to serialize lab limits: {error}")))
}

fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32), AppError> {
    let (address, prefix) = cidr.split_once('/').ok_or_else(guard_error)?;
    let address: Ipv4Addr = address.parse().map_err(|_| guard_error())?;
    let prefix: u32 = prefix.parse().map_err(|_| guard_error())?;
    if !(8..=30).contains(&prefix) {
        return Err(guard_error());
    }
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(address) & mask;
    Ok((network, mask))
}

fn is_private_ipv4(address: Ipv4Addr) -> bool {
    let raw = u32::from(address);
    let octets = address.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 169 && octets[1] == 254)
        || raw == 0
}

pub fn validate_lab_target(
    target: &str,
    network_cidr: &str,
    host_names: &[String],
    host_ips: &[Ipv4Addr],
    default_gateway: Option<Ipv4Addr>,
) -> Result<Ipv4Addr, AppError> {
    if target.is_empty()
        || target.len() > 64
        || target
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(guard_error());
    }
    if host_names
        .iter()
        .any(|name| name.eq_ignore_ascii_case(target))
    {
        return Err(guard_error());
    }
    let address: Ipv4Addr = target.parse().map_err(|_| guard_error())?;
    if !is_private_ipv4(address)
        || address.is_loopback()
        || address.is_multicast()
        || address.is_broadcast()
    {
        return Err(guard_error());
    }
    if host_ips.contains(&address) || default_gateway == Some(address) {
        return Err(guard_error());
    }
    let (network, mask) = parse_ipv4_cidr(network_cidr)?;
    let raw = u32::from(address);
    if raw & mask != network {
        return Err(guard_error());
    }
    if raw == network {
        return Err(guard_error());
    }
    let broadcast = network | !mask;
    if raw == broadcast {
        return Err(guard_error());
    }
    Ok(address)
}

fn host_interface_names() -> Vec<String> {
    fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_fib_trie_addresses(content: &str) -> Vec<Ipv4Addr> {
    let lines: Vec<&str> = content.lines().collect();
    let mut addresses = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if line.contains("/32 host LOCAL")
            && index > 0
            && let Some((_, candidate)) = lines[index - 1].split_once("|-- ")
            && let Ok(address) = candidate.trim().parse::<Ipv4Addr>()
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }
    addresses
}

fn host_ipv4_addresses() -> Vec<Ipv4Addr> {
    fs::read_to_string("/proc/net/fib_trie")
        .map(|content| parse_fib_trie_addresses(&content))
        .unwrap_or_default()
}

fn parse_proc_route_default_gateway(content: &str) -> Option<Ipv4Addr> {
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if fields[1] == "00000000" {
            let raw = u32::from_str_radix(fields[2], 16).ok()?;
            let bytes = raw.to_le_bytes();
            return Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
        }
    }
    None
}

fn default_gateway() -> Option<Ipv4Addr> {
    fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|content| parse_proc_route_default_gateway(&content))
}

fn validate_live_target(address: Ipv4Addr, subnet: &str) -> Result<Ipv4Addr, AppError> {
    validate_lab_target(
        &address.to_string(),
        subnet,
        &host_interface_names(),
        &host_ipv4_addresses(),
        default_gateway(),
    )
}

fn parse_podman_port_output(output: &str) -> Result<u16, AppError> {
    let line = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| AppError::new("podman did not report a published port"))?;
    let line = line.split_whitespace().next().unwrap_or(line);
    let line = line.strip_suffix("/tcp").unwrap_or(line);
    let (host, port) = line
        .rsplit_once(':')
        .ok_or_else(|| AppError::new("podman port output could not be parsed"))?;
    if host != "127.0.0.1" {
        return Err(AppError::new(format!(
            "lab port must be published on loopback only, got {host}"
        )));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| AppError::new("podman port number is invalid"))?;
    if port == 0 {
        return Err(AppError::new("podman reported port 0"));
    }
    Ok(port)
}

fn fresh_nonce() -> Result<String, AppError> {
    let mut bytes = [0u8; 8];
    let mut file = fs::File::open("/dev/urandom")?;
    file.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn fresh_token() -> Result<String, AppError> {
    let mut bytes = [0u8; 16];
    let mut file = fs::File::open("/dev/urandom")?;
    file.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn next_lab_id(at: i64) -> String {
    format!(
        "lab-{at:x}-{:x}",
        LAB_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn next_run_id(at: i64) -> String {
    format!(
        "lab-run-{at:x}-{:x}",
        LAB_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn host_route_subnets() -> Vec<u32> {
    let mut subnets = Vec::new();
    let Ok(content) = fs::read_to_string("/proc/net/route") else {
        return subnets;
    };
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let Ok(destination) = u32::from_str_radix(fields[1], 16) else {
            continue;
        };
        let Ok(mask) = u32::from_str_radix(fields[7], 16) else {
            continue;
        };
        if mask == 0 {
            continue;
        }
        let destination = u32::from_le(destination) & u32::from_le(mask);
        let mask = u32::from_le(mask);
        subnets.push(destination);
        let _ = mask;
    }
    subnets
}

fn candidate_subnets() -> Vec<String> {
    let used = host_route_subnets();
    let mut candidates = Vec::new();
    for octet in SUBDOMAIN_NETWORK_BASE..(SUBDOMAIN_NETWORK_BASE + SUBDOMAIN_NETWORK_RANGE) {
        let network = u32::from(Ipv4Addr::new(10, 42, octet as u8, 0));
        let overlaps = used.iter().any(|existing| {
            let existing_24 = existing & 0xffffff00;
            existing_24 == network
        });
        if !overlaps {
            candidates.push(format!("10.42.{octet}.0/24"));
        }
    }
    candidates
}

fn network_conflict_message(message: &str) -> bool {
    let lowered = message.to_ascii_lowercase();
    ["already exists", "already used", "overlap", "conflict"]
        .iter()
        .any(|needle| lowered.contains(needle))
}

fn extract_target_ip(inspect: &serde_json::Value, network: &str) -> Result<Ipv4Addr, AppError> {
    let networks = inspect
        .get("NetworkSettings")
        .and_then(|value| value.get("Networks"))
        .and_then(|value| value.as_object())
        .ok_or_else(|| AppError::new("container inspect is missing network settings"))?;
    let entry = networks
        .get(network)
        .ok_or_else(|| AppError::new("container is not attached to the lab network"))?;
    let address = entry
        .get("IPAddress")
        .and_then(|value| value.as_str())
        .ok_or_else(|| AppError::new("container inspect is missing the target IP"))?;
    address
        .parse::<Ipv4Addr>()
        .map_err(|_| AppError::new("container target IP is invalid"))
}

fn inspect_fields_guard(
    inspect: &serde_json::Value,
    network: &str,
    container_port: u16,
    memory_mb: u32,
    pids: u32,
) -> Result<(), AppError> {
    let host_config = inspect
        .get("HostConfig")
        .ok_or_else(|| AppError::new("container inspect is missing HostConfig"))?;
    if host_config
        .get("Privileged")
        .and_then(|value| value.as_bool())
        .unwrap_or(true)
    {
        return Err(AppError::invalid("lab target must never be privileged"));
    }
    let network_mode = host_config
        .get("NetworkMode")
        .and_then(|value| value.as_str())
        .unwrap_or("host");
    if network_mode == "host" || network_mode.starts_with("container:") || network_mode == "none" {
        return Err(AppError::invalid("lab target must use its lab network"));
    }
    let networks = inspect
        .get("NetworkSettings")
        .and_then(|value| value.get("Networks"))
        .and_then(|value| value.as_object())
        .ok_or_else(|| AppError::new("container inspect is missing NetworkSettings.Networks"))?;
    if networks.len() != 1 || !networks.contains_key(network) {
        return Err(AppError::invalid(
            "lab target must be attached only to the current lab network",
        ));
    }
    let cap_add = host_config
        .get("CapAdd")
        .and_then(|value| value.as_array())
        .map(|items| items.len())
        .unwrap_or(0);
    if cap_add != 0 {
        return Err(AppError::invalid("lab target must not add capabilities"));
    }
    let cap_drop = host_config
        .get("CapDrop")
        .and_then(|value| value.as_array())
        .map(|items| items.len())
        .unwrap_or(0);
    if cap_drop == 0 {
        return Err(AppError::invalid("lab target must drop capabilities"));
    }
    let security_opts = host_config
        .get("SecurityOpt")
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .any(|item| item.starts_with("no-new-privileges"))
        })
        .unwrap_or(false);
    if !security_opts {
        return Err(AppError::invalid("lab target must set no-new-privileges"));
    }
    let memory = host_config
        .get("Memory")
        .and_then(|value| value.as_i64())
        .unwrap_or(0);
    let memory_swap = host_config
        .get("MemorySwap")
        .and_then(|value| value.as_i64())
        .unwrap_or(-1);
    let expected_bytes = i64::from(memory_mb) * 1024 * 1024;
    if memory != expected_bytes || memory_swap != expected_bytes {
        return Err(AppError::invalid(
            "lab target memory limit is missing or swap is not disabled",
        ));
    }
    let pids_limit = host_config
        .get("PidsLimit")
        .and_then(|value| value.as_i64())
        .unwrap_or(0);
    if pids_limit != i64::from(pids) {
        return Err(AppError::invalid(
            "lab target PID limit does not match the manifest",
        ));
    }
    let mounts = inspect
        .get("Mounts")
        .and_then(|value| value.as_array())
        .map(|items| items.len())
        .unwrap_or(0);
    let binds = host_config
        .get("Binds")
        .and_then(|value| value.as_array())
        .map(|items| items.len())
        .unwrap_or(0);
    if mounts != 0 || binds != 0 {
        return Err(AppError::invalid("lab target must have no host mounts"));
    }
    let devices = host_config
        .get("Devices")
        .and_then(|value| value.as_array())
        .map(|items| items.len())
        .unwrap_or(0);
    if devices != 0 {
        return Err(AppError::invalid("lab target must not map host devices"));
    }
    let port_key = format!("{container_port}/tcp");
    let bindings = host_config
        .get("PortBindings")
        .and_then(|value| value.get(&port_key))
        .and_then(|value| value.as_array())
        .ok_or_else(|| AppError::invalid("lab target publish binding is missing"))?;
    if bindings
        .iter()
        .any(|binding| binding.get("HostIp").and_then(|value| value.as_str()) != Some("127.0.0.1"))
    {
        return Err(AppError::invalid(
            "lab target port must be published on 127.0.0.1 only",
        ));
    }
    Ok(())
}

fn container_running(inspect: &serde_json::Value) -> bool {
    inspect
        .get("State")
        .and_then(|value| value.get("Running"))
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn podman_inspect(podman: &Path, container: &str) -> Result<serde_json::Value, AppError> {
    let captured = podman_capture(
        podman,
        &["inspect", container],
        PODMAN_MEDIUM_PATIENCE,
        PODMAN_OUTPUT_LIMIT,
    )?;
    let text = ensure_podman_ok(&captured, "inspect")?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| AppError::new(format!("podman inspect output is invalid: {error}")))?;
    value
        .as_array()
        .and_then(|items| items.first())
        .cloned()
        .ok_or_else(|| AppError::new("podman inspect returned no container"))
}

fn health_check(host: &str, port: u16, health: &crate::lab_content::LabHealthSpec) -> bool {
    let address = SocketAddr::V4(SocketAddrV4::new(
        host.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::LOCALHOST),
        port,
    ));
    let Ok(mut stream) = TcpStream::connect_timeout(&address, HEALTH_CONNECT_TIMEOUT) else {
        return false;
    };
    if health.health_type == "tcp" {
        return true;
    }
    let _ = stream.set_read_timeout(Some(HEALTH_CONNECT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HEALTH_CONNECT_TIMEOUT));
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUser-Agent: Crucible/{}\r\nConnection: close\r\n\r\n",
        health.path,
        port,
        env!("CARGO_PKG_VERSION")
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let _ = stream.flush();
    let mut buffer = [0u8; 512];
    let Ok(read) = stream.read(&mut buffer) else {
        return false;
    };
    if read == 0 {
        return false;
    }
    let text = String::from_utf8_lossy(&buffer[..read]);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok());
    status == Some(health.expect_status)
}

fn wait_for_health(
    podman: &Path,
    container: &str,
    port: u16,
    health: &crate::lab_content::LabHealthSpec,
) -> Result<(), AppError> {
    let deadline = Instant::now() + Duration::from_secs(health.timeout_sec);
    let mut polls = 0u32;
    loop {
        if health_check("127.0.0.1", port, health) {
            return Ok(());
        }
        polls = polls.saturating_add(1);
        if polls.is_multiple_of(10) {
            let inspect = podman_inspect(podman, container)?;
            if !container_running(&inspect) {
                let logs = podman_logs_tail(podman, container);
                return Err(AppError::new(format!(
                    "lab target exited before becoming healthy: {logs}"
                )));
            }
        }
        if Instant::now() >= deadline {
            let logs = podman_logs_tail(podman, container);
            return Err(AppError::new(format!(
                "lab target did not become healthy within {} s: {logs}",
                health.timeout_sec
            )));
        }
        std::thread::park_timeout(HEALTH_POLL_INTERVAL);
    }
}

fn podman_logs_tail(podman: &Path, container: &str) -> String {
    podman_capture(
        podman,
        &["logs", "--tail", "40", container],
        PODMAN_SHORT_PATIENCE,
        16 * 1024,
    )
    .map(|captured| {
        captured_text(&captured)
            .chars()
            .take(MAX_DETAIL_CHARS)
            .collect()
    })
    .unwrap_or_default()
}

fn materialize_build_context(content: &LabContent, root: &Path) -> Result<PathBuf, AppError> {
    create_private_dir(root)?;
    let mut containerfile = None;
    for file in &content.target_files {
        if !validate_target_file_name(&file.name) {
            return Err(AppError::invalid("target file name is unsafe"));
        }
        let path = root.join(&file.name);
        if let Some(parent) = path.parent() {
            create_private_dir(parent)?;
        }
        let mut handle = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        crate::storage::set_private_file_permissions(&path)?;
        handle.write_all(file.content.as_bytes())?;
        handle.sync_all()?;
        if file.name == "Containerfile" {
            containerfile = Some(path);
        }
    }
    containerfile.ok_or_else(|| AppError::invalid("lab build context has no Containerfile"))
}

fn build_target_image(
    store: &Store,
    podman: &Path,
    content: &LabContent,
    variant: &str,
) -> Result<String, AppError> {
    let manifest = &content.manifest;
    let base_owned = if variant == "patched" {
        manifest
            .target
            .patched_base_image
            .clone()
            .or_else(|| manifest.target.base_image.clone())
    } else {
        manifest.target.base_image.clone()
    };
    let base = base_owned
        .as_deref()
        .ok_or_else(|| AppError::invalid("build lab is missing baseImage"))?;
    if !podman_image_exists(podman, base)? {
        let digest = pinned_digest(base).unwrap_or_default();
        return Err(AppError::invalid(format!(
            "pinned base image is not local; review digest {digest} and approve the pull before building"
        )));
    }
    let build_args = if variant == "vulnerable" {
        manifest.target.build_args.as_ref()
    } else {
        manifest.target.patched_build_args.as_ref()
    }
    .ok_or_else(|| AppError::invalid("build lab is missing build arguments"))?;
    let tag = build_tag(&manifest.id, variant);
    let root = store
        .data_dir()
        .join("lab")
        .join("build")
        .join(format!("{}-{variant}", manifest.id));
    if root.exists() {
        let _ = fs::remove_dir_all(&root);
    }
    let containerfile = materialize_build_context(content, &root)?;
    let mut args: Vec<String> = vec![
        "build".to_string(),
        "--no-cache".to_string(),
        "--pull=never".to_string(),
        "-t".to_string(),
        tag.clone(),
        "-f".to_string(),
        containerfile.to_string_lossy().into_owned(),
    ];
    if manifest.target.patched_base_image.is_some() {
        args.push("--build-arg".to_string());
        args.push(format!("BASE_IMAGE={base}"));
    }
    for (key, value) in build_args {
        args.push("--build-arg".to_string());
        args.push(format!("{key}={value}"));
    }
    args.push(root.to_string_lossy().into_owned());
    let captured = podman_capture(podman, &args, PODMAN_BUILD_PATIENCE, PODMAN_OUTPUT_LIMIT);
    let _ = fs::remove_dir_all(&root);
    let captured = captured?;
    ensure_podman_ok(&captured, "build")?;
    if !podman_image_exists(podman, &tag)? {
        return Err(AppError::new(
            "podman build succeeded but the local image is missing",
        ));
    }
    Ok(tag)
}

fn network_gateway(podman: &Path, network: &str) -> Option<Ipv4Addr> {
    let captured = podman_capture(
        podman,
        &["network", "inspect", network],
        PODMAN_SHORT_PATIENCE,
        64 * 1024,
    )
    .ok()?;
    if captured.exit_code != Some(0) || captured.timed_out {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&captured.stdout).ok()?;
    let first = value.as_array()?.first()?;
    let subnets = first.get("subnets")?.as_array()?;
    for subnet in subnets {
        if let Some(gateway) = subnet.get("gateway").and_then(|value| value.as_str())
            && let Ok(address) = gateway.parse::<Ipv4Addr>()
        {
            return Some(address);
        }
    }
    None
}

fn apply_nft_guard(
    podman: &Path,
    table: &str,
    subnet: &str,
    gateway: Option<Ipv4Addr>,
) -> Result<(), AppError> {
    let commands = {
        let mut commands = vec![
            format!("add table inet {table}"),
            format!(
                "add chain inet {table} ingress {{ type filter hook input priority 0; policy accept; }}"
            ),
            format!("add rule inet {table} ingress ip daddr 169.254.0.0/16 drop"),
        ];
        if let Some(gateway) = gateway {
            let (network, _) = parse_ipv4_cidr(subnet)?;
            let gateway_in_subnet = (u32::from(gateway) & 0xffffff00) == network;
            if gateway_in_subnet {
                commands.push(format!(
                    "add rule inet {table} ingress ip daddr {gateway} drop"
                ));
            }
        }
        commands
    };
    for command in commands {
        let captured = podman_capture(
            podman,
            &["unshare", "--rootless-netns", "nft", &command],
            PODMAN_SHORT_PATIENCE,
            16 * 1024,
        )?;
        ensure_podman_ok(&captured, "nft guard")?;
    }
    Ok(())
}

fn delete_nft_table(podman: &Path, table: &str) {
    let _ = podman_capture(
        podman,
        &[
            "unshare",
            "--rootless-netns",
            "nft",
            &format!("delete table inet {table}"),
        ],
        PODMAN_SHORT_PATIENCE,
        4096,
    );
}

fn cleanup_session_resources(
    podman: &Path,
    target: &CleanupTarget,
) -> Result<CleanupOutcome, AppError> {
    let label = format!("crucible.lab.session={}", target.session_id);
    let mut containers_removed = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let listed = podman_capture(
        podman,
        &[
            "ps",
            "-a",
            "--filter",
            &format!("label={label}"),
            "--format",
            "{{.Names}}",
        ],
        PODMAN_SHORT_PATIENCE,
        32 * 1024,
    )?;
    let mut names: Vec<String> = if listed.exit_code == Some(0) && !listed.timed_out {
        String::from_utf8_lossy(&listed.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        errors.push(format!("podman ps failed: {}", captured_text(&listed)));
        Vec::new()
    };
    if !names.iter().any(|name| name == &target.container_name) {
        names.push(target.container_name.clone());
    }
    for name in &names {
        if name.is_empty()
            || name.len() > 255
            || name
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            continue;
        }
        let captured = podman_capture(
            podman,
            &["rm", "-f", "--time", "1", name],
            PODMAN_MEDIUM_PATIENCE,
            32 * 1024,
        )?;
        if captured.timed_out {
            errors.push(format!("podman rm {name} timed out"));
        } else if captured.exit_code == Some(0) {
            containers_removed = containers_removed.saturating_add(1);
        } else {
            let text = captured_text(&captured);
            if !text.contains("no such container") && !text.contains("no container with name") {
                errors.push(format!("podman rm {name} failed: {text}"));
            }
        }
    }
    let mut volumes_removed = 0usize;
    let volume_list = podman_capture(
        podman,
        &[
            "volume",
            "ls",
            "--filter",
            &format!("label={label}"),
            "--format",
            "{{.Name}}",
        ],
        PODMAN_SHORT_PATIENCE,
        32 * 1024,
    )?;
    if volume_list.exit_code == Some(0) && !volume_list.timed_out {
        for volume in String::from_utf8_lossy(&volume_list.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let captured = podman_capture(
                podman,
                &["volume", "rm", "-f", volume],
                PODMAN_SHORT_PATIENCE,
                16 * 1024,
            )?;
            if captured.exit_code == Some(0) {
                volumes_removed = volumes_removed.saturating_add(1);
            }
        }
    }
    let mut networks_removed = 0usize;
    if !target.network_name.is_empty() {
        let exists = podman_capture(
            podman,
            &["network", "exists", &target.network_name],
            PODMAN_SHORT_PATIENCE,
            4096,
        )?;
        if exists.exit_code == Some(0) && !exists.timed_out {
            let captured = podman_capture(
                podman,
                &["network", "rm", "-f", &target.network_name],
                PODMAN_MEDIUM_PATIENCE,
                32 * 1024,
            )?;
            if captured.timed_out {
                errors.push("podman network rm timed out".to_string());
            } else if captured.exit_code == Some(0) {
                networks_removed = networks_removed.saturating_add(1);
            } else {
                errors.push(format!(
                    "podman network rm failed: {}",
                    captured_text(&captured)
                ));
            }
        }
    }
    if !target.nft_table.is_empty()
        && target.nft_table.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
    {
        delete_nft_table(podman, &target.nft_table);
    }
    let containers_left = podman_capture(
        podman,
        &[
            "ps",
            "-a",
            "--filter",
            &format!("label={label}"),
            "--format",
            "{{.Names}}",
        ],
        PODMAN_SHORT_PATIENCE,
        32 * 1024,
    )?;
    let containers_gone = containers_left.exit_code == Some(0)
        && !containers_left.timed_out
        && String::from_utf8_lossy(&containers_left.stdout)
            .trim()
            .is_empty();
    let network_left = podman_capture(
        podman,
        &["network", "exists", &target.network_name],
        PODMAN_SHORT_PATIENCE,
        4096,
    )?;
    let network_gone = !network_left.timed_out && network_left.exit_code != Some(0);
    let volumes_left = podman_capture(
        podman,
        &[
            "volume",
            "ls",
            "--filter",
            &format!("label={label}"),
            "--format",
            "{{.Name}}",
        ],
        PODMAN_SHORT_PATIENCE,
        32 * 1024,
    )?;
    let volumes_gone = volumes_left.exit_code == Some(0)
        && !volumes_left.timed_out
        && String::from_utf8_lossy(&volumes_left.stdout)
            .trim()
            .is_empty();
    let ports_closed = if target.target_port == 0 {
        true
    } else {
        wait_port_closed(target.target_port)
    };
    if !errors.is_empty() {
        return Err(AppError::new(errors.join("; ")));
    }
    let _ = (containers_removed, networks_removed, volumes_removed);
    Ok(CleanupOutcome {
        ports_closed,
        containers_gone,
        network_gone,
        volumes_gone,
    })
}

fn wait_port_closed(port: u16) -> bool {
    let deadline = Instant::now() + PORT_CLOSE_PATIENCE;
    let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    loop {
        if TcpStream::connect_timeout(&address, Duration::from_millis(150)).is_err() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::park_timeout(PORT_CLOSE_POLL_INTERVAL);
    }
}

fn cleanup_target_from_record(record: &LabSessionRecord) -> CleanupTarget {
    CleanupTarget {
        session_id: record.id.clone(),
        container_name: record.container_name.clone(),
        network_name: record.network_name.clone(),
        nft_table: record.nft_table.clone(),
        target_port: record.target_port,
    }
}

fn validate_selected_limits(
    manifest: &LabManifest,
    host: &LabHostInfo,
    cpus: Option<f64>,
    memory_mb: Option<u32>,
) -> Result<LabRuntimeLimits, AppError> {
    let limits = &manifest.limits;
    if limits.cpus > host.cpu_budget || limits.memory_mb as u64 > host.memory_budget_mb {
        return Err(AppError::invalid(
            "host resources are below this lab's default limits",
        ));
    }
    let selected_cpus = cpus.unwrap_or(limits.cpus);
    if !selected_cpus.is_finite()
        || selected_cpus < limits.min_cpus
        || selected_cpus > host.cpu_budget
    {
        return Err(AppError::invalid(format!(
            "lab CPU limit must be between {} and {}",
            limits.min_cpus, host.cpu_budget
        )));
    }
    let selected_memory = memory_mb.unwrap_or(limits.memory_mb);
    if selected_memory < limits.min_memory_mb || u64::from(selected_memory) > host.memory_budget_mb
    {
        return Err(AppError::invalid(format!(
            "lab memory limit must be between {} MB and {} MB",
            limits.min_memory_mb, host.memory_budget_mb
        )));
    }
    Ok(LabRuntimeLimits {
        cpus: selected_cpus,
        memory_mb: selected_memory,
        pids: limits.pids,
        nofile: limits.nofile,
        disk_mb: limits.disk_mb,
        runtime_max_sec: limits.runtime_max_sec,
        stop_timeout_sec: limits.stop_timeout_sec,
    })
}

fn format_cpus(cpus: f64) -> String {
    let text = format!("{cpus:.3}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn append_transcript(existing: &str, addition: &str) -> Result<String, AppError> {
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
    if combined.len() > MAX_TRANSCRIPT_BYTES {
        let mut cut = combined.len() - MAX_TRANSCRIPT_BYTES;
        while cut < combined.len() && !combined.is_char_boundary(cut) {
            cut += 1;
        }
        combined.drain(..cut);
    }
    Ok(combined)
}

struct StartParams<'a> {
    lab_id: &'a str,
    project_id: Option<&'a str>,
    variant: &'a str,
    cpus: Option<f64>,
    memory_mb: Option<u32>,
    replayed_from: Option<&'a str>,
}

fn start_lab_inner(
    store: &Store,
    podman: &Path,
    params: StartParams<'_>,
) -> Result<LabSessionView, AppError> {
    let StartParams {
        lab_id,
        project_id,
        variant,
        cpus,
        memory_mb,
        replayed_from,
    } = params;
    let content = find_content(store, lab_id)?;
    let manifest = &content.manifest;
    if manifest.requires.user_supplied_media {
        let notice = manifest.requires.license_notice.as_deref().unwrap_or("");
        let hash = crate::lab_package::sha256_hex(notice.as_bytes());
        if !store.is_lab_media_acknowledged(&manifest.id, &hash)? {
            return Err(AppError::invalid(
                "this lab uses user-supplied licensed media; acknowledge the licence notice in the Lab page before starting",
            ));
        }
    }
    if !matches!(variant, "vulnerable" | "patched") {
        return Err(AppError::invalid(format!("unknown lab variant: {variant}")));
    }
    let host = host_info(Some(podman));
    if !host.podman_available {
        return Err(AppError::new(
            "rootless Podman 5 or newer is required to start a lab",
        ));
    }
    let arch = host_arch();
    if !manifest.target.arch.iter().any(|item| item == &arch) {
        return Err(AppError::invalid(format!(
            "this lab does not support host architecture {arch}"
        )));
    }
    let selected_limits = validate_selected_limits(manifest, &host, cpus, memory_mb)?;
    let project_id = project_id.unwrap_or(SCRATCH_PROJECT_ID).to_string();
    store
        .get_project(&project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;

    let image_ref = match manifest.target.kind.as_str() {
        "image" => {
            let reference = if variant == "vulnerable" {
                manifest.target.image.clone()
            } else {
                manifest.target.patched_image.clone()
            };
            let Some(reference) = reference else {
                let recipe = manifest
                    .target
                    .patched_recipe
                    .clone()
                    .unwrap_or_else(|| "patch.md".to_string());
                return Err(AppError::invalid(format!(
                    "no pinned patched image is published for this lab; build the patched control from {recipe} and pin it by digest"
                )));
            };
            if !podman_image_exists(podman, &reference)? {
                let digest = pinned_digest(&reference).unwrap_or_default();
                if manifest.requires.user_supplied_media {
                    return Err(AppError::invalid(format!(
                        "user-supplied licensed image is not local; load {reference} (digest {digest}) from your own media before starting"
                    )));
                }
                return Err(AppError::invalid(format!(
                    "pinned image is not local; review digest {digest} and approve the pull in the Lab page before starting"
                )));
            }
            reference
        }
        "build" => {
            if !podman_image_exists(podman, &manifest.attacker.image)? {
                let digest = pinned_digest(&manifest.attacker.image).unwrap_or_default();
                return Err(AppError::invalid(format!(
                    "attacker image is not local; review digest {digest} and approve the pull in the Lab page before starting"
                )));
            }
            let tag = build_tag(&manifest.id, variant);
            if podman_image_exists(podman, &tag)? {
                tag
            } else {
                build_target_image(store, podman, &content, variant)?
            }
        }
        _ => return Err(AppError::invalid("unsupported lab target kind")),
    };

    let at = now_millis();
    let session_id = next_lab_id(at);
    let run_id = next_run_id(at);
    let nonce = fresh_nonce()?;
    let network_name = format!("crucible-lab-{}-{nonce}", manifest.id);
    let container_name = format!("{network_name}-target");
    let nft_table = format!("crucible_{nonce}");
    let candidate_subnets = candidate_subnets();
    if candidate_subnets.is_empty() {
        return Err(AppError::new(
            "no free 10.42.0.0/24 subnet is available for the lab network",
        ));
    }
    let mut created_network: Option<String> = None;
    let mut last_error: Option<AppError> = None;
    let mut chosen_subnet = String::new();
    for subnet in candidate_subnets.into_iter().take(16) {
        let captured = podman_capture(
            podman,
            &[
                "network",
                "create",
                "--internal",
                "--disable-dns",
                "--subnet",
                &subnet,
                "--label",
                "crucible.lab=1",
                "--label",
                &format!("crucible.lab.session={session_id}"),
                "--label",
                &format!("crucible.lab.id={}", manifest.id),
                &network_name,
            ],
            PODMAN_MEDIUM_PATIENCE,
            64 * 1024,
        )?;
        if captured.timed_out {
            last_error = Some(AppError::new("podman network create timed out"));
            continue;
        }
        if captured.exit_code == Some(0) {
            created_network = Some(subnet.clone());
            chosen_subnet = subnet;
            break;
        }
        let raw_error = captured_text(&captured);
        if network_conflict_message(&raw_error) {
            last_error = Some(AppError::new(format!(
                "podman network create failed: {raw_error}"
            )));
            continue;
        }
        last_error = Some(AppError::new(format!(
            "podman network create failed: {raw_error}"
        )));
        break;
    }
    let Some(_) = created_network else {
        return Err(last_error.unwrap_or_else(|| {
            AppError::new("podman network create failed for every candidate subnet")
        }));
    };

    let mut cleanup_target = CleanupTarget {
        session_id: session_id.clone(),
        container_name: container_name.clone(),
        network_name: network_name.clone(),
        nft_table: nft_table.clone(),
        target_port: 0,
    };
    let start_result = (|| -> Result<(u16, Ipv4Addr, String), AppError> {
        let run_args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            container_name.clone(),
            "--network".to_string(),
            network_name.clone(),
            "--pull=never".to_string(),
            "--cap-drop".to_string(),
            "ALL".to_string(),
            "--security-opt".to_string(),
            "no-new-privileges".to_string(),
            "--sysctl".to_string(),
            "net.ipv4.ip_unprivileged_port_start=0".to_string(),
            "--cpus".to_string(),
            format_cpus(selected_limits.cpus),
            "--memory".to_string(),
            format!("{}m", selected_limits.memory_mb),
            "--memory-swap".to_string(),
            format!("{}m", selected_limits.memory_mb),
            "--pids-limit".to_string(),
            selected_limits.pids.to_string(),
            "--ulimit".to_string(),
            format!(
                "nofile={}:{}",
                selected_limits.nofile, selected_limits.nofile
            ),
            "--tmpfs".to_string(),
            format!("/tmp:rw,size={}m,mode=1777", selected_limits.disk_mb),
            "--publish".to_string(),
            format!("127.0.0.1::{}", manifest.target.container_port),
            "--label".to_string(),
            "crucible.lab=1".to_string(),
            "--label".to_string(),
            format!("crucible.lab.session={session_id}"),
            "--label".to_string(),
            format!("crucible.lab.id={}", manifest.id),
            "--label".to_string(),
            format!("crucible.lab.variant={variant}"),
            image_ref.clone(),
        ];
        let captured = podman_capture(podman, &run_args, PODMAN_MEDIUM_PATIENCE, 64 * 1024)?;
        ensure_podman_ok(&captured, "run")?;
        let gateway = network_gateway(podman, &network_name);
        let target_inspect = podman_inspect(podman, &container_name)?;
        let target_ip = extract_target_ip(&target_inspect, &network_name)?;
        validate_live_target(target_ip, &chosen_subnet)?;
        apply_nft_guard(podman, &nft_table, &chosen_subnet, gateway)?;
        inspect_fields_guard(
            &target_inspect,
            &network_name,
            manifest.target.container_port,
            selected_limits.memory_mb,
            selected_limits.pids,
        )?;
        let port_output = podman_capture(
            podman,
            &[
                "port",
                &container_name,
                &format!("{}/tcp", manifest.target.container_port),
            ],
            PODMAN_SHORT_PATIENCE,
            4096,
        )?;
        let port_text = ensure_podman_ok(&port_output, "port")?;
        let port = parse_podman_port_output(&port_text)?;
        cleanup_target.target_port = port;
        wait_for_health(podman, &container_name, port, &manifest.target.health)?;
        Ok((port, target_ip, image_ref.clone()))
    })();

    let (port, target_ip, image_ref) = match start_result {
        Ok(values) => values,
        Err(error) => {
            let _ = cleanup_session_resources(podman, &cleanup_target);
            return Err(error);
        }
    };
    let limits_json = limits_json(&selected_limits)?;
    let progress = LabProgress {
        target_started: true,
        ..LabProgress::default()
    };
    let progress_json = progress_json(&progress)?;
    let record = LabSessionRecord {
        id: session_id,
        project_id,
        lab_id: manifest.id.clone(),
        variant: variant.to_string(),
        run_id,
        status: "running".to_string(),
        result: "none".to_string(),
        network_name,
        container_name,
        nft_table,
        image_ref,
        subnet: chosen_subnet,
        target_ip: target_ip.to_string(),
        target_host: "127.0.0.1".to_string(),
        target_port: port,
        limits_json,
        transcript: String::new(),
        progress_json,
        result_detail: String::new(),
        created_at: at,
        updated_at: at,
        reset_at: None,
        replayed_from: replayed_from.map(str::to_string),
    };
    if let Err(error) = store.insert_lab_session(&record) {
        let _ = cleanup_session_resources(podman, &cleanup_target_from_record(&record));
        return Err(error);
    }
    Ok(view_from_record(record))
}

pub fn list_sessions(
    store: &Store,
    project_id: Option<&str>,
    limit: usize,
) -> Result<Vec<LabSessionView>, AppError> {
    Ok(store
        .list_lab_sessions(project_id, limit)?
        .into_iter()
        .map(view_from_record)
        .collect())
}

pub fn get_session(store: &Store, session_id: &str) -> Result<LabSessionView, AppError> {
    let record = store
        .get_lab_session(session_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown lab session: {session_id}")))?;
    Ok(view_from_record(record))
}

fn require_session(store: &Store, session_id: &str) -> Result<LabSessionRecord, AppError> {
    store
        .get_lab_session(session_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown lab session: {session_id}")))
}

pub fn stop_session(
    store: &Store,
    podman: &Path,
    session_id: &str,
) -> Result<LabSessionView, AppError> {
    let mut record = require_session(store, session_id)?;
    if !matches!(record.status.as_str(), "running" | "stopped") {
        return Ok(view_from_record(record));
    }
    if record.status == "stopped" {
        return Ok(view_from_record(record));
    }
    let limits: LabRuntimeLimits = serde_json::from_str(&record.limits_json)
        .map_err(|_| AppError::new("stored lab limits are invalid"))?;
    let stop_time = limits.stop_timeout_sec.to_string();
    let captured = podman_capture(
        podman,
        &["stop", "--time", &stop_time, &record.container_name],
        PODMAN_MEDIUM_PATIENCE,
        32 * 1024,
    )?;
    if captured.timed_out {
        return Err(AppError::new("podman stop timed out"));
    }
    if captured.exit_code != Some(0) {
        let text = captured_text(&captured);
        if !text.contains("no such container") && !text.contains("no container with name") {
            return Err(AppError::new(format!("podman stop failed: {text}")));
        }
    }
    let now = now_millis();
    record.status = "stopped".to_string();
    record.updated_at = now.max(record.created_at);
    store.update_lab_session(&record)?;
    Ok(view_from_record(record))
}

pub fn restart_session(
    store: &Store,
    podman: &Path,
    session_id: &str,
) -> Result<LabSessionView, AppError> {
    let mut record = require_session(store, session_id)?;
    if record.status == "running" {
        return Ok(view_from_record(record));
    }
    if record.status != "stopped" {
        return Err(AppError::invalid(
            "only a stopped lab session can be restarted; start a new session or replay",
        ));
    }
    let content = find_content(store, &record.lab_id)?;
    let captured = podman_capture(
        podman,
        &["start", &record.container_name],
        PODMAN_MEDIUM_PATIENCE,
        32 * 1024,
    )?;
    ensure_podman_ok(&captured, "start")?;
    let port_output = podman_capture(
        podman,
        &[
            "port",
            &record.container_name,
            &format!("{}/tcp", content.manifest.target.container_port),
        ],
        PODMAN_SHORT_PATIENCE,
        4096,
    )?;
    let port_text = ensure_podman_ok(&port_output, "port")?;
    let port = parse_podman_port_output(&port_text)?;
    if port != record.target_port {
        return Err(AppError::new(
            "restarted lab target received a different published port",
        ));
    }
    wait_for_health(
        podman,
        &record.container_name,
        port,
        &content.manifest.target.health,
    )?;
    let now = now_millis();
    record.status = "running".to_string();
    record.updated_at = now.max(record.created_at);
    store.update_lab_session(&record)?;
    Ok(view_from_record(record))
}

fn reset_session_inner(
    store: &Store,
    podman: &Path,
    session_id: &str,
) -> Result<(LabSessionRecord, CleanupOutcome), AppError> {
    let mut record = require_session(store, session_id)?;
    let target = cleanup_target_from_record(&record);
    let outcome = cleanup_session_resources(podman, &target)?;
    let now = now_millis();
    let mut progress: LabProgress = serde_json::from_str(&record.progress_json).unwrap_or_default();
    progress.reset = outcome.containers_gone && outcome.network_gone && outcome.volumes_gone;
    let verified = outcome.containers_gone
        && outcome.network_gone
        && outcome.volumes_gone
        && outcome.ports_closed;
    if verified {
        record.status = "reset".to_string();
        record.reset_at = Some(now);
        record.progress_json = progress_json(&progress)?;
    } else {
        record.status = "cleanup_failed".to_string();
        record.progress_json = progress_json(&progress)?;
        record.result_detail = format!(
            "cleanup verification failed: containers_gone={} network_gone={} volumes_gone={} ports_closed={}",
            outcome.containers_gone,
            outcome.network_gone,
            outcome.volumes_gone,
            outcome.ports_closed
        );
    }
    record.updated_at = now.max(record.created_at);
    store.update_lab_session(&record)?;
    if !verified {
        return Err(AppError::new(
            "lab cleanup verification failed; resources may remain",
        ));
    }
    Ok((record, outcome))
}

pub fn replay_session(
    store: &Store,
    podman: &Path,
    session_id: &str,
) -> Result<LabSessionView, AppError> {
    let previous = require_session(store, session_id)?;
    if previous.status == "running" {
        let _ = cleanup_session_resources(podman, &cleanup_target_from_record(&previous))?;
    } else {
        cleanup_session_resources(podman, &cleanup_target_from_record(&previous))?;
    }
    let limits: LabRuntimeLimits = serde_json::from_str(&previous.limits_json)
        .map_err(|_| AppError::new("stored lab limits are invalid"))?;
    let new_session = match start_lab_inner(
        store,
        podman,
        StartParams {
            lab_id: &previous.lab_id,
            project_id: Some(&previous.project_id),
            variant: &previous.variant,
            cpus: Some(limits.cpus),
            memory_mb: Some(limits.memory_mb),
            replayed_from: Some(&previous.id),
        },
    ) {
        Ok(session) => session,
        Err(error) => {
            let mut record = require_session(store, session_id)?;
            let now = now_millis();
            record.status = "reset".to_string();
            record.reset_at = Some(now);
            record.updated_at = now.max(record.created_at);
            let _ = store.update_lab_session(&record);
            return Err(error);
        }
    };
    let mut updated = require_session(store, session_id)?;
    let now = now_millis();
    updated.status = "replayed".to_string();
    updated.updated_at = now.max(updated.created_at);
    store.update_lab_session(&updated)?;
    Ok(new_session)
}

pub fn save_transcript(
    store: &Store,
    session_id: &str,
    transcript: &str,
) -> Result<LabSessionView, AppError> {
    let mut record = require_session(store, session_id)?;
    record.transcript = append_transcript(&record.transcript, transcript)?;
    let now = now_millis();
    record.updated_at = now.max(record.created_at);
    store.update_lab_session(&record)?;
    Ok(view_from_record(record))
}

pub fn mark_progress(
    store: &Store,
    session_id: &str,
    step: &str,
) -> Result<LabSessionView, AppError> {
    let mut record = require_session(store, session_id)?;
    let mut progress: LabProgress = serde_json::from_str(&record.progress_json).unwrap_or_default();
    match step {
        "briefing" => progress.briefing = true,
        "patch" | "walkthrough" | "detect" => progress.briefing = true,
        _ => {
            return Err(AppError::invalid(format!(
                "unknown lab progress step: {step}"
            )));
        }
    }
    record.progress_json = progress_json(&progress)?;
    let now = now_millis();
    record.updated_at = now.max(record.created_at);
    store.update_lab_session(&record)?;
    Ok(view_from_record(record))
}

fn run_attacker_container(
    podman: &Path,
    manifest: &LabManifest,
    record: &LabSessionRecord,
    script: &str,
    env: &[(&str, &str)],
    patience: Duration,
) -> Result<crate::command::Captured, AppError> {
    if !podman_image_exists(podman, &manifest.attacker.image)? {
        let digest = pinned_digest(&manifest.attacker.image).unwrap_or_default();
        return Err(AppError::invalid(format!(
            "attacker image is not local; review digest {digest} and approve the pull in the Lab page"
        )));
    }
    let nonce = fresh_nonce()?;
    let attacker_name = format!("{}-attacker-{nonce}", record.network_name);
    let cpus = format_cpus(manifest.attacker.cpus);
    let memory = format!("{}m", manifest.attacker.memory_mb);
    let pids = manifest.attacker.pids.to_string();
    let mut args: Vec<String> = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        attacker_name,
        "--network".to_string(),
        record.network_name.clone(),
        "--pull=never".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--security-opt".to_string(),
        "no-new-privileges".to_string(),
        "--cpus".to_string(),
        cpus,
        "--memory".to_string(),
        memory.clone(),
        "--memory-swap".to_string(),
        memory,
        "--pids-limit".to_string(),
        pids,
        "--label".to_string(),
        "crucible.lab=1".to_string(),
        "--label".to_string(),
        format!("crucible.lab.session={}", record.id),
        "--label".to_string(),
        format!("crucible.lab.id={}", manifest.id),
        "--label".to_string(),
        format!("crucible.lab.variant={}", record.variant),
    ];
    for (key, value) in env {
        args.push("-e".to_string());
        args.push(format!("{key}={value}"));
    }
    args.push("-i".to_string());
    args.push(manifest.attacker.image.clone());
    for argument in &manifest.attacker.command {
        args.push(argument.clone());
    }
    capture_argv_blocking_with_input(
        podman,
        &args,
        script.as_bytes(),
        patience,
        MAX_EXPLOIT_OUTPUT_BYTES,
    )
}

fn exploit_env(
    record: &LabSessionRecord,
    manifest: &LabManifest,
) -> Result<Vec<(String, String)>, AppError> {
    let token = fresh_token()?;
    Ok(vec![
        ("CRUCIBLE_LAB_TOKEN".to_string(), token),
        ("CRUCIBLE_LAB_CIDR".to_string(), record.subnet.clone()),
        ("CRUCIBLE_LAB_ID".to_string(), manifest.id.clone()),
        (
            "CRUCIBLE_LAB_TARGET_IP".to_string(),
            record.target_ip.clone(),
        ),
        (
            "CRUCIBLE_LAB_TARGET_PORT".to_string(),
            manifest.target.container_port.to_string(),
        ),
    ])
}

pub fn run_exploit(
    store: &Store,
    podman: &Path,
    session_id: &str,
) -> Result<LabSessionView, AppError> {
    let mut record = require_session(store, session_id)?;
    if record.status != "running" {
        return Err(AppError::invalid(
            "lab target is not running; start or restart it before running the exploit",
        ));
    }
    let content = find_content(store, &record.lab_id)?;
    let manifest = &content.manifest;
    validate_live_target(
        record
            .target_ip
            .parse::<Ipv4Addr>()
            .map_err(|_| guard_error())?,
        &record.subnet,
    )?;
    let inspect = podman_inspect(podman, &record.container_name)?;
    if !container_running(&inspect) {
        return Err(AppError::invalid("lab target container is not running"));
    }
    extract_target_ip(&inspect, &record.network_name)?;
    let limits: LabRuntimeLimits = serde_json::from_str(&record.limits_json)
        .map_err(|_| AppError::new("stored lab limits are invalid"))?;
    inspect_fields_guard(
        &inspect,
        &record.network_name,
        manifest.target.container_port,
        limits.memory_mb,
        limits.pids,
    )?;
    let env_owned = exploit_env(&record, manifest)?;
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let timeout = Duration::from_secs(
        content
            .expected
            .vulnerable
            .timeout_sec
            .min(manifest.attacker.timeout_sec),
    );
    let marker = content.expected.vulnerable.marker.as_str();
    let max_attempts = content.expected.vulnerable.max_attempts.clamp(1, 5);
    let mut output_log = String::new();
    let mut marker_seen_every_attempt = true;
    let mut marker_seen_any_attempt = false;
    let mut all_healthy = true;
    let mut attempts_done = 0u32;
    for attempt in 1..=max_attempts {
        attempts_done = attempt;
        let captured = run_attacker_container(
            podman,
            manifest,
            &record,
            &content.exploit,
            &env_refs,
            timeout,
        )?;
        let stdout = String::from_utf8_lossy(&captured.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&captured.stderr).into_owned();
        if attempt > 1 || !output_log.is_empty() {
            output_log.push('\n');
        }
        output_log.push_str(&format!(
            "[exploit attempt={attempt} variant={} exit={:?} timeout={}]\n",
            record.variant, captured.exit_code, captured.timed_out
        ));
        output_log.push_str(stdout.trim_end());
        if !stderr.trim().is_empty() {
            if !stdout.trim_end().is_empty() {
                output_log.push('\n');
            }
            output_log.push_str("stderr: ");
            output_log.push_str(stderr.trim_end());
        }
        let saw_marker = !captured.timed_out && stdout.contains(marker);
        marker_seen_any_attempt |= saw_marker;
        if record.variant == "vulnerable" {
            marker_seen_every_attempt &= saw_marker;
            if saw_marker {
                break;
            }
        } else {
            marker_seen_every_attempt &= !stdout.contains(marker);
        }
        let healthy = health_check("127.0.0.1", record.target_port, &manifest.target.health);
        all_healthy &= healthy;
        if record.variant == "patched" && !healthy {
            break;
        }
    }
    let (result, detail) = if record.variant == "vulnerable" {
        if marker_seen_every_attempt && marker_seen_any_attempt {
            (
                "exploited",
                format!(
                    "vulnerable target produced the expected marker after {attempts_done} attempt(s)"
                ),
            )
        } else {
            (
                "failed",
                format!(
                    "vulnerable target did not produce the expected marker after {attempts_done} attempt(s)"
                ),
            )
        }
    } else if marker_seen_every_attempt && all_healthy && !marker_seen_any_attempt {
        (
            "patched_held",
            format!(
                "patched control stayed healthy and the marker was absent after {attempts_done} attempt(s)"
            ),
        )
    } else {
        (
            "failed",
            format!(
                "patched control check failed: marker_present={} target_healthy={all_healthy}",
                marker_seen_any_attempt
            ),
        )
    };
    let section = format!(
        "[lab exploit lab={} variant={} result={}]\n{}",
        manifest.id, record.variant, result, output_log
    );
    record.transcript = append_transcript(&record.transcript, &section)?;
    let mut progress: LabProgress = serde_json::from_str(&record.progress_json).unwrap_or_default();
    if record.variant == "vulnerable" {
        progress.exploit_run = true;
    } else {
        progress.patched_control = true;
    }
    record.progress_json = progress_json(&progress)?;
    record.result = result.to_string();
    record.result_detail = detail.chars().take(MAX_DETAIL_CHARS).collect();
    let now = now_millis();
    record.updated_at = now.max(record.created_at);
    store.update_lab_session(&record)?;
    Ok(view_from_record(record))
}

const PROBE_SCRIPT: &str = r#"import json
import os
import socket

ROUTES = "/proc/net/route"
RESOLV = "/etc/resolv.conf"
STATUS = "/proc/self/status"


def connect_blocked(host, port, timeout=0.7):
    try:
        connection = socket.create_connection((host, port), timeout=timeout)
        connection.close()
        return False
    except OSError:
        return True


def default_route_present():
    with open(ROUTES, encoding="utf-8") as handle:
        for line in handle.readlines()[1:]:
            fields = line.split()
            if len(fields) >= 2 and fields[1] == "00000000":
                return True
    return False


def caps_dropped():
    with open(STATUS, encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("CapEff:"):
                return line.split()[1] == "0000000000000000"
    return False


def dns_blocked():
    servers = []
    with open(RESOLV, encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("nameserver"):
                servers.append(line.split()[1])
    if not servers:
        return True
    for server in servers:
        if not connect_blocked(server, 53):
            return False
    return True


gateway = os.environ.get("CRUCIBLE_LAB_GATEWAY", "")
gateway_blocked = not default_route_present()
if gateway and gateway != "none":
    gateway_blocked = gateway_blocked and connect_blocked(gateway, 80)
public_blocked = connect_blocked("1.1.1.1", 80) and connect_blocked("8.8.8.8", 53)
metadata_blocked = connect_blocked("169.254.169.254", 80)
dns_blocked_value = dns_blocked()
caps_ok = caps_dropped()
print(f"gateway={'blocked' if gateway_blocked else 'open'}")
print(f"public={'blocked' if public_blocked else 'open'}")
print(f"metadata={'blocked' if metadata_blocked else 'open'}")
print(f"dns={'blocked' if dns_blocked_value else 'open'}")
print(f"caps={'dropped' if caps_ok else 'present'}")
raise SystemExit(0 if gateway_blocked and public_blocked and metadata_blocked and dns_blocked_value and caps_ok else 2)
"#;

pub fn probe_isolation(
    store: &Store,
    podman: &Path,
    session_id: &str,
) -> Result<LabIsolationReport, AppError> {
    let mut record = require_session(store, session_id)?;
    if record.status != "running" {
        return Err(AppError::invalid("lab target is not running"));
    }
    let content = find_content(store, &record.lab_id)?;
    let manifest = &content.manifest;
    let limits: LabRuntimeLimits = serde_json::from_str(&record.limits_json)
        .map_err(|_| AppError::new("stored lab limits are invalid"))?;
    let inspect = podman_inspect(podman, &record.container_name)?;
    if !container_running(&inspect) {
        return Err(AppError::invalid("lab target container is not running"));
    }
    let guard_ok = inspect_fields_guard(
        &inspect,
        &record.network_name,
        manifest.target.container_port,
        limits.memory_mb,
        limits.pids,
    )
    .is_ok();
    let gateway = network_gateway(podman, &record.network_name);
    let gateway_text = gateway
        .map(|value| value.to_string())
        .unwrap_or_else(|| "none".to_string());
    let env = [
        ("CRUCIBLE_LAB_CIDR".to_string(), record.subnet.clone()),
        ("CRUCIBLE_LAB_GATEWAY".to_string(), gateway_text),
        (
            "CRUCIBLE_LAB_TARGET_IP".to_string(),
            record.target_ip.clone(),
        ),
        ("CRUCIBLE_LAB_TOKEN".to_string(), fresh_token()?),
    ];
    let env_refs: Vec<(&str, &str)> = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let captured = run_attacker_container(
        podman,
        manifest,
        &record,
        PROBE_SCRIPT,
        &env_refs,
        Duration::from_secs(30),
    )?;
    let stdout = String::from_utf8_lossy(&captured.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&captured.stderr).into_owned();
    let line_has = |name: &str, value: &str| {
        stdout
            .lines()
            .any(|line| line.trim() == format!("{name}={value}"))
    };
    let gateway_blocked = line_has("gateway", "blocked");
    let public_blocked = line_has("public", "blocked");
    let metadata_blocked = line_has("metadata", "blocked");
    let dns_blocked = line_has("dns", "blocked");
    let caps_dropped = line_has("caps", "dropped");
    let loopback_published = validate_published_port(store, podman, &record)?;
    let memory_limited = inspect
        .get("HostConfig")
        .and_then(|value| value.get("Memory"))
        .and_then(|value| value.as_i64())
        == Some(i64::from(limits.memory_mb) * 1024 * 1024);
    let pids_limited = inspect
        .get("HostConfig")
        .and_then(|value| value.get("PidsLimit"))
        .and_then(|value| value.as_i64())
        == Some(i64::from(limits.pids));
    let no_host_mounts = host_mounts_absent(&inspect);
    let no_podman_socket = !inspect.to_string().contains("podman.sock")
        && !inspect.to_string().contains("docker.sock");
    let no_privileged = inspect
        .get("HostConfig")
        .and_then(|value| value.get("Privileged"))
        .and_then(|value| value.as_bool())
        == Some(false);
    let no_host_network = inspect
        .get("HostConfig")
        .and_then(|value| value.get("NetworkMode"))
        .and_then(|value| value.as_str())
        .is_some_and(|mode| mode != "host" && !mode.starts_with("container:"));
    let passed = gateway_blocked
        && public_blocked
        && metadata_blocked
        && dns_blocked
        && caps_dropped
        && guard_ok
        && loopback_published
        && memory_limited
        && pids_limited
        && no_host_mounts
        && no_podman_socket
        && no_privileged
        && no_host_network;
    let detail = format!(
        "exit={:?} timeout={} stdout={} stderr={}",
        captured.exit_code,
        captured.timed_out,
        stdout.trim().chars().take(800).collect::<String>(),
        stderr.trim().chars().take(400).collect::<String>()
    );
    if passed {
        let mut progress: LabProgress =
            serde_json::from_str(&record.progress_json).unwrap_or_default();
        progress.isolation_checked = true;
        record.progress_json = progress_json(&progress)?;
        let now = now_millis();
        record.updated_at = now.max(record.created_at);
        store.update_lab_session(&record)?;
    }
    Ok(LabIsolationReport {
        session_id: record.id,
        gateway_blocked,
        public_blocked,
        metadata_blocked,
        dns_blocked,
        caps_dropped,
        no_host_mounts,
        no_podman_socket,
        no_privileged,
        no_host_network,
        loopback_published,
        memory_limited,
        pids_limited,
        passed,
        detail,
    })
}

fn host_mounts_absent(inspect: &serde_json::Value) -> bool {
    let mounts = inspect
        .get("Mounts")
        .and_then(|value| value.as_array())
        .map(|items| items.len())
        .unwrap_or(0);
    let binds = inspect
        .get("HostConfig")
        .and_then(|value| value.get("Binds"))
        .and_then(|value| value.as_array())
        .map(|items| items.len())
        .unwrap_or(0);
    mounts == 0 && binds == 0
}

fn validate_published_port(
    store: &Store,
    podman: &Path,
    record: &LabSessionRecord,
) -> Result<bool, AppError> {
    let content = find_content(store, &record.lab_id)?;
    let captured = podman_capture(
        podman,
        &[
            "port",
            &record.container_name,
            &format!("{}/tcp", content.manifest.target.container_port),
        ],
        PODMAN_SHORT_PATIENCE,
        4096,
    )?;
    if captured.exit_code != Some(0) || captured.timed_out {
        return Ok(false);
    }
    let text = String::from_utf8_lossy(&captured.stdout);
    Ok(parse_podman_port_output(&text).is_ok_and(|port| port == record.target_port))
}

pub fn cleanup_orphans(store: &Store, podman: &Path) -> Result<LabOrphanReport, AppError> {
    let containers = podman_capture(
        podman,
        &[
            "ps",
            "-a",
            "--filter",
            "label=crucible.lab=1",
            "--format",
            "{{.Names}}",
        ],
        PODMAN_MEDIUM_PATIENCE,
        128 * 1024,
    )?;
    let mut containers_removed = 0usize;
    if containers.exit_code == Some(0) && !containers.timed_out {
        for name in String::from_utf8_lossy(&containers.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if name
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            {
                continue;
            }
            let captured = podman_capture(
                podman,
                &["rm", "-f", "--time", "1", name],
                PODMAN_MEDIUM_PATIENCE,
                16 * 1024,
            )?;
            if captured.exit_code == Some(0) {
                containers_removed = containers_removed.saturating_add(1);
            }
        }
    }
    let networks = podman_capture(
        podman,
        &[
            "network",
            "ls",
            "--filter",
            "label=crucible.lab=1",
            "--format",
            "{{.Name}}",
        ],
        PODMAN_MEDIUM_PATIENCE,
        128 * 1024,
    )?;
    let mut networks_removed = 0usize;
    if networks.exit_code == Some(0) && !networks.timed_out {
        for name in String::from_utf8_lossy(&networks.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if name
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            {
                continue;
            }
            let captured = podman_capture(
                podman,
                &["network", "rm", "-f", name],
                PODMAN_MEDIUM_PATIENCE,
                16 * 1024,
            )?;
            if captured.exit_code == Some(0) {
                networks_removed = networks_removed.saturating_add(1);
            }
        }
    }
    let volumes = podman_capture(
        podman,
        &[
            "volume",
            "ls",
            "--filter",
            "label=crucible.lab=1",
            "--format",
            "{{.Name}}",
        ],
        PODMAN_MEDIUM_PATIENCE,
        128 * 1024,
    )?;
    let mut volumes_removed = 0usize;
    if volumes.exit_code == Some(0) && !volumes.timed_out {
        for name in String::from_utf8_lossy(&volumes.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if name
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            {
                continue;
            }
            let captured = podman_capture(
                podman,
                &["volume", "rm", "-f", name],
                PODMAN_MEDIUM_PATIENCE,
                16 * 1024,
            )?;
            if captured.exit_code == Some(0) {
                volumes_removed = volumes_removed.saturating_add(1);
            }
        }
    }
    let mut sessions_marked = 0usize;
    for record in store.list_lab_sessions(None, 200)? {
        if matches!(
            record.status.as_str(),
            "running" | "stopped" | "cleanup_failed"
        ) {
            let target = cleanup_target_from_record(&record);
            if !target.nft_table.is_empty() {
                delete_nft_table(podman, &target.nft_table);
            }
            let mut updated = record;
            let now = now_millis();
            updated.status = "reset".to_string();
            updated.reset_at = Some(now);
            updated.updated_at = now.max(updated.created_at);
            store.update_lab_session(&updated)?;
            sessions_marked = sessions_marked.saturating_add(1);
        }
    }
    let detail = format!(
        "removed {containers_removed} container(s), {networks_removed} network(s), {volumes_removed} volume(s); marked {sessions_marked} stale session(s)"
    );
    Ok(LabOrphanReport {
        containers_removed,
        networks_removed,
        volumes_removed,
        sessions_marked,
        detail,
    })
}

pub fn cleanup_orphans_best_effort(store: &Store) {
    let Ok(podman) = podman_binary() else {
        return;
    };
    let _ = cleanup_orphans(store, &podman);
}

pub fn detail_view(
    store: &Store,
    podman: Option<&Path>,
    lab_id: &str,
) -> Result<LabDetailView, AppError> {
    let content = find_content(store, lab_id)?;
    let host = host_info(podman);
    let entry = entry_from_manifest(
        &content.manifest,
        &host,
        &content.source,
        content.version.as_deref(),
    )
    .ok_or_else(|| AppError::invalid("this lab is hidden on the current host"))?;
    let license_notice = content.manifest.requires.license_notice.clone();
    let license_acknowledged = match license_notice.as_deref() {
        Some(notice) => {
            let hash = crate::lab_package::sha256_hex(notice.as_bytes());
            store.is_lab_media_acknowledged(&content.manifest.id, &hash)?
        }
        None => true,
    };
    let editable = content.source == "authored";
    let files = if editable {
        content.files.clone()
    } else {
        Vec::new()
    };
    let containerfile = content
        .target_files
        .iter()
        .find(|file| file.name == "Containerfile")
        .map(|file| file.content.to_string())
        .unwrap_or_default();
    let images = LabImagePlans {
        vulnerable: image_plan_for(store, podman, &content, "vulnerable")?,
        patched: image_plan_for(store, podman, &content, "patched")?,
        attacker: image_plan_for(store, podman, &content, "attacker")?,
    };
    let user_supplied_media = content.manifest.requires.user_supplied_media;
    Ok(LabDetailView {
        entry,
        manifest: content.manifest,
        expected: content.expected,
        readme: content.readme,
        patch: content.patch,
        detect: content.detect,
        exploit: content.exploit,
        containerfile,
        images,
        source: content.source,
        version: content.version,
        author: content.author,
        signature_status: content.signature_status,
        editable,
        user_supplied_media,
        license_notice,
        license_acknowledged,
        files,
    })
}

fn resolve_lab_podman() -> Result<PathBuf, AppError> {
    podman_binary()
}

#[tauri::command]
pub fn lab_catalog(store: State<'_, Store>) -> Result<LabCatalogView, AppError> {
    let podman = resolve_lab_podman().ok();
    catalog_view(store.inner(), podman.as_deref())
}

#[tauri::command]
pub fn lab_acknowledge_media(
    store: State<'_, Store>,
    lab_id: String,
) -> Result<LabDetailView, AppError> {
    let content = find_content(store.inner(), &lab_id)?;
    let notice = content
        .manifest
        .requires
        .license_notice
        .as_deref()
        .ok_or_else(|| {
            AppError::invalid("this lab does not require a media licence acknowledgement")
        })?;
    if !content.manifest.requires.user_supplied_media {
        return Err(AppError::invalid(
            "this lab does not require user-supplied media acknowledgement",
        ));
    }
    let hash = crate::lab_package::sha256_hex(notice.as_bytes());
    store.acknowledge_lab_media(&lab_id, &hash, now_millis())?;
    let podman = resolve_lab_podman().ok();
    detail_view(store.inner(), podman.as_deref(), &lab_id)
}

#[tauri::command]
pub fn lab_detail(store: State<'_, Store>, lab_id: String) -> Result<LabDetailView, AppError> {
    let podman = resolve_lab_podman().ok();
    detail_view(store.inner(), podman.as_deref(), &lab_id)
}

#[tauri::command]
pub fn lab_image_plan(
    store: State<'_, Store>,
    lab_id: String,
    variant: String,
) -> Result<LabImagePlan, AppError> {
    let podman = resolve_lab_podman().ok();
    image_plan(store.inner(), podman.as_deref(), &lab_id, &variant)
}

#[tauri::command]
pub async fn lab_image_pull(
    store: State<'_, Store>,
    lab_id: String,
    variant: String,
    digest: String,
    confirmed: bool,
) -> Result<LabImagePlan, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        pull_image(&store, &podman, &lab_id, &variant, &digest, confirmed)
    })
    .await
    .map_err(|error| AppError::new(format!("image pull task failed: {error}")))?
}

#[tauri::command]
pub async fn lab_start(
    store: State<'_, Store>,
    lab_id: String,
    project_id: Option<String>,
    variant: String,
    cpus: Option<f64>,
    memory_mb: Option<u32>,
) -> Result<LabSessionView, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id: &lab_id,
                project_id: project_id.as_deref(),
                variant: &variant,
                cpus,
                memory_mb,
                replayed_from: None,
            },
        )
    })
    .await
    .map_err(|error| AppError::new(format!("lab start task failed: {error}")))?
}

#[tauri::command]
pub fn lab_sessions(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<LabSessionView>, AppError> {
    list_sessions(store.inner(), project_id.as_deref(), limit.unwrap_or(50))
}

#[tauri::command]
pub fn lab_session(
    store: State<'_, Store>,
    session_id: String,
) -> Result<LabSessionView, AppError> {
    get_session(store.inner(), &session_id)
}

#[tauri::command]
pub async fn lab_stop(
    store: State<'_, Store>,
    session_id: String,
) -> Result<LabSessionView, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        stop_session(&store, &podman, &session_id)
    })
    .await
    .map_err(|error| AppError::new(format!("lab stop task failed: {error}")))?
}

#[tauri::command]
pub async fn lab_restart(
    store: State<'_, Store>,
    session_id: String,
) -> Result<LabSessionView, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        restart_session(&store, &podman, &session_id)
    })
    .await
    .map_err(|error| AppError::new(format!("lab restart task failed: {error}")))?
}

#[tauri::command]
pub async fn lab_reset(
    store: State<'_, Store>,
    session_id: String,
) -> Result<LabSessionView, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        let (record, _) = reset_session_inner(&store, &podman, &session_id)?;
        Ok(view_from_record(record))
    })
    .await
    .map_err(|error| AppError::new(format!("lab reset task failed: {error}")))?
}

#[tauri::command]
pub async fn lab_replay(
    store: State<'_, Store>,
    session_id: String,
) -> Result<LabSessionView, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        replay_session(&store, &podman, &session_id)
    })
    .await
    .map_err(|error| AppError::new(format!("lab replay task failed: {error}")))?
}

#[tauri::command]
pub async fn lab_run_exploit(
    store: State<'_, Store>,
    session_id: String,
) -> Result<LabSessionView, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        run_exploit(&store, &podman, &session_id)
    })
    .await
    .map_err(|error| AppError::new(format!("lab exploit task failed: {error}")))?
}

#[tauri::command]
pub async fn lab_probe_isolation(
    store: State<'_, Store>,
    session_id: String,
) -> Result<LabIsolationReport, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        probe_isolation(&store, &podman, &session_id)
    })
    .await
    .map_err(|error| AppError::new(format!("lab isolation probe failed: {error}")))?
}

#[tauri::command]
pub async fn lab_cleanup(store: State<'_, Store>) -> Result<LabOrphanReport, AppError> {
    let store = store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let podman = resolve_lab_podman()?;
        cleanup_orphans(&store, &podman)
    })
    .await
    .map_err(|error| AppError::new(format!("lab cleanup task failed: {error}")))?
}

#[tauri::command]
pub fn lab_save_transcript(
    store: State<'_, Store>,
    session_id: String,
    transcript: String,
) -> Result<LabSessionView, AppError> {
    save_transcript(store.inner(), &session_id, &transcript)
}

#[tauri::command]
pub fn lab_mark_progress(
    store: State<'_, Store>,
    session_id: String,
    step: String,
) -> Result<LabSessionView, AppError> {
    mark_progress(store.inner(), &session_id, &step)
}

#[tauri::command]
pub fn lab_shell_open(
    app: AppHandle,
    manager: State<'_, crate::terminal::TerminalManager>,
    store: State<'_, Store>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<String, AppError> {
    let record = require_session(store.inner(), &session_id)?;
    if record.status != "running" {
        return Err(AppError::invalid("lab target is not running"));
    }
    let content = find_content(store.inner(), &record.lab_id)?;
    let podman = resolve_lab_podman()?;
    let inspect = podman_inspect(&podman, &record.container_name)?;
    if !container_running(&inspect) {
        return Err(AppError::invalid("lab target container is not running"));
    }
    let shell = &content.manifest.target.shell;
    if shell.is_empty() || !shell[0].starts_with('/') {
        return Err(AppError::invalid("lab shell is invalid"));
    }
    let mut args = vec![
        "exec".to_string(),
        "-it".to_string(),
        record.container_name.clone(),
        shell[0].clone(),
    ];
    for argument in shell.iter().skip(1) {
        args.push(argument.clone());
    }
    manager.inner().open_program(
        &podman,
        &args,
        cols,
        rows,
        std::sync::Arc::new(crate::TauriTerminalSink::new(app)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    const PYTHON_DIGEST: &str =
        "sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8";

    const FAKE_PODMAN: &str = r#"#!/usr/bin/env python3
import json
import os
import re
import signal
import socket
import subprocess
import sys

STATE = "__STATE__"


def load():
    try:
        with open(STATE, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return {"images": [], "networks": {}, "containers": {}, "nft": []}


def save(state):
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.replace(tmp, STATE)


def serve(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)
    listener.settimeout(1.0)
    body = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    import time
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            client, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            client.settimeout(0.5)
            client.recv(1024)
            client.sendall(body)
        except OSError:
            pass
        finally:
            client.close()
    listener.close()


def free_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def spawn_serve(port):
    child = subprocess.Popen(
        [sys.executable, __file__, "_serve", str(port)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return child.pid


def kill_pid(pid):
    if not isinstance(pid, int) or pid <= 1:
        return
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def parse_flags(args, flag):
    values = []
    index = 0
    while index < len(args):
        if args[index] == flag and index + 1 < len(args):
            values.append(args[index + 1])
            index += 2
            continue
        index += 1
    return values


def main():
    args = sys.argv[1:]
    if args and args[0] == "_serve":
        serve(int(args[1]))
        return 0
    state = load()
    if args == ["--version"]:
        print("podman version 6.2.1")
        return 0
    if args[:2] == ["image", "exists"]:
        return 0 if args[2] in state["images"] else 1
    if args and args[0] == "pull":
        if args[1] not in state["images"]:
            state["images"].append(args[1])
        save(state)
        print("pulled " + args[1])
        return 0
    if args and args[0] == "build":
        tags = parse_flags(args, "-t")
        for tag in tags:
            if tag not in state["images"]:
                state["images"].append(tag)
        save(state)
        print("built " + (tags[0] if tags else "image"))
        return 0
    if args[:2] == ["network", "create"]:
        name = args[-1]
        subnet = (parse_flags(args, "--subnet") or ["10.42.100.0/24"])[0]
        labels = parse_flags(args, "--label")
        if name in state["networks"]:
            print("network already exists", file=sys.stderr)
            return 125
        state["networks"][name] = {"subnet": subnet, "labels": labels}
        save(state)
        print(name)
        return 0
    if args[:2] == ["network", "exists"]:
        return 0 if args[2] in state["networks"] else 1
    if args[:2] == ["network", "inspect"]:
        network = state["networks"].get(args[2])
        if not network:
            print("network not found", file=sys.stderr)
            return 125
        print(json.dumps([{"subnets": [{"subnet": network["subnet"]}]}]))
        return 0
    if args[:2] == ["network", "rm"]:
        name = args[-1]
        if name in state["networks"]:
            del state["networks"][name]
            save(state)
            return 0
        print("network not found", file=sys.stderr)
        return 125
    if args[:2] == ["network", "ls"]:
        for name in state["networks"]:
            print(name)
        return 0
    if args and args[0] == "unshare":
        state["nft"].append(" ".join(args))
        save(state)
        return 0
    if args and args[0] == "run":
        if "--rm" in args:
            script = sys.stdin.read()
            target_variant = "vulnerable"
            for container in state["containers"].values():
                for label in container.get("labels", []):
                    if label.startswith("crucible.lab.variant="):
                        target_variant = label.split("=", 1)[1]
            if script.startswith("import json\nimport os"):
                print("gateway=blocked")
                print("public=blocked")
                print("metadata=blocked")
                print("dns=blocked")
                print("caps=dropped")
                return 0
            markers = re.findall(r"CRUCIBLE_[A-Z0-9_]+_MARKER", script)
            marker = markers[0] if markers else "CRUCIBLE_MARKER"
            if target_variant == "patched":
                print("escaped or blocked status=200")
                return 1
            print(marker)
            return 0
        name = (parse_flags(args, "--name") or ["container"])[0]
        network = (parse_flags(args, "--network") or ["bridge"])[0]
        memory_text = (parse_flags(args, "--memory") or ["128m"])[0]
        memory_mb = int(memory_text.rstrip("m"))
        pids = int((parse_flags(args, "--pids-limit") or ["64"])[0])
        labels = parse_flags(args, "--label")
        publish = (parse_flags(args, "--publish") or ["127.0.0.1::80"])[0]
        container_port = int(publish.rsplit(":", 1)[1])
        port = free_port()
        if network not in state["networks"]:
            print("network not found", file=sys.stderr)
            return 125
        octet = int(state["networks"][network]["subnet"].split("/")[0].split(".")[2])
        ip = f"10.42.{octet}.1"
        pid = spawn_serve(port)
        state["containers"][name] = {
            "name": name,
            "network": network,
            "labels": labels,
            "port": port,
            "container_port": container_port,
            "ip": ip,
            "memory": memory_mb,
            "pids": pids,
            "status": "running",
            "pid": pid,
        }
        save(state)
        print("fake-container-id")
        return 0
    if args and args[0] == "port":
        name = args[1]
        container = state["containers"].get(name)
        if not container:
            print("no such container", file=sys.stderr)
            return 125
        print(f"127.0.0.1:{container['port']}")
        return 0
    if args and args[0] == "inspect":
        name = args[1]
        container = state["containers"].get(name)
        if not container:
            print("no such container", file=sys.stderr)
            return 125
        memory_bytes = container["memory"] * 1024 * 1024
        document = [{
            "State": {"Running": container["status"] == "running"},
            "HostConfig": {
                "Privileged": False,
                "NetworkMode": "bridge",
                "CapDrop": ["CAP_CHOWN"],
                "CapAdd": [],
                "SecurityOpt": ["no-new-privileges"],
                "Memory": memory_bytes,
                "MemorySwap": memory_bytes,
                "PidsLimit": container["pids"],
                "Binds": [],
                "Devices": [],
                "Mounts": [],
                "PortBindings": {
                    f"{container['container_port']}/tcp": [
                        {"HostIp": "127.0.0.1", "HostPort": str(container["port"])}
                    ]
                },
            },
            "NetworkSettings": {
                "Networks": {
                    container["network"]: {"IPAddress": container["ip"]}
                }
            },
            "Mounts": [],
        }]
        print(json.dumps(document))
        return 0
    if args and args[0] == "ps":
        filters = parse_flags(args, "--filter")
        names = []
        for name, container in state["containers"].items():
            matched = True
            for item in filters:
                if item.startswith("label="):
                    label = item.split("=", 1)[1]
                    if label not in container.get("labels", []):
                        matched = False
            if matched:
                names.append(name)
        for name in names:
            print(name)
        return 0
    if args[:2] == ["volume", "ls"]:
        return 0
    if args[:2] == ["volume", "rm"]:
        return 0
    if args and args[0] == "stop":
        name = args[-1]
        container = state["containers"].get(name)
        if not container:
            print("no such container", file=sys.stderr)
            return 125
        kill_pid(container.get("pid", 0))
        container["pid"] = 0
        container["status"] = "stopped"
        save(state)
        return 0
    if args and args[0] == "start":
        name = args[1]
        container = state["containers"].get(name)
        if not container:
            print("no such container", file=sys.stderr)
            return 125
        if container["status"] != "running":
            container["pid"] = spawn_serve(container["port"])
            container["status"] = "running"
            save(state)
        return 0
    if args and args[0] == "rm":
        name = args[-1]
        container = state["containers"].pop(name, None)
        if container:
            kill_pid(container.get("pid", 0))
            save(state)
            return 0
        print("no such container", file=sys.stderr)
        return 125
    if args and args[0] == "logs":
        print("fake target log line")
        return 0
    print("fake podman: unsupported " + " ".join(args), file=sys.stderr)
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
"#;

    struct FakePodman {
        _directory: tempfile::TempDir,
        store: Store,
        binary: PathBuf,
        state_path: PathBuf,
    }

    fn fake_podman() -> FakePodman {
        let directory = tempfile::tempdir().expect("temp dir");
        let state_path = directory.path().join("state.json");
        fs::write(
            &state_path,
            r#"{"images": [], "networks": {}, "containers": {}, "nft": []}"#,
        )
        .expect("state");
        let binary = directory.path().join("podman");
        let script = FAKE_PODMAN.replace("__STATE__", &state_path.to_string_lossy());
        fs::write(&binary, script).expect("write fake");
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).expect("mode");
        let store =
            Store::open(directory.path().join("data/crucible/crucible.sqlite3")).expect("store");
        FakePodman {
            _directory: directory,
            store,
            binary,
            state_path,
        }
    }

    #[test]
    fn target_guard_rejects_public_host_and_gateway_targets() {
        let host_names = vec!["wlo1".to_string(), "eth0".to_string()];
        let host_ips = vec![Ipv4Addr::new(192, 168, 1, 10)];
        let gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
        for blocked in [
            "8.8.8.8",
            "1.1.1.1",
            "192.168.1.10",
            "192.168.1.1",
            "wlo1",
            "eth0",
            "localhost",
            "example.com",
            "::1",
            "127.0.0.1",
            "169.254.169.254",
            "10.42.51.2",
            "10.42.50.0",
            "10.42.50.255",
            "",
        ] {
            assert!(
                validate_lab_target(blocked, "10.42.50.0/24", &host_names, &host_ips, gateway)
                    .is_err(),
                "target should be refused: {blocked}"
            );
        }
        assert_eq!(
            validate_lab_target(
                "10.42.50.2",
                "10.42.50.0/24",
                &host_names,
                &host_ips,
                gateway
            )
            .expect("target inside subnet"),
            Ipv4Addr::new(10, 42, 50, 2)
        );
        assert_eq!(
            validate_lab_target(
                "10.42.50.1",
                "10.42.50.0/24",
                &host_names,
                &host_ips,
                gateway
            )
            .expect("first container address"),
            Ipv4Addr::new(10, 42, 50, 1)
        );
        let gateway_in_lab = Some(Ipv4Addr::new(10, 42, 50, 1));
        assert!(
            validate_lab_target(
                "10.42.50.1",
                "10.42.50.0/24",
                &host_names,
                &host_ips,
                gateway_in_lab
            )
            .is_err()
        );
        let host_ip_in_lab = vec![Ipv4Addr::new(10, 42, 50, 2)];
        assert!(
            validate_lab_target(
                "10.42.50.2",
                "10.42.50.0/24",
                &host_names,
                &host_ip_in_lab,
                gateway
            )
            .is_err()
        );
    }

    #[test]
    fn limits_are_bounded_by_manifest_minimum_and_host_budget() {
        let content = lab_contents()
            .expect("labs")
            .into_iter()
            .find(|lab| lab.manifest.id == "reflected-xss")
            .expect("lab");
        let host = LabHostInfo {
            arch: "amd64".to_string(),
            cpus: 2.0,
            memory_mb: 1024,
            cpu_budget: 1.5,
            memory_budget_mb: 768,
            podman_version: Some("6.2.1".to_string()),
            podman_available: true,
        };
        let defaults =
            validate_selected_limits(&content.manifest, &host, None, None).expect("defaults");
        assert_eq!(defaults.cpus, 0.5);
        assert_eq!(defaults.memory_mb, 192);
        assert_eq!(defaults.pids, 128);
        let raised = validate_selected_limits(&content.manifest, &host, Some(1.0), Some(512))
            .expect("raised within budget");
        assert_eq!(raised.cpus, 1.0);
        assert_eq!(raised.memory_mb, 512);
        let lowered = validate_selected_limits(&content.manifest, &host, Some(0.25), Some(128))
            .expect("lowered to minimum");
        assert_eq!(lowered.cpus, 0.25);
        assert_eq!(lowered.memory_mb, 128);
        assert!(validate_selected_limits(&content.manifest, &host, Some(1.6), None).is_err());
        assert!(validate_selected_limits(&content.manifest, &host, Some(0.1), None).is_err());
        assert!(validate_selected_limits(&content.manifest, &host, None, Some(100)).is_err());
        assert!(validate_selected_limits(&content.manifest, &host, None, Some(1024)).is_err());
        let tiny_host = LabHostInfo {
            memory_budget_mb: 100,
            ..host.clone()
        };
        assert!(validate_selected_limits(&content.manifest, &tiny_host, None, None).is_err());
        let cpu_small = LabHostInfo {
            cpu_budget: 0.4,
            ..host
        };
        assert!(validate_selected_limits(&content.manifest, &cpu_small, None, None).is_err());
    }

    #[test]
    fn catalog_hides_incompatible_labs_and_marks_runtime_missing_with_a_requirement() {
        let content = lab_contents()
            .expect("labs")
            .into_iter()
            .find(|lab| lab.manifest.id == "php2shell")
            .expect("lab");
        let base = LabHostInfo {
            arch: "amd64".to_string(),
            cpus: 8.0,
            memory_mb: 16384,
            cpu_budget: 6.0,
            memory_budget_mb: 12288,
            podman_version: Some("6.2.1".to_string()),
            podman_available: true,
        };
        assert!(entry_from_manifest(&content.manifest, &base, "embedded", None).is_some());
        let wrong_arch = LabHostInfo {
            arch: "arm64".to_string(),
            ..base.clone()
        };
        assert!(entry_from_manifest(&content.manifest, &wrong_arch, "embedded", None).is_none());
        let low_memory = LabHostInfo {
            memory_budget_mb: 128,
            ..base.clone()
        };
        assert!(entry_from_manifest(&content.manifest, &low_memory, "embedded", None).is_none());
        let low_cpu = LabHostInfo {
            cpu_budget: 0.25,
            ..base.clone()
        };
        assert!(entry_from_manifest(&content.manifest, &low_cpu, "embedded", None).is_none());
        let missing_runtime = LabHostInfo {
            podman_version: None,
            podman_available: false,
            ..base
        };
        let entry = entry_from_manifest(&content.manifest, &missing_runtime, "embedded", None)
            .expect("visible");
        assert_eq!(entry.runtime_state, "runtime-missing");
        assert!(entry.runtime_note.contains("Podman"));
    }

    #[test]
    fn capability_gates_hide_heavy_labs_and_gate_user_supplied_media() {
        let labs = lab_contents().expect("labs");
        let gitlab = &labs
            .iter()
            .find(|lab| lab.manifest.id == "gitlab-file-read")
            .expect("gitlab")
            .manifest;
        let host_16 = LabHostInfo {
            arch: "amd64".to_string(),
            cpus: 8.0,
            memory_mb: 16384,
            cpu_budget: 6.0,
            memory_budget_mb: 12288,
            podman_version: Some("6.2.1".to_string()),
            podman_available: true,
        };
        assert!(entry_from_manifest(gitlab, &host_16, "embedded", None).is_some());
        let host_8 = LabHostInfo {
            memory_mb: 8192,
            memory_budget_mb: 6144,
            ..host_16.clone()
        };
        assert!(entry_from_manifest(gitlab, &host_8, "embedded", None).is_none());
        let host_arm = LabHostInfo {
            arch: "arm64".to_string(),
            ..host_16.clone()
        };
        assert!(entry_from_manifest(gitlab, &host_arm, "embedded", None).is_none());
        let fake = fake_podman();
        let teamcity = detail_view(&fake.store, Some(&fake.binary), "teamcity-bypass")
            .expect("teamcity detail");
        assert!(teamcity.user_supplied_media);
        assert!(!teamcity.images.vulnerable.can_pull);
        assert!(!teamcity.license_acknowledged);
        assert!(teamcity.license_notice.is_some());
        let error = pull_image(
            &fake.store,
            &fake.binary,
            "teamcity-bypass",
            "vulnerable",
            teamcity
                .images
                .vulnerable
                .digest
                .as_deref()
                .expect("digest"),
            true,
        )
        .expect_err("user-supplied media is never pulled");
        assert!(error.message.contains("user-supplied"));
        let start_error = start_lab_inner(
            &fake.store,
            &fake.binary,
            StartParams {
                lab_id: "teamcity-bypass",
                project_id: None,
                variant: "vulnerable",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect_err("licence acknowledgement is required");
        assert!(start_error.message.contains("acknowledge"));
        let notice = teamcity.license_notice.as_deref().expect("notice");
        let hash = crate::lab_package::sha256_hex(notice.as_bytes());
        fake.store
            .acknowledge_lab_media("teamcity-bypass", &hash, now_millis())
            .expect("ack");
        let acknowledged = detail_view(&fake.store, Some(&fake.binary), "teamcity-bypass")
            .expect("teamcity detail");
        assert!(acknowledged.license_acknowledged);
        let build = image_plan_for(
            &fake.store,
            Some(&fake.binary),
            labs.iter()
                .find(|lab| lab.manifest.id == "tomcat-partial-put")
                .expect("tomcat"),
            "patched",
        )
        .expect("patched base plan");
        assert_eq!(
            build.base_reference.as_deref(),
            Some(
                "docker.io/library/tomcat@sha256:198d5da39249fba1ba899e34e40ea471bab4faf30cf9b3686db8a9098df18562"
            )
        );
        assert!(build.note.contains("base") || build.note.contains("Base") || build.can_start);
    }

    #[test]
    fn network_conflict_messages_trigger_a_subnet_retry() {
        assert!(network_conflict_message(
            "Error: netavark: subnet 10.42.100.0/24 is already used on the host or by another config"
        ));
        assert!(network_conflict_message("network already exists"));
        assert!(network_conflict_message("overlap with another network"));
        assert!(network_conflict_message("conflict"));
        assert!(!network_conflict_message("permission denied"));
    }

    #[test]
    fn parsers_handle_ports_routes_and_fib_trie() {
        assert_eq!(
            parse_podman_port_output("127.0.0.1:32768").expect("port"),
            32768
        );
        assert_eq!(
            parse_podman_port_output("127.0.0.1:49152/tcp").expect("port"),
            49152
        );
        for bad in ["0.0.0.0:32768", "[::]:32768", "127.0.0.1:0", "", "garbage"] {
            assert!(
                parse_podman_port_output(bad).is_err(),
                "should reject {bad}"
            );
        }
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlo1\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n";
        assert_eq!(
            parse_proc_route_default_gateway(route),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(parse_proc_route_default_gateway(""), None);
        let fib = "        |-- 10.42.50.2\n           /32 host LOCAL\n        |-- 192.168.1.108\n           /32 host LOCAL\n";
        assert_eq!(
            parse_fib_trie_addresses(fib),
            vec![
                Ipv4Addr::new(10, 42, 50, 2),
                Ipv4Addr::new(192, 168, 1, 108)
            ]
        );
        let meminfo = "MemTotal:       16384 kB\nMemFree: 1 kB\n";
        assert_eq!(parse_mem_total_mb(meminfo), Some(16));
        assert_eq!(parse_mem_total_mb("MemFree: 1 kB\n"), None);
    }

    #[test]
    fn fake_podman_lifecycle_start_exploit_isolation_stop_restart_reset_replay() {
        let fake = fake_podman();
        let content = find_content(&fake.store, "reflected-xss").expect("lab");
        let view = catalog_view(&fake.store, Some(&fake.binary)).expect("catalog");
        assert!(view.host.podman_available);
        assert!(view.labs.len() <= 29);
        assert!(view.labs.iter().any(|lab| lab.id == "reflected-xss"));
        assert!(view.labs.iter().any(|lab| lab.id == "stored-xss"));
        assert!(!view.paths.is_empty());
        let host = host_info(Some(&fake.binary));
        let expected_visible = lab_contents()
            .expect("labs")
            .iter()
            .filter(|lab| entry_from_manifest(&lab.manifest, &host, "embedded", None).is_some())
            .count();
        assert_eq!(view.labs.len(), expected_visible);

        let detail = detail_view(&fake.store, Some(&fake.binary), "reflected-xss").expect("detail");
        assert!(!detail.images.vulnerable.base_local);
        assert!(!detail.images.vulnerable.can_start);

        let error = pull_image(
            &fake.store,
            &fake.binary,
            "reflected-xss",
            "vulnerable",
            PYTHON_DIGEST,
            false,
        )
        .expect_err("confirmation required");
        assert!(error.message.contains("confirmation"));
        assert!(
            pull_image(
                &fake.store,
                &fake.binary,
                "reflected-xss",
                "vulnerable",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                true
            )
            .is_err()
        );
        let plan = pull_image(
            &fake.store,
            &fake.binary,
            "reflected-xss",
            "vulnerable",
            PYTHON_DIGEST,
            true,
        )
        .expect("pull base");
        assert!(plan.base_local);
        assert!(plan.approved);
        assert!(plan.base_digest.is_some());
        let attacker = image_plan(&fake.store, Some(&fake.binary), "reflected-xss", "attacker")
            .expect("attacker plan");
        assert!(attacker.local);
        assert!(attacker.can_start);

        let session = start_lab_inner(
            &fake.store,
            &fake.binary,
            StartParams {
                lab_id: "reflected-xss",
                project_id: None,
                variant: "vulnerable",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start");
        assert_eq!(session.status, "running");
        assert_eq!(session.variant, "vulnerable");
        assert_eq!(session.target_host, "127.0.0.1");
        assert!(session.target_port > 0);
        assert!(session.target_ip.starts_with("10.42."));
        assert!(session.progress.target_started);
        assert!(session.image_ref.contains("reflected-xss-vulnerable"));
        let state: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&fake.state_path).expect("state"))
                .expect("json");
        assert!(
            state["nft"]
                .as_array()
                .expect("nft")
                .iter()
                .any(|item| item.as_str().unwrap_or("").contains("169.254.0.0/16"))
        );

        let error = run_exploit(&fake.store, &fake.binary, "missing").expect_err("missing");
        assert!(error.message.contains("unknown lab session"));

        let exploited = run_exploit(&fake.store, &fake.binary, &session.id).expect("exploit");
        assert_eq!(exploited.result, "exploited");
        assert!(
            exploited
                .transcript
                .contains(content.expected.vulnerable.marker.as_str())
        );
        assert!(exploited.progress.exploit_run);
        assert!(!exploited.progress.patched_control);

        let saved =
            save_transcript(&fake.store, &session.id, "typed in target shell").expect("save");
        assert!(saved.transcript.contains("typed in target shell"));
        let marked = mark_progress(&fake.store, &session.id, "briefing").expect("progress");
        assert!(marked.progress.briefing);
        assert!(mark_progress(&fake.store, &session.id, "unknown").is_err());

        let report = probe_isolation(&fake.store, &fake.binary, &session.id).expect("probe");
        assert!(report.passed, "{:?}", report);
        assert!(report.gateway_blocked);
        assert!(report.public_blocked);
        assert!(report.caps_dropped);
        assert!(report.loopback_published);
        let session = get_session(&fake.store, &session.id).expect("session");
        assert!(session.progress.isolation_checked);

        let stopped = stop_session(&fake.store, &fake.binary, &session.id).expect("stop");
        assert_eq!(stopped.status, "stopped");
        assert!(run_exploit(&fake.store, &fake.binary, &session.id).is_err());
        let restarted = restart_session(&fake.store, &fake.binary, &session.id).expect("restart");
        assert_eq!(restarted.status, "running");
        assert_eq!(restarted.target_port, session.target_port);
        let stopped_again = stop_session(&fake.store, &fake.binary, &session.id).expect("stop");
        assert_eq!(stopped_again.status, "stopped");
        let (reset, outcome) =
            reset_session_inner(&fake.store, &fake.binary, &session.id).expect("reset");
        assert_eq!(reset.status, "reset");
        assert!(reset.reset_at.is_some());
        assert!(outcome.containers_gone && outcome.network_gone && outcome.volumes_gone);
        assert!(outcome.ports_closed);
        let reset_view = get_session(&fake.store, &session.id).expect("reset view");
        assert!(reset_view.progress.reset);
        let (again, _) =
            reset_session_inner(&fake.store, &fake.binary, &session.id).expect("idempotent reset");
        assert_eq!(again.status, "reset");

        let patched = start_lab_inner(
            &fake.store,
            &fake.binary,
            StartParams {
                lab_id: "reflected-xss",
                project_id: None,
                variant: "patched",
                cpus: Some(0.5),
                memory_mb: Some(192),
                replayed_from: None,
            },
        )
        .expect("start patched");
        assert_eq!(patched.variant, "patched");
        let patched_result =
            run_exploit(&fake.store, &fake.binary, &patched.id).expect("patched run");
        assert_eq!(patched_result.result, "patched_held");
        assert!(patched_result.progress.patched_control);
        assert!(!patched_result.progress.exploit_run);

        let replayed = replay_session(&fake.store, &fake.binary, &patched.id).expect("replay");
        assert_ne!(replayed.id, patched.id);
        assert_ne!(replayed.run_id, patched.run_id);
        assert_eq!(replayed.replayed_from.as_deref(), Some(patched.id.as_str()));
        assert_eq!(replayed.result, "none");
        let previous = get_session(&fake.store, &patched.id).expect("previous");
        assert_eq!(previous.status, "replayed");
        assert!(previous.transcript.contains("patched_held"));

        let orphan_report = cleanup_orphans(&fake.store, &fake.binary).expect("orphan cleanup");
        assert!(orphan_report.containers_removed >= 1);
        assert!(orphan_report.networks_removed >= 1);
        assert!(orphan_report.sessions_marked >= 1);
        let orphaned = get_session(&fake.store, &replayed.id).expect("orphaned");
        assert_eq!(orphaned.status, "reset");
    }

    #[test]
    fn bundled_tier1_image_plans_pin_digests_and_missing_patched_recipes_are_explicit() {
        let fake = fake_podman();
        let host = host_info(Some(&fake.binary));
        assert!(host.podman_available);
        let contents = lab_contents().expect("labs");
        for content in &contents {
            let vulnerable = image_plan_for(&fake.store, Some(&fake.binary), content, "vulnerable")
                .expect("vulnerable plan");
            if content.manifest.target.kind == "build" {
                assert!(
                    vulnerable.reference.is_some()
                        && vulnerable.base_reference.is_some()
                        && vulnerable.base_digest.is_some(),
                    "{} build plan missing reference",
                    content.manifest.id
                );
            } else {
                assert!(
                    vulnerable.reference.is_some() && vulnerable.digest.is_some(),
                    "{} vulnerable plan missing reference",
                    content.manifest.id
                );
            }
            let patched = image_plan_for(&fake.store, Some(&fake.binary), content, "patched")
                .expect("patched plan");
            if content.manifest.target.kind == "image"
                && content.manifest.target.patched_image.is_none()
            {
                assert!(!patched.can_start);
                assert!(patched.reference.is_none());
                assert!(patched.note.contains("patched control"));
            }
            if content.manifest.target.kind == "build" {
                assert!(
                    patched
                        .reference
                        .as_deref()
                        .is_some_and(|reference| reference.contains("-patched"))
                );
                assert!(patched.base_digest.is_some());
            }
        }
        let shellshock =
            detail_view(&fake.store, Some(&fake.binary), "shellshock").expect("detail");
        assert!(shellshock.exploit.contains("assert_target_allowed"));
        assert!(shellshock.patch.contains("Patch"));
        assert!(shellshock.expected.vulnerable.marker.contains("SHELLSHOCK"));
        assert!(
            shellshock
                .images
                .vulnerable
                .reference
                .expect("reference")
                .contains("vulhub/bash@sha256:")
        );
        assert!(image_plan(&fake.store, None, "shellshock", "vulnerable").is_ok());
    }

    #[test]
    #[ignore = "requires rootless Podman and the pinned Python image"]
    fn live_podman_pilot_vulnerable_patched_isolation_and_reset() {
        let podman = podman_binary().expect("podman");
        let directory = tempfile::tempdir().expect("temp dir");
        let store =
            Store::open(directory.path().join("data/crucible/crucible.sqlite3")).expect("store");
        let session = start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id: "reflected-xss",
                project_id: None,
                variant: "vulnerable",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start vulnerable");
        println!(
            "session port={} ip={} subnet={}",
            session.target_port, session.target_ip, session.subnet
        );
        let exploited = run_exploit(&store, &podman, &session.id).expect("exploit");
        assert_eq!(exploited.result, "exploited", "{}", exploited.result_detail);
        println!("exploit detail: {}", exploited.result_detail);
        let report = probe_isolation(&store, &podman, &session.id).expect("isolation");
        assert!(report.passed, "{:?}", report);
        println!("isolation: {}", report.detail);
        let (reset, outcome) = reset_session_inner(&store, &podman, &session.id).expect("reset");
        assert_eq!(reset.status, "reset");
        assert!(
            outcome.containers_gone
                && outcome.network_gone
                && outcome.volumes_gone
                && outcome.ports_closed
        );

        let patched = start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id: "reflected-xss",
                project_id: None,
                variant: "patched",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start patched");
        let patched_result = run_exploit(&store, &podman, &patched.id).expect("patched exploit");
        assert_eq!(
            patched_result.result, "patched_held",
            "{}",
            patched_result.result_detail
        );
        println!("patched detail: {}", patched_result.result_detail);
        let (patched_reset, patched_outcome) =
            reset_session_inner(&store, &podman, &patched.id).expect("patched reset");
        assert_eq!(patched_reset.status, "reset");
        assert!(
            patched_outcome.containers_gone
                && patched_outcome.network_gone
                && patched_outcome.ports_closed
        );
    }

    fn live_pilot_round_trip(lab_id: &str) {
        let podman = podman_binary().expect("podman");
        let directory = tempfile::tempdir().expect("temp dir");
        let store =
            Store::open(directory.path().join("data/crucible/crucible.sqlite3")).expect("store");
        let session = start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id,
                project_id: None,
                variant: "vulnerable",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start vulnerable");
        let exploited = run_exploit(&store, &podman, &session.id).expect("exploit");
        assert_eq!(exploited.result, "exploited", "{}", exploited.result_detail);
        let report = probe_isolation(&store, &podman, &session.id).expect("isolation");
        assert!(report.passed, "{:?}", report);
        let (reset, outcome) = reset_session_inner(&store, &podman, &session.id).expect("reset");
        assert_eq!(reset.status, "reset");
        assert!(
            outcome.containers_gone
                && outcome.network_gone
                && outcome.volumes_gone
                && outcome.ports_closed
        );
        let patched = start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id,
                project_id: None,
                variant: "patched",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start patched");
        let patched_result = run_exploit(&store, &podman, &patched.id).expect("patched exploit");
        assert_eq!(
            patched_result.result, "patched_held",
            "{}",
            patched_result.result_detail
        );
        let (patched_reset, patched_outcome) =
            reset_session_inner(&store, &podman, &patched.id).expect("patched reset");
        assert_eq!(patched_reset.status, "reset");
        assert!(
            patched_outcome.containers_gone
                && patched_outcome.network_gone
                && patched_outcome.ports_closed
        );
    }

    #[test]
    #[ignore = "requires rootless Podman and the pinned Python image"]
    fn live_podman_sql_injection_vulnerable_patched_isolation_and_reset() {
        live_pilot_round_trip("sql-injection");
    }

    #[test]
    #[ignore = "requires rootless Podman, the pinned Python image and gcc image"]
    fn live_podman_stack_overflow_vulnerable_patched_isolation_and_reset() {
        live_pilot_round_trip("stack-overflow");
    }

    #[test]
    #[ignore = "requires rootless Podman and the pinned Python image"]
    fn live_podman_new_concept_labs_vulnerable_patched_isolation_and_reset() {
        for lab_id in [
            "stored-xss",
            "dom-xss",
            "csrf",
            "ssrf",
            "auth-idor",
            "deserialization",
        ] {
            eprintln!("live concept lab: {lab_id}");
            live_pilot_round_trip(lab_id);
        }
    }

    #[test]
    #[ignore = "requires rootless Podman and the pinned Python image"]
    fn live_podman_target_shell_pty_runs_inside_the_container() {
        struct CollectSink(std::sync::Mutex<Vec<crate::terminal::TerminalEvent>>);
        impl crate::terminal::TerminalEventSink for CollectSink {
            fn emit(&self, event: crate::terminal::TerminalEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let podman = podman_binary().expect("podman");
        let directory = tempfile::tempdir().expect("temp dir");
        let store =
            Store::open(directory.path().join("data/crucible/crucible.sqlite3")).expect("store");
        let session = start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id: "reflected-xss",
                project_id: None,
                variant: "vulnerable",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start");
        let manager = crate::terminal::TerminalManager::new();
        let sink = std::sync::Arc::new(CollectSink(std::sync::Mutex::new(Vec::new())));
        let terminal_id = manager
            .open_program(
                &podman,
                &[
                    "exec".to_string(),
                    "-it".to_string(),
                    session.container_name.clone(),
                    "/bin/sh".to_string(),
                ],
                80,
                24,
                sink.clone(),
            )
            .expect("open pty");
        manager
            .write(&terminal_id, "echo CRUCIBLE_PTY_OK\nexit\n")
            .expect("write");
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut transcript = String::new();
        while Instant::now() < deadline {
            transcript = manager.transcript(&terminal_id).unwrap_or_default();
            if transcript.contains("CRUCIBLE_PTY_OK") {
                break;
            }
            std::thread::park_timeout(Duration::from_millis(100));
        }
        let _ = manager.close(&terminal_id);
        assert!(
            transcript.contains("CRUCIBLE_PTY_OK"),
            "transcript: {transcript}"
        );
        let (reset, _) = reset_session_inner(&store, &podman, &session.id).expect("reset");
        assert_eq!(reset.status, "reset");
    }

    #[test]
    #[ignore = "requires rootless Podman and the pinned PHP image"]
    fn live_podman_php2shell_starts_and_cgroups_contain_a_memory_hog() {
        let podman = podman_binary().expect("podman");
        let content = crate::lab_content::lab_contents()
            .expect("labs")
            .into_iter()
            .find(|lab| lab.manifest.id == "php2shell")
            .expect("lab");
        let image = content.manifest.target.image.clone().expect("image");
        if !podman_image_exists(&podman, &image).expect("image exists") {
            eprintln!("skipping: php image is not local");
            return;
        }
        let directory = tempfile::tempdir().expect("temp dir");
        let store =
            Store::open(directory.path().join("data/crucible/crucible.sqlite3")).expect("store");
        let started = Instant::now();
        let session = start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id: "php2shell",
                project_id: None,
                variant: "vulnerable",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start php2shell");
        let start_ms = started.elapsed().as_millis();
        println!(
            "php2shell start_ms={start_ms} port={} ip={}",
            session.target_port, session.target_ip
        );
        assert!(start_ms < 180_000);
        let total_mb = host_memory_mb();
        let cpus = host_cpus();
        let (sender, receiver) = std::sync::mpsc::channel();
        let podman_thread = podman.clone();
        let container = session.container_name.clone();
        let worker = std::thread::spawn(move || {
            let captured = capture_argv_blocking(
                &podman_thread,
                &[
                    "exec",
                    &container,
                    "php",
                    "-d",
                    "memory_limit=-1",
                    "-r",
                    "$value = str_repeat('x', 1024 * 1024 * 1024); echo strlen($value);",
                ],
                Duration::from_secs(20),
                64 * 1024,
            );
            let _ = sender.send(captured);
        });
        let mut min_available_kb = u64::MAX;
        let mut max_load = 0.0_f64;
        let captured = loop {
            if let Ok(content) = fs::read_to_string("/proc/meminfo") {
                for line in content.lines() {
                    if let Some(rest) = line.strip_prefix("MemAvailable:")
                        && let Some(kb) = rest
                            .split_whitespace()
                            .next()
                            .and_then(|value| value.parse::<u64>().ok())
                    {
                        min_available_kb = min_available_kb.min(kb);
                    }
                }
            }
            if let Ok(content) = fs::read_to_string("/proc/loadavg")
                && let Some(load) = content
                    .split_whitespace()
                    .next()
                    .and_then(|value| value.parse::<f64>().ok())
            {
                max_load = max_load.max(load);
            }
            match receiver.try_recv() {
                Ok(result) => break result,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    std::thread::park_timeout(Duration::from_millis(50))
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    break Err(AppError::new("worker disconnected"));
                }
            }
        };
        let _ = worker.join();
        let captured = captured.expect("podman exec");
        let inspect_after =
            podman_inspect(&podman, &session.container_name).expect("inspect after");
        let oom_killed = inspect_after
            .get("State")
            .and_then(|value| value.get("OOMKilled"))
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        let running_after = container_running(&inspect_after);
        let cgroup_path = inspect_after
            .get("State")
            .and_then(|value| value.get("CgroupPath"))
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let mut memory_events = String::new();
        if !cgroup_path.is_empty() {
            let path = format!("/sys/fs/cgroup{cgroup_path}/memory.events");
            memory_events = fs::read_to_string(&path).unwrap_or_default();
        }
        println!(
            "exec exit={:?} timed_out={} oom_killed={} running_after={} min_available_mb={} total_mb={total_mb} max_load={max_load:.2} cpus={cpus} cgroup={cgroup_path} memory_events={:?}",
            captured.exit_code,
            captured.timed_out,
            oom_killed,
            running_after,
            min_available_kb / 1024,
            memory_events.replace('\n', "; ")
        );
        let event_count = |name: &str| -> u64 {
            memory_events
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    (fields.next() == Some(name))
                        .then(|| fields.next().and_then(|value| value.parse::<u64>().ok()))
                        .flatten()
                })
                .unwrap_or(0)
        };
        let oom_events =
            event_count("oom") + event_count("oom_kill") + event_count("oom_group_kill");
        assert!(
            captured.exit_code != Some(0) || captured.timed_out || oom_killed || !running_after
        );
        assert!(
            oom_events > 0 || oom_killed || !running_after,
            "memory hog was not contained by the cgroup: exit={:?} oom_killed={oom_killed} running_after={running_after} memory_events={memory_events}",
            captured.exit_code
        );
        assert!(
            min_available_kb / 1024 > total_mb / 10,
            "host memory dropped below 10%"
        );
        assert!(max_load < cpus * 4.0, "host load stayed responsive");
        let (reset, outcome) = reset_session_inner(&store, &podman, &session.id).expect("reset");
        assert_eq!(reset.status, "reset");
        assert!(
            outcome.containers_gone
                && outcome.network_gone
                && outcome.volumes_gone
                && outcome.ports_closed
        );
    }

    #[test]
    #[ignore = "requires rootless Podman and the pinned Python image"]
    fn live_podman_orphan_cleanup_removes_leftover_resources_and_marks_sessions() {
        let podman = podman_binary().expect("podman");
        let directory = tempfile::tempdir().expect("temp dir");
        let store =
            Store::open(directory.path().join("data/crucible/crucible.sqlite3")).expect("store");
        let session = start_lab_inner(
            &store,
            &podman,
            StartParams {
                lab_id: "reflected-xss",
                project_id: None,
                variant: "vulnerable",
                cpus: None,
                memory_mb: None,
                replayed_from: None,
            },
        )
        .expect("start");
        let report = cleanup_orphans(&store, &podman).expect("cleanup");
        println!("orphan cleanup: {}", report.detail);
        assert!(report.containers_removed >= 1);
        assert!(report.networks_removed >= 1);
        assert!(report.sessions_marked >= 1);
        let marked = get_session(&store, &session.id).expect("session");
        assert_eq!(marked.status, "reset");
        assert!(wait_port_closed(session.target_port));
        let filtered = podman_capture(
            &podman,
            &[
                "ps",
                "-a",
                "--filter",
                &format!("label=crucible.lab.session={}", session.id),
                "--format",
                "{{.Names}}",
            ],
            PODMAN_SHORT_PATIENCE,
            4096,
        )
        .expect("ps filtered");
        assert!(String::from_utf8_lossy(&filtered.stdout).trim().is_empty());
        let network = podman_capture(
            &podman,
            &["network", "exists", &session.network_name],
            PODMAN_SHORT_PATIENCE,
            4096,
        )
        .expect("network exists");
        assert_ne!(network.exit_code, Some(0));
    }

    #[test]
    #[ignore = "requires rootless Podman with local images"]
    fn live_podman_can_run_a_noop_command() {
        let podman = podman_binary().expect("podman");
        let captured = capture_argv_blocking(&podman, &["--version"], Duration::from_secs(5), 4096)
            .expect("version");
        assert_eq!(captured.exit_code, Some(0));
        let _ = (Command::new("/usr/bin/true"), Stdio::null());
    }
}

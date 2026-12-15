use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::State;

use crate::error::AppError;
use crate::settings::SafetyMode;
use crate::storage::{
    CveEvidence, Project, SCRATCH_PROJECT_ID, Store, now_millis, redacted_args, secret_arg_values,
};

const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;
const MAX_JOBS: usize = 100;
const MAX_CVE_RUNS: usize = 500;
const MAX_AUDITS: usize = 100;
const MAX_HANDSHAKES: usize = 200;
const MAX_ARSENAL_RUNS: usize = 200;
const MAX_FINDINGS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectReportView {
    pub project_id: String,
    pub format: String,
    pub redacted: bool,
    pub path: String,
    pub content: String,
    pub sha256: String,
    pub evidence_count: usize,
    pub generated_at: i64,
}

#[derive(Debug, Clone)]
pub struct BuiltReport {
    pub format: String,
    pub extension: &'static str,
    pub content: String,
    pub sha256: String,
    pub evidence_count: usize,
    pub generated_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvidenceItem {
    id: String,
    kind: String,
    title: String,
    sha256: Option<String>,
    size_bytes: Option<u64>,
    detail: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportSummary {
    jobs: usize,
    cve_runs: usize,
    audits: usize,
    findings: usize,
    handshakes: usize,
    arsenal_runs: usize,
    evidence: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportJob {
    id: String,
    tool: String,
    args: Vec<String>,
    status: String,
    exit_code: Option<i32>,
    started_at: i64,
    finished_at: Option<i64>,
    log_sha256: Option<String>,
    log_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportCveRun {
    id: String,
    entry_id: String,
    variant_id: String,
    target: String,
    mode: SafetyMode,
    variant_mode: SafetyMode,
    status: String,
    confidence: String,
    reason: String,
    evidence: CveEvidence,
    started_at: i64,
    finished_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportFinding {
    severity: String,
    status: String,
    confidence: String,
    cve: Option<String>,
    title: String,
    device_ip: String,
    evidence: String,
    remediation: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportAudit {
    id: String,
    subnet: String,
    level: String,
    status: String,
    started_at: i64,
    finished_at: Option<i64>,
    findings: Vec<ReportFinding>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportHandshake {
    id: String,
    name: Option<String>,
    ssid: Option<String>,
    bssid: Option<String>,
    kind: String,
    hash_type: String,
    status: String,
    cracked: bool,
    sha256: String,
    size_bytes: u64,
    passphrase: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportArsenalRun {
    id: String,
    template_id: String,
    name: String,
    mode: SafetyMode,
    tool: String,
    args: Vec<String>,
    job_id: String,
    started_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportData {
    title: &'static str,
    generated_at: i64,
    redacted: bool,
    project: Project,
    summary: ReportSummary,
    evidence: Vec<EvidenceItem>,
    jobs: Vec<ReportJob>,
    cve_runs: Vec<ReportCveRun>,
    audits: Vec<ReportAudit>,
    handshakes: Vec<ReportHandshake>,
    arsenal_runs: Vec<ReportArsenalRun>,
    limits: Vec<String>,
}

struct Scrubber {
    secrets: Vec<String>,
    redacted: bool,
}

impl Scrubber {
    fn new(secrets: Vec<String>, redacted: bool) -> Self {
        let mut unique = HashSet::new();
        let mut ordered = Vec::new();
        for secret in secrets {
            if secret.trim().is_empty() || !unique.insert(secret.clone()) {
                continue;
            }
            ordered.push(secret);
        }
        ordered.sort_by_key(|value| std::cmp::Reverse(value.len()));
        Self {
            secrets: ordered,
            redacted,
        }
    }

    fn text(&self, value: &str) -> String {
        if !self.redacted {
            return value.to_string();
        }
        let mut output = value.to_string();
        for secret in &self.secrets {
            output = output.replace(secret, "[redacted]");
        }
        output
    }

    fn option(&self, value: Option<&String>) -> Option<String> {
        value.map(|text| self.text(text))
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn hash_file(path: &Path) -> Option<(String, u64)> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size = size.saturating_add(read as u64);
    }
    let digest = hasher.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    Some((output, size))
}

pub(crate) fn safe_stem(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

pub(crate) fn write_private_file(
    reports_dir: &Path,
    filename: &str,
    content: &str,
) -> Result<PathBuf, AppError> {
    crate::storage::create_private_dir(reports_dir)?;
    let path = reports_dir.join(filename);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    file.write_all(content.as_bytes())?;
    file.flush()?;
    file.sync_all()?;
    Ok(path)
}

pub fn build(
    store: &Store,
    project_id: &str,
    format: &str,
    redacted: bool,
) -> Result<BuiltReport, AppError> {
    let format = match format.trim().to_ascii_lowercase().as_str() {
        "md" | "markdown" => "markdown",
        "json" => "json",
        _ => return Err(AppError::invalid("report format must be markdown or json")),
    };
    let project = store
        .get_project(project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
    let jobs = store.list_jobs(Some(project_id), MAX_JOBS)?;
    let cve_runs: Vec<_> = store
        .list_cve_runs(MAX_CVE_RUNS)?
        .into_iter()
        .filter(|run| run.project_id == project_id)
        .collect();
    let audits_summary = store.list_audits(Some(project_id), MAX_AUDITS)?;
    let mut audits_full = Vec::with_capacity(audits_summary.len());
    for summary in &audits_summary {
        if let Some(audit) = store.get_audit(&summary.id)? {
            audits_full.push(audit);
        }
    }
    let handshakes = store.list_handshakes(Some(project_id))?;
    let arsenal_runs = store.list_arsenal_runs(Some(project_id), MAX_ARSENAL_RUNS)?;

    let mut secrets = Vec::new();
    for handshake in &handshakes {
        if let Some(passphrase) = &handshake.passphrase {
            secrets.push(passphrase.clone());
        }
    }
    for job in &jobs {
        secrets.extend(secret_arg_values(&job.tool, &job.args));
    }
    for run in &arsenal_runs {
        secrets.extend(secret_arg_values(&run.tool, &run.args));
    }
    let scrubber = Scrubber::new(secrets, redacted);

    let mut evidence = Vec::new();
    let mut report_jobs = Vec::with_capacity(jobs.len());
    for job in &jobs {
        let (log_sha256, log_bytes) = hash_file(&store.job_output_path(&job.id))
            .map_or((None, None), |(hash, size)| (Some(hash), Some(size)));
        let args = if redacted {
            redacted_args(&job.tool, &job.args)
        } else {
            job.args.clone()
        }
        .into_iter()
        .map(|argument| scrubber.text(&argument))
        .collect::<Vec<String>>();
        let title = scrubber.text(&format!("{} job {}", job.tool, job.id));
        evidence.push(EvidenceItem {
            id: format!("job:{}", job.id),
            kind: "job-log".to_string(),
            title: title.clone(),
            sha256: log_sha256.clone(),
            size_bytes: log_bytes,
            detail: format!(
                "{} · exit {}",
                job.status.as_str(),
                job.exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "none".to_string())
            ),
        });
        report_jobs.push(ReportJob {
            id: job.id.clone(),
            tool: job.tool.clone(),
            args,
            status: job.status.as_str().to_string(),
            exit_code: job.exit_code,
            started_at: job.started_at,
            finished_at: job.finished_at,
            log_sha256,
            log_bytes,
        });
    }

    let mut report_cve_runs = Vec::with_capacity(cve_runs.len());
    for run in &cve_runs {
        let evidence_bytes = serde_json::to_vec(&run.evidence)?;
        let evidence_hash = run
            .evidence
            .body_sha256
            .clone()
            .unwrap_or_else(|| sha256_hex(&evidence_bytes));
        evidence.push(EvidenceItem {
            id: format!("cve:{}", run.id),
            kind: "cve-run".to_string(),
            title: scrubber.text(&format!(
                "{} / {} against {}",
                run.entry_id, run.variant_id, run.target
            )),
            sha256: Some(evidence_hash),
            size_bytes: Some(evidence_bytes.len() as u64),
            detail: format!("{} · {}", run.status.as_str(), run.confidence.as_str()),
        });
        report_cve_runs.push(ReportCveRun {
            id: run.id.clone(),
            entry_id: run.entry_id.clone(),
            variant_id: run.variant_id.clone(),
            target: scrubber.text(&run.target),
            mode: run.mode,
            variant_mode: run.variant_mode,
            status: run.status.as_str().to_string(),
            confidence: run.confidence.as_str().to_string(),
            reason: scrubber.text(&run.reason),
            evidence: run.evidence.clone(),
            started_at: run.started_at,
            finished_at: run.finished_at,
        });
    }

    let mut report_audits = Vec::with_capacity(audits_full.len());
    let mut finding_count = 0usize;
    for audit in &audits_full {
        let mut findings = Vec::new();
        for finding in &audit.findings {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            let device_ip = audit
                .devices
                .iter()
                .find(|device| device.id == finding.device_id)
                .map(|device| device.ip.clone())
                .unwrap_or_else(|| "unknown".to_string());
            let title = scrubber.text(&finding.title);
            let evidence_text = scrubber.text(&finding.evidence);
            let remediation = scrubber.text(&finding.remediation);
            let hash_input = format!("{title}|{evidence_text}|{remediation}");
            evidence.push(EvidenceItem {
                id: format!("finding:{}", finding.id),
                kind: "audit-finding".to_string(),
                title: title.clone(),
                sha256: Some(sha256_hex(hash_input.as_bytes())),
                size_bytes: Some(hash_input.len() as u64),
                detail: format!("{} · {}", finding.severity, finding.status),
            });
            findings.push(ReportFinding {
                severity: finding.severity.clone(),
                status: finding.status.clone(),
                confidence: finding.confidence.as_str().to_string(),
                cve: finding.cve.clone(),
                title,
                device_ip,
                evidence: evidence_text,
                remediation,
            });
            finding_count += 1;
        }
        report_audits.push(ReportAudit {
            id: audit.id.clone(),
            subnet: audit.subnet.clone(),
            level: audit.level.as_str().to_string(),
            status: audit.status.as_str().to_string(),
            started_at: audit.started_at,
            finished_at: audit.finished_at,
            findings,
        });
    }

    let mut report_handshakes = Vec::with_capacity(handshakes.len());
    for handshake in &handshakes {
        let title = if redacted {
            format!("handshake {}", handshake.id)
        } else {
            handshake.name.clone()
        };
        evidence.push(EvidenceItem {
            id: format!("handshake:{}", handshake.id),
            kind: "handshake".to_string(),
            title: scrubber.text(&title),
            sha256: Some(handshake.sha256.clone()),
            size_bytes: Some(handshake.size_bytes),
            detail: format!(
                "{} · {} · cracked {}",
                handshake.kind, handshake.status, handshake.cracked
            ),
        });
        report_handshakes.push(ReportHandshake {
            id: handshake.id.clone(),
            name: if redacted {
                None
            } else {
                Some(scrubber.text(&handshake.name))
            },
            ssid: if redacted {
                None
            } else {
                scrubber.option(handshake.ssid.as_ref())
            },
            bssid: if redacted {
                None
            } else {
                scrubber.option(handshake.bssid.as_ref())
            },
            kind: handshake.kind.clone(),
            hash_type: handshake.hash_type.clone(),
            status: handshake.status.clone(),
            cracked: handshake.cracked,
            sha256: handshake.sha256.clone(),
            size_bytes: handshake.size_bytes,
            passphrase: if redacted {
                None
            } else {
                scrubber.option(handshake.passphrase.as_ref())
            },
        });
    }

    let mut report_arsenal_runs = Vec::with_capacity(arsenal_runs.len());
    for run in &arsenal_runs {
        let rendered = serde_json::to_string(&run.args)?;
        let args: Vec<String> = if redacted {
            redacted_args(&run.tool, &run.args)
        } else {
            run.args.clone()
        }
        .into_iter()
        .map(|argument| scrubber.text(&argument))
        .collect();
        evidence.push(EvidenceItem {
            id: format!("arsenal:{}", run.id),
            kind: "arsenal-run".to_string(),
            title: scrubber.text(&format!("{} run {}", run.name, run.id)),
            sha256: Some(sha256_hex(rendered.as_bytes())),
            size_bytes: Some(rendered.len() as u64),
            detail: format!("{} · job {}", run.mode.as_str(), run.job_id),
        });
        report_arsenal_runs.push(ReportArsenalRun {
            id: run.id.clone(),
            template_id: run.template_id.clone(),
            name: scrubber.text(&run.name),
            mode: run.mode,
            tool: run.tool.clone(),
            args,
            job_id: run.job_id.clone(),
            started_at: run.started_at,
        });
    }

    let generated_at = now_millis();
    let data = ReportData {
        title: "Project evidence report",
        generated_at,
        redacted,
        project,
        summary: ReportSummary {
            jobs: report_jobs.len(),
            cve_runs: report_cve_runs.len(),
            audits: report_audits.len(),
            findings: finding_count,
            handshakes: report_handshakes.len(),
            arsenal_runs: report_arsenal_runs.len(),
            evidence: evidence.len(),
        },
        evidence,
        jobs: report_jobs,
        cve_runs: report_cve_runs,
        audits: report_audits,
        handshakes: report_handshakes,
        arsenal_runs: report_arsenal_runs,
        limits: vec![
            format!("Up to {MAX_JOBS} most recent jobs, {MAX_CVE_RUNS} CVE runs, {MAX_AUDITS} audits, {MAX_HANDSHAKES} handshakes and {MAX_ARSENAL_RUNS} Arsenal runs are included."),
            "Parsed Hydra and Cameradar output is not stored in the database; their job logs are referenced by SHA-256 and size only.".to_string(),
            "The report is generated from stored local data and does not run any tool or upload anything.".to_string(),
        ],
    };

    let content = if format == "json" {
        serde_json::to_string_pretty(&data)?
    } else {
        render_markdown(&data)
    };
    if content.len() > MAX_REPORT_BYTES {
        return Err(AppError::invalid(format!(
            "report exceeds {MAX_REPORT_BYTES} bytes"
        )));
    }
    let sha256 = sha256_hex(content.as_bytes());
    Ok(BuiltReport {
        format: format.to_string(),
        extension: if format == "json" { "json" } else { "md" },
        content,
        sha256,
        evidence_count: data.summary.evidence,
        generated_at,
    })
}

fn md_cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn render_markdown(data: &ReportData) -> String {
    let mut output = String::new();
    output.push_str(&format!("# {}\n\n", data.title));
    output.push_str(&format!(
        "Generated by Crucible · project `{}` ({}) · generated at {} ms · {}\n\n",
        data.project.id,
        md_cell(&data.project.name),
        data.generated_at,
        if data.redacted {
            "share export (redacted)"
        } else {
            "local report"
        }
    ));
    output.push_str("## Scope\n\n");
    output.push_str(&format!(
        "- Project: {}\n- Scope: {}\n\n",
        md_cell(&data.project.name),
        if data.project.scope.trim().is_empty() {
            "no saved scope".to_string()
        } else {
            md_cell(&data.project.scope)
        }
    ));
    output.push_str("## Summary\n\n");
    output.push_str(&format!(
        "- Jobs: {}\n- CVE runs: {}\n- Audits: {}\n- Findings: {}\n- Handshakes: {}\n- Arsenal runs: {}\n- Evidence items: {}\n\n",
        data.summary.jobs,
        data.summary.cve_runs,
        data.summary.audits,
        data.summary.findings,
        data.summary.handshakes,
        data.summary.arsenal_runs,
        data.summary.evidence
    ));
    output.push_str("## Evidence manifest\n\n");
    output
        .push_str("| ID | Kind | Title | SHA-256 | Bytes | Detail |\n|---|---|---|---|---:|---|\n");
    for item in &data.evidence {
        output.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            md_cell(&item.id),
            md_cell(&item.kind),
            md_cell(&item.title),
            item.sha256
                .as_deref()
                .map_or_else(|| "unavailable".to_string(), |hash| format!("`{hash}`")),
            item.size_bytes
                .map(|size| size.to_string())
                .unwrap_or_else(|| "unavailable".to_string()),
            md_cell(&item.detail)
        ));
    }
    output.push('\n');
    output.push_str("## Audits and findings\n\n");
    if data.audits.is_empty() {
        output.push_str("No stored audits in this project.\n\n");
    } else {
        for audit in &data.audits {
            output.push_str(&format!(
                "### Audit `{}` — {} ({}, {})\n\n",
                audit.id, audit.subnet, audit.level, audit.status
            ));
            if audit.findings.is_empty() {
                output.push_str("No confirmed findings.\n\n");
            }
            for finding in &audit.findings {
                output.push_str(&format!(
                    "#### [{}] {}\n\n- Device: {}\n- Confidence: {}\n- CVE: {}\n- Status: {}\n- Evidence: {}\n- Remediation: {}\n\n",
                    finding.severity.to_ascii_uppercase(),
                    md_cell(&finding.title),
                    md_cell(&finding.device_ip),
                    md_cell(&finding.confidence),
                    finding.cve.as_deref().unwrap_or("configuration / hygiene"),
                    md_cell(&finding.status),
                    md_cell(&finding.evidence),
                    md_cell(&finding.remediation)
                ));
            }
        }
    }
    output.push_str("## CVE runs\n\n");
    if data.cve_runs.is_empty() {
        output.push_str("No stored CVE runs in this project.\n\n");
    } else {
        for run in &data.cve_runs {
            output.push_str(&format!(
                "- `{}` {} / {} against {} — {} ({}) · {}\n",
                run.id,
                run.entry_id,
                run.variant_id,
                md_cell(&run.target),
                run.status,
                run.confidence,
                md_cell(&run.reason)
            ));
        }
        output.push('\n');
    }
    output.push_str("## Handshakes\n\n");
    if data.handshakes.is_empty() {
        output.push_str("No stored handshakes in this project.\n\n");
    } else {
        for handshake in &data.handshakes {
            output.push_str(&format!(
                "- `{}` · {} · SSID {} · BSSID {} · {} · cracked {} · passphrase {}\n",
                handshake.id,
                handshake.name.as_deref().unwrap_or("[redacted]"),
                handshake.ssid.as_deref().unwrap_or("[redacted]"),
                handshake.bssid.as_deref().unwrap_or("[redacted]"),
                handshake.status,
                handshake.cracked,
                handshake.passphrase.as_deref().unwrap_or("[redacted]")
            ));
        }
        output.push('\n');
    }
    output.push_str("## Jobs timeline\n\n");
    if data.jobs.is_empty() {
        output.push_str("No stored jobs in this project.\n\n");
    } else {
        output.push_str("| Job | Tool | Args | Status | Exit | Started | Finished | Log SHA-256 | Bytes |\n|---|---|---|---|---:|---:|---:|---|---:|\n");
        for job in &data.jobs {
            output.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                md_cell(&job.id),
                md_cell(&job.tool),
                md_cell(&job.args.join(" ")),
                job.status,
                job.exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                job.started_at,
                job.finished_at
                    .map(|at| at.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                job.log_sha256.as_deref().unwrap_or("unavailable"),
                job.log_bytes
                    .map(|size| size.to_string())
                    .unwrap_or_else(|| "—".to_string())
            ));
        }
        output.push('\n');
    }
    output.push_str("## Arsenal runs\n\n");
    if data.arsenal_runs.is_empty() {
        output.push_str("No stored Arsenal runs in this project.\n\n");
    } else {
        for run in &data.arsenal_runs {
            output.push_str(&format!(
                "- `{}` {} · {} ({}) · job `{}` · `{} {}`\n",
                run.id,
                md_cell(&run.name),
                run.mode.as_str(),
                run.tool,
                run.job_id,
                run.tool,
                md_cell(&run.args.join(" "))
            ));
        }
        output.push('\n');
    }
    output.push_str("## Limits\n\n");
    for limit in &data.limits {
        output.push_str(&format!("- {limit}\n"));
    }
    output.push_str("\nThe report is evidence, not a guarantee. Review the limits and the current Safety Mode before sharing.\n");
    output
}

static REPORT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn build_to_file(
    store: &Store,
    project_id: &str,
    format: &str,
    redacted: bool,
) -> Result<ProjectReportView, AppError> {
    let built = build(store, project_id, format, redacted)?;
    let sequence = REPORT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let filename = format!(
        "project-{}-{}-{}-{}.{}",
        safe_stem(if project_id.trim().is_empty() {
            SCRATCH_PROJECT_ID
        } else {
            project_id
        }),
        if redacted { "share" } else { "local" },
        built.generated_at,
        sequence,
        built.extension
    );
    let path = write_private_file(store.reports_dir(), &filename, &built.content)?;
    Ok(ProjectReportView {
        project_id: project_id.to_string(),
        format: built.format,
        redacted,
        path: path.display().to_string(),
        content: built.content,
        sha256: built.sha256,
        evidence_count: built.evidence_count,
        generated_at: built.generated_at,
    })
}

#[tauri::command]
pub fn report_build(
    store: State<'_, Store>,
    project_id: String,
    format: String,
    redacted: bool,
) -> Result<ProjectReportView, AppError> {
    build_to_file(store.inner(), &project_id, &format, redacted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_are_exclusive_and_private() {
        let directory = tempfile::tempdir().expect("temp dir");
        let first = write_private_file(directory.path(), "report.md", "# Report\n").expect("first");
        let mode = fs::metadata(&first).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(write_private_file(directory.path(), "report.md", "# Other\n").is_err());
        assert_eq!(fs::read_to_string(&first).expect("content"), "# Report\n");
    }
}

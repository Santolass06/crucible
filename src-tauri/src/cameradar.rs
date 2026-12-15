use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::error::AppError;
use crate::report::{safe_stem, sha256_hex, write_private_file};
use crate::storage::{Store, now_millis};

const DEFAULT_TIMEOUT_MS: u64 = 600_000;
const MAX_CAMERAS: usize = 512;
const MAX_CREDENTIALS: usize = 512;
const MAX_URL_CHARS: usize = 512;
const MAX_OUTPUT_LINES: usize = 20_000;
const MAX_OUTPUT_LINE_CHARS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CameradarPlan {
    pub target: String,
    pub args: Vec<String>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CameraCredential {
    pub camera: Option<String>,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CameradarReport {
    pub target: String,
    pub cameras: Vec<String>,
    pub credentials: Vec<CameraCredential>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CameradarExportView {
    pub format: String,
    pub redacted: bool,
    pub path: String,
    pub content: String,
    pub sha256: String,
}

pub fn plan(target: &str) -> Result<CameradarPlan, AppError> {
    let target = crate::hydra::normalize_host(target, false)?;
    Ok(CameradarPlan {
        args: vec![
            "--targets".to_string(),
            target.clone(),
            "--ui".to_string(),
            "plain".to_string(),
        ],
        target,
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn validate_job_args(args: &[String]) -> Result<(), AppError> {
    if args.len() != 4 || args[0] != "--targets" || args[2] != "--ui" || args[3] != "plain" {
        return Err(AppError::invalid(
            "Cameradar jobs must use the Crucible plan flags",
        ));
    }
    crate::hydra::normalize_host(&args[1], false)?;
    Ok(())
}

fn sanitize_rtsp(url: &str) -> Option<String> {
    if !url.starts_with("rtsp://")
        || url.chars().count() > MAX_URL_CHARS
        || url.chars().any(char::is_control)
    {
        return None;
    }
    let rest = &url[7..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_part = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    if host_part.is_empty() {
        return None;
    }
    let path = &rest[authority_end..];
    Some(format!("rtsp://{host_part}{path}"))
}

fn extract_rtsp_token(line: &str) -> Option<String> {
    let start = line.find("rtsp://")?;
    let candidate: String = line[start..]
        .chars()
        .take_while(|character| {
            !character.is_whitespace()
                && !matches!(character, '"' | '\'' | ')' | ']' | '}' | ',' | ';')
        })
        .collect();
    sanitize_rtsp(&candidate)
}

pub fn parse_output(target: &str, text: &str) -> Result<CameradarReport, AppError> {
    let target = crate::hydra::normalize_host(target, false)?;
    let mut cameras = Vec::new();
    let mut camera_set = HashSet::new();
    let mut credentials = Vec::new();
    let mut pending_username: Option<String> = None;
    let mut current_camera: Option<String> = None;
    for line in text.lines().take(MAX_OUTPUT_LINES) {
        if line.chars().count() > MAX_OUTPUT_LINE_CHARS {
            continue;
        }
        if let Some(url) = extract_rtsp_token(line)
            && camera_set.insert(url.clone())
        {
            if cameras.len() < MAX_CAMERAS {
                cameras.push(url.clone());
            }
            current_camera = Some(url);
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Username:") {
            let username = rest.trim();
            if is_safe_credential_text(username, 128) {
                pending_username = Some(username.to_string());
            } else {
                pending_username = None;
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Password:")
            && let Some(username) = pending_username.take()
        {
            let password = rest.trim();
            if is_safe_credential_text(password, 256) && credentials.len() < MAX_CREDENTIALS {
                credentials.push(CameraCredential {
                    camera: current_camera.clone(),
                    username,
                    password: password.to_string(),
                });
            }
        }
    }
    Ok(CameradarReport {
        target,
        cameras,
        credentials,
    })
}

fn is_safe_credential_text(value: &str, max: usize) -> bool {
    let length = value.chars().count();
    (1..=max).contains(&length) && !value.chars().any(char::is_control)
}

#[tauri::command]
pub fn cameradar_plan(target: String) -> Result<CameradarPlan, AppError> {
    plan(&target)
}

#[tauri::command]
pub fn cameradar_parse_output(target: String, text: String) -> Result<CameradarReport, AppError> {
    parse_output(&target, &text)
}

fn validate_report(report: &CameradarReport) -> Result<(), AppError> {
    crate::hydra::normalize_host(&report.target, false)?;
    if report.cameras.len() > MAX_CAMERAS || report.credentials.len() > MAX_CREDENTIALS {
        return Err(AppError::invalid("Cameradar report is too large"));
    }
    for camera in &report.cameras {
        if sanitize_rtsp(camera).as_deref() != Some(camera.as_str()) {
            return Err(AppError::invalid("Cameradar camera URL is invalid"));
        }
    }
    for credential in &report.credentials {
        if !is_safe_credential_text(&credential.username, 128)
            || !is_safe_credential_text(&credential.password, 256)
        {
            return Err(AppError::invalid(
                "Cameradar credential contains invalid text",
            ));
        }
        if let Some(camera) = &credential.camera
            && sanitize_rtsp(camera).as_deref() != Some(camera.as_str())
        {
            return Err(AppError::invalid("Cameradar camera URL is invalid"));
        }
    }
    Ok(())
}

fn export_content(
    report: &CameradarReport,
    format: &str,
    redacted: bool,
) -> Result<String, AppError> {
    if format == "json" {
        let credentials: Vec<serde_json::Value> = report
            .credentials
            .iter()
            .map(|credential| {
                serde_json::json!({
                    "camera": credential.camera,
                    "username": if redacted { "[redacted]" } else { credential.username.as_str() },
                    "password": if redacted { "[redacted]" } else { credential.password.as_str() },
                })
            })
            .collect();
        let document = serde_json::json!({
            "title": "Cameradar report",
            "target": report.target,
            "redacted": redacted,
            "cameras": report.cameras,
            "credentials": credentials,
        });
        return Ok(serde_json::to_string_pretty(&document)?);
    }
    let mut output = String::new();
    output.push_str("# Cameradar report\n\n");
    output.push_str(&format!(
        "- Target: `{}`\n- Export: {}\n\n",
        report.target,
        if redacted {
            "share export (redacted)"
        } else {
            "local report"
        }
    ));
    output.push_str("## Cameras\n\n");
    if report.cameras.is_empty() {
        output.push_str("No RTSP cameras were parsed.\n\n");
    } else {
        for camera in &report.cameras {
            output.push_str(&format!("- `{camera}`\n"));
        }
        output.push('\n');
    }
    output.push_str("## Credentials\n\n");
    if report.credentials.is_empty() {
        output.push_str("No credentials were parsed.\n\n");
    } else {
        output.push_str("| Camera | Username | Password |\n|---|---|---|\n");
        for credential in &report.credentials {
            output.push_str(&format!(
                "| {} | {} | {} |\n",
                credential
                    .camera
                    .as_deref()
                    .map_or_else(|| "unknown".to_string(), |value| format!("`{value}`")),
                if redacted {
                    "[redacted]".to_string()
                } else {
                    credential.username.replace('|', "\\|")
                },
                if redacted {
                    "[redacted]".to_string()
                } else {
                    credential.password.replace('|', "\\|")
                }
            ));
        }
        output.push('\n');
    }
    output.push_str("Parsed from a Cameradar plain-output job log. Review the limits and authorization before sharing.\n");
    Ok(output)
}

static EXPORT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn export(
    store: &Store,
    report: CameradarReport,
    format: &str,
    redacted: bool,
) -> Result<CameradarExportView, AppError> {
    validate_report(&report)?;
    let format = match format.trim().to_ascii_lowercase().as_str() {
        "md" | "markdown" => "markdown",
        "json" => "json",
        _ => return Err(AppError::invalid("export format must be markdown or json")),
    };
    let content = export_content(&report, format, redacted)?;
    let extension = if format == "json" { "json" } else { "md" };
    let sequence = EXPORT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let filename = format!(
        "cameradar-{}-{}-{}-{}.{}",
        safe_stem(&report.target),
        if redacted { "share" } else { "local" },
        now_millis(),
        sequence,
        extension
    );
    let path = write_private_file(store.reports_dir(), &filename, &content)?;
    Ok(CameradarExportView {
        format: format.to_string(),
        redacted,
        path: path.display().to_string(),
        sha256: sha256_hex(content.as_bytes()),
        content,
    })
}

#[tauri::command]
pub fn cameradar_export(
    store: State<'_, Store>,
    report: CameradarReport,
    format: String,
    redacted: bool,
) -> Result<CameradarExportView, AppError> {
    export(store.inner(), report, &format, redacted)
}

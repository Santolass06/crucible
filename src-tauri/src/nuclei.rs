use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::AppError;

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];
const UNKNOWN_SEVERITY: &str = "unknown";
const MAX_TARGET_CHARS: usize = 2048;
const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINES: usize = 10_000;
const MAX_FIELD_BYTES: usize = 4 * 1024;
const MAX_REFERENCES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NucleiFinding {
    pub template_id: String,
    pub name: String,
    pub severity: String,
    pub host: String,
    pub matched_at: String,
    pub description: String,
    pub references: Vec<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NucleiPlan {
    pub target: String,
    pub args: Vec<String>,
}

pub fn plan(target: &str, severities: &[String]) -> Result<NucleiPlan, AppError> {
    validate_target(target)?;
    let severities = selected_severities(severities)?;
    let args = vec![
        "-jsonl".to_string(),
        "-silent".to_string(),
        "-no-interactsh".to_string(),
        "-disable-update-check".to_string(),
        "-severity".to_string(),
        severities.join(","),
        "-u".to_string(),
        target.to_string(),
    ];
    Ok(NucleiPlan {
        target: target.to_string(),
        args,
    })
}

#[tauri::command]
pub fn nuclei_plan(target: String, severities: Vec<String>) -> Result<NucleiPlan, AppError> {
    plan(&target, &severities)
}

pub fn validate_job_args(args: &[String]) -> Result<(), AppError> {
    let mut jsonl = false;
    let mut silent = false;
    let mut no_interactsh = false;
    let mut no_update = false;
    let mut severity = false;
    let mut target = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-jsonl" => {
                jsonl = true;
                index += 1;
            }
            "-silent" => {
                silent = true;
                index += 1;
            }
            "-no-interactsh" => {
                no_interactsh = true;
                index += 1;
            }
            "-disable-update-check" => {
                no_update = true;
                index += 1;
            }
            "-severity" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-severity requires a value"))?;
                let parts: Vec<String> = value.split(',').map(str::to_string).collect();
                selected_severities(&parts)?;
                severity = true;
                index += 2;
            }
            "-u" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-u requires a target"))?;
                validate_target(value)?;
                target = true;
                index += 2;
            }
            _ => {
                return Err(AppError::invalid(format!(
                    "unsupported Nuclei argument: {}",
                    args[index]
                )));
            }
        }
    }
    if !jsonl || !silent || !no_interactsh || !no_update || !severity || !target {
        return Err(AppError::invalid(
            "Nuclei jobs must use the Crucible plan flags",
        ));
    }
    Ok(())
}

pub fn parse_jsonl(text: &str) -> Vec<NucleiFinding> {
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for line in capped_input(text).lines().take(MAX_LINES) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(finding) = parse_line(line) {
            let key = (
                finding.template_id.clone(),
                finding.host.clone(),
                finding.matched_at.clone(),
            );
            if seen.insert(key) {
                findings.push(finding);
            }
        }
    }
    findings.sort_by(|left, right| right.timestamp.cmp(&left.timestamp));
    findings
}

#[tauri::command]
pub fn nuclei_parse_jsonl(text: String) -> Vec<NucleiFinding> {
    parse_jsonl(&text)
}

fn selected_severities(severities: &[String]) -> Result<Vec<&'static str>, AppError> {
    if severities.is_empty() {
        return Ok(SEVERITIES.to_vec());
    }
    let mut selected = [false; SEVERITIES.len()];
    for raw in severities {
        let normalized = raw.trim().to_ascii_lowercase();
        let index = SEVERITIES
            .iter()
            .position(|severity| *severity == normalized.as_str())
            .ok_or_else(|| AppError::invalid(format!("unknown severity: {raw}")))?;
        selected[index] = true;
    }
    Ok(SEVERITIES
        .iter()
        .enumerate()
        .filter_map(|(index, severity)| selected[index].then_some(*severity))
        .collect())
}

fn validate_target(target: &str) -> Result<(), AppError> {
    if target.is_empty() || target.chars().count() > MAX_TARGET_CHARS {
        return Err(AppError::invalid(format!(
            "target must be 1 to {MAX_TARGET_CHARS} characters"
        )));
    }
    if target.starts_with('-') {
        return Err(AppError::invalid("target must not start with a dash"));
    }
    if target
        .chars()
        .any(|character| character.is_whitespace() || character.is_control() || character == '\0')
    {
        return Err(AppError::invalid(
            "target must not contain whitespace, control characters or NUL bytes",
        ));
    }
    validate_authority(authority(target)?)
}

fn authority(target: &str) -> Result<&str, AppError> {
    let rest = match target.split_once("://") {
        Some((scheme, rest)) => {
            let scheme = scheme.to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return Err(AppError::invalid("target scheme must be http or https"));
            }
            rest
        }
        None => {
            if target.contains(['/', '?', '#']) {
                return Err(AppError::invalid(
                    "target without a scheme must be a host or IP address",
                ));
            }
            target
        }
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return Err(AppError::invalid("target must include a host"));
    }
    Ok(authority)
}

fn validate_authority(authority: &str) -> Result<(), AppError> {
    if authority.contains('@') {
        return Err(AppError::invalid(
            "target must not contain URL userinfo or credentials",
        ));
    }
    let (host, port) = split_host_port(authority)?;
    validate_host(host)?;
    if let Some(port) = port {
        validate_port(port)?;
    }
    Ok(())
}

fn split_host_port(value: &str) -> Result<(&str, Option<&str>), AppError> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest
            .split_once(']')
            .ok_or_else(|| AppError::invalid("target has an unterminated IPv6 host"))?;
        if suffix.is_empty() {
            return Ok((host, None));
        }
        let port = suffix
            .strip_prefix(':')
            .ok_or_else(|| AppError::invalid("target has an invalid host and port"))?;
        return Ok((host, Some(port)));
    }
    match value.split_once(':') {
        Some((host, port)) if !host.contains(':') && !port.contains(':') => Ok((host, Some(port))),
        _ => Ok((value, None)),
    }
}

fn validate_host(host: &str) -> Result<(), AppError> {
    if host.is_empty() {
        return Err(AppError::invalid("target must include a host"));
    }
    if host.contains(':') {
        return validate_ipv6(host);
    }
    if host.contains('.')
        && host
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
    {
        return host
            .parse::<Ipv4Addr>()
            .map(|_| ())
            .map_err(|_| AppError::invalid("target host is not a valid IPv4 address"));
    }
    validate_hostname(host)
}

fn validate_ipv6(host: &str) -> Result<(), AppError> {
    let (address, zone) = host
        .split_once('%')
        .map_or((host, None), |(address, zone)| (address, Some(zone)));
    if let Some(zone) = zone {
        let valid = !zone.is_empty()
            && zone.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
            });
        if !valid {
            return Err(AppError::invalid("target has an invalid IPv6 zone"));
        }
    }
    address
        .parse::<Ipv6Addr>()
        .map(|_| ())
        .map_err(|_| AppError::invalid("target host is not a valid IPv6 address"))
}

fn validate_hostname(host: &str) -> Result<(), AppError> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return Err(AppError::invalid("target host is empty or too long"));
    }
    for label in host.split('.') {
        let valid_length = !label.is_empty() && label.len() <= 63;
        let valid_edges = !label.starts_with('-') && !label.ends_with('-');
        let valid_characters = label
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'));
        if !valid_length || !valid_edges || !valid_characters {
            return Err(AppError::invalid("target host is not a valid hostname"));
        }
    }
    Ok(())
}

fn validate_port(port: &str) -> Result<(), AppError> {
    let port = port
        .parse::<u16>()
        .map_err(|_| AppError::invalid("target port must be 1 to 65535"))?;
    if port == 0 {
        return Err(AppError::invalid("target port must be 1 to 65535"));
    }
    Ok(())
}

fn parse_line(line: &str) -> Option<NucleiFinding> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let template_id = capped(string_field(
        object,
        &["template-id", "templateID", "template_id"],
    )?);
    let host = capped(string_field(object, &["host"])?);
    let matched_at = capped(string_field(
        object,
        &["matched-at", "matched_at", "matchedAt"],
    )?);
    if template_id.is_empty() || host.is_empty() || matched_at.is_empty() {
        return None;
    }
    let info = object.get("info").and_then(Value::as_object);
    let name = info
        .and_then(|info| string_field(info, &["name"]))
        .map(capped)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| template_id.clone());
    let severity = info
        .and_then(|info| string_field(info, &["severity"]))
        .map(normalize_severity)
        .unwrap_or_else(|| UNKNOWN_SEVERITY.to_string());
    let description = info
        .and_then(|info| string_field(info, &["description"]))
        .map(capped)
        .unwrap_or_default();
    let references = info.map(references_from).unwrap_or_default();
    let timestamp = string_field(object, &["timestamp"])
        .map(capped)
        .unwrap_or_default();
    Some(NucleiFinding {
        template_id,
        name,
        severity,
        host,
        matched_at,
        description,
        references,
        timestamp,
    })
}

fn string_field<'a>(object: &'a Map<String, Value>, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| object.get(*name).and_then(Value::as_str))
}

fn references_from(info: &Map<String, Value>) -> Vec<String> {
    let mut references = Vec::new();
    match info.get("reference").or_else(|| info.get("references")) {
        Some(Value::String(reference)) => push_reference(&mut references, reference),
        Some(Value::Array(items)) => {
            for item in items {
                if references.len() >= MAX_REFERENCES {
                    break;
                }
                if let Some(reference) = item.as_str() {
                    push_reference(&mut references, reference);
                }
            }
        }
        _ => {}
    }
    references
}

fn push_reference(references: &mut Vec<String>, reference: &str) {
    if references.len() >= MAX_REFERENCES {
        return;
    }
    let reference = capped(reference);
    if !reference.is_empty() {
        references.push(reference);
    }
}

fn normalize_severity(raw: &str) -> String {
    let normalized = raw.trim().to_ascii_lowercase();
    if SEVERITIES.contains(&normalized.as_str()) {
        normalized
    } else {
        UNKNOWN_SEVERITY.to_string()
    }
}

fn capped_input(text: &str) -> &str {
    if text.len() <= MAX_INPUT_BYTES {
        return text;
    }
    &text[..floor_boundary(text, MAX_INPUT_BYTES)]
}

fn capped(value: &str) -> String {
    if value.len() <= MAX_FIELD_BYTES {
        return value.to_string();
    }
    value[..floor_boundary(value, MAX_FIELD_BYTES)].to_string()
}

fn floor_boundary(text: &str, mut end: usize) -> usize {
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

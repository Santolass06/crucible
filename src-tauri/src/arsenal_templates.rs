use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};

use crate::error::AppError;
use crate::runner::{JobRunner, JobSpec, start_job};
use crate::settings::{SafetyMode, SettingsStore};
use crate::storage::{ArsenalRunRecord, SCRATCH_PROJECT_ID, Store, now_millis};

const TEMPLATE_SCHEMA: &str = "crucible.arsenal/v1";
const MAX_TEMPLATE_BYTES: usize = 256 * 1024;
const MAX_TEXT_CHARS: usize = 2000;
const MAX_ARGS: usize = 64;
const MAX_ARG_CHARS: usize = 4096;
const MAX_VARIABLES: usize = 16;
const MAX_REFERENCES: usize = 16;
const MAX_REFERENCE_CHARS: usize = 2048;
const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = 3_600_000;
const SUPPORTED_VARIABLES: [&str; 6] = ["IP", "PORT", "MAC", "GW", "MASK", "USER"];
const ALLOWED_COMMANDS: [&str; 4] = ["nmap", "nuclei", "hydra", "cameradar"];
const ALLOWED_RISKS: [&str; 3] = ["read-only", "credential", "disruption"];

const EMBEDDED_TEMPLATES: &[(&str, &str)] = &[
    (
        "tcp-port-check",
        include_str!("../../content/arsenal/tcp-port-check.json"),
    ),
    (
        "service-fingerprint",
        include_str!("../../content/arsenal/service-fingerprint.json"),
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ArsenalTemplate {
    pub schema: String,
    pub id: String,
    pub name: String,
    pub description: String,
    pub mode: SafetyMode,
    pub command: String,
    pub args: Vec<String>,
    pub variables: Vec<String>,
    pub requires: Vec<String>,
    pub risk: String,
    pub timeout_ms: u64,
    #[serde(default)]
    pub warning: Option<String>,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArsenalPlan {
    pub template_id: String,
    pub name: String,
    pub description: String,
    pub mode: SafetyMode,
    pub risk: String,
    pub tool: String,
    pub args: Vec<String>,
    pub timeout_ms: u64,
    pub warning: Option<String>,
    pub references: Vec<String>,
}

impl ArsenalTemplate {
    pub fn parse(json: &str) -> Result<Self, AppError> {
        if json.len() > MAX_TEMPLATE_BYTES {
            return Err(AppError::invalid(format!(
                "Arsenal template exceeds {MAX_TEMPLATE_BYTES} bytes"
            )));
        }
        let template: Self = serde_json::from_str(json).map_err(|error| {
            AppError::invalid(format!("invalid Arsenal template JSON: {error}"))
        })?;
        template.validate()?;
        Ok(template)
    }

    pub fn validate(&self) -> Result<(), AppError> {
        if self.schema != TEMPLATE_SCHEMA {
            return Err(AppError::invalid(format!(
                "Arsenal template schema must be {TEMPLATE_SCHEMA}"
            )));
        }
        validate_identifier("template id", &self.id, 64)?;
        validate_text("template name", &self.name, 1, 200)?;
        validate_text("template description", &self.description, 1, MAX_TEXT_CHARS)?;
        if !ALLOWED_COMMANDS.contains(&self.command.as_str()) {
            return Err(AppError::invalid(format!(
                "Arsenal template command {} is not allowed",
                self.command
            )));
        }
        if !ALLOWED_RISKS.contains(&self.risk.as_str()) {
            return Err(AppError::invalid(format!(
                "Arsenal template risk {} is not allowed",
                self.risk
            )));
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(AppError::invalid(format!(
                "Arsenal template timeout must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS} ms"
            )));
        }
        if self.args.is_empty() || self.args.len() > MAX_ARGS {
            return Err(AppError::invalid(format!(
                "Arsenal template args must contain 1 to {MAX_ARGS} items"
            )));
        }
        let mut used = HashSet::new();
        for argument in &self.args {
            if argument.is_empty()
                || argument.chars().count() > MAX_ARG_CHARS
                || argument.chars().any(char::is_control)
            {
                return Err(AppError::invalid(
                    "Arsenal template args must be non-empty printable strings",
                ));
            }
            for name in placeholders_in(argument)? {
                used.insert(name);
            }
        }
        if self.variables.is_empty() || self.variables.len() > MAX_VARIABLES {
            return Err(AppError::invalid(format!(
                "Arsenal template variables must contain 1 to {MAX_VARIABLES} items"
            )));
        }
        let mut declared = HashSet::new();
        for variable in &self.variables {
            if !SUPPORTED_VARIABLES.contains(&variable.as_str()) {
                return Err(AppError::invalid(format!(
                    "unsupported Arsenal template variable {variable}"
                )));
            }
            if !declared.insert(variable.clone()) {
                return Err(AppError::invalid(format!(
                    "duplicate Arsenal template variable {variable}"
                )));
            }
        }
        if declared != used {
            return Err(AppError::invalid(
                "Arsenal template variables must exactly match the placeholders used in args",
            ));
        }
        if self.requires.is_empty() || self.requires.len() > 4 {
            return Err(AppError::invalid(
                "Arsenal template requires must contain 1 to 4 tools",
            ));
        }
        let mut requires = HashSet::new();
        for tool in &self.requires {
            if !ALLOWED_COMMANDS.contains(&tool.as_str()) || !requires.insert(tool.clone()) {
                return Err(AppError::invalid(format!(
                    "Arsenal template requires has an invalid or duplicate tool {tool}"
                )));
            }
        }
        if !requires.contains(&self.command) {
            return Err(AppError::invalid(
                "Arsenal template requires must include its command",
            ));
        }
        if self.references.is_empty() || self.references.len() > MAX_REFERENCES {
            return Err(AppError::invalid(format!(
                "Arsenal template references must contain 1 to {MAX_REFERENCES} URLs"
            )));
        }
        for reference in &self.references {
            validate_reference(reference)?;
        }
        match (&self.warning, self.mode) {
            (Some(warning), _) => validate_text("template warning", warning, 1, 500)?,
            (None, SafetyMode::Destructive) => {
                return Err(AppError::invalid(
                    "destructive Arsenal templates must include a warning",
                ));
            }
            (None, _) => {}
        }
        Ok(())
    }
}

pub fn embedded_templates() -> Result<&'static [ArsenalTemplate], AppError> {
    static TEMPLATES: OnceLock<Result<Vec<ArsenalTemplate>, String>> = OnceLock::new();
    let parsed = TEMPLATES.get_or_init(|| {
        let mut templates = Vec::new();
        let mut ids = HashSet::new();
        for &(key, json) in EMBEDDED_TEMPLATES {
            let template = ArsenalTemplate::parse(json)
                .map_err(|error| format!("{key}: {}", error.message))?;
            if template.id != key {
                return Err(format!("{key}: id must match the embedded file stem"));
            }
            if !ids.insert(template.id.clone()) {
                return Err(format!("duplicate template id {}", template.id));
            }
            templates.push(template);
        }
        Ok(templates)
    });
    parsed.as_ref().map(Vec::as_slice).map_err(|message| {
        AppError::new(format!("bundled Arsenal templates are invalid: {message}"))
    })
}

pub fn templates() -> Result<Vec<ArsenalTemplate>, AppError> {
    Ok(embedded_templates()?.to_vec())
}

pub fn find_template(template_id: &str) -> Result<&'static ArsenalTemplate, AppError> {
    embedded_templates()?
        .iter()
        .find(|template| template.id == template_id)
        .ok_or_else(|| AppError::invalid(format!("unknown Arsenal template: {template_id}")))
}

pub fn resolve(
    template: &ArsenalTemplate,
    values: &BTreeMap<String, String>,
) -> Result<ArsenalPlan, AppError> {
    if values.len() != template.variables.len()
        || !values
            .keys()
            .all(|key| template.variables.iter().any(|name| name == key))
    {
        return Err(AppError::invalid(
            "Arsenal template values must supply exactly the declared variables",
        ));
    }
    let mut resolved = BTreeMap::new();
    for variable in &template.variables {
        let raw = values
            .get(variable)
            .ok_or_else(|| AppError::invalid(format!("missing template variable {variable}")))?;
        let value = validate_value(variable, raw)?;
        resolved.insert(variable.clone(), value);
    }
    let mut args = Vec::with_capacity(template.args.len());
    for argument in &template.args {
        let rendered = render(argument, &resolved)?;
        if rendered.is_empty()
            || rendered.chars().count() > MAX_ARG_CHARS
            || rendered.chars().any(char::is_control)
        {
            return Err(AppError::invalid("resolved Arsenal argument is invalid"));
        }
        args.push(rendered);
    }
    Ok(ArsenalPlan {
        template_id: template.id.clone(),
        name: template.name.clone(),
        description: template.description.clone(),
        mode: template.mode,
        risk: template.risk.clone(),
        tool: template.command.clone(),
        args,
        timeout_ms: template.timeout_ms,
        warning: template.warning.clone(),
        references: template.references.clone(),
    })
}

pub fn authorize_run(
    template: &ArsenalTemplate,
    confirmed: bool,
    current: SafetyMode,
) -> Result<(), AppError> {
    if !confirmed {
        return Err(AppError::invalid(
            "review and confirm the resolved Arsenal command before running",
        ));
    }
    if !current.allows(template.mode) {
        return Err(AppError::invalid(format!(
            "Arsenal template {} requires {} Safety Mode",
            template.id,
            template.mode.as_str()
        )));
    }
    Ok(())
}

pub fn prepare_run(
    template_id: &str,
    values: &BTreeMap<String, String>,
    confirmed: bool,
    current: SafetyMode,
) -> Result<ArsenalPlan, AppError> {
    let template = find_template(template_id)?;
    authorize_run(template, confirmed, current)?;
    resolve(template, values)
}

fn validate_identifier(label: &str, value: &str, max: usize) -> Result<(), AppError> {
    if value.is_empty()
        || value.chars().count() > max
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(AppError::invalid(format!(
            "{label} must be 1 to {max} ASCII alphanumeric, dash or underscore characters"
        )));
    }
    Ok(())
}

fn validate_text(label: &str, value: &str, min: usize, max: usize) -> Result<(), AppError> {
    let characters = value.chars().count();
    if characters < min || characters > max || value.chars().any(char::is_control) {
        return Err(AppError::invalid(format!(
            "{label} must be {min} to {max} printable characters"
        )));
    }
    Ok(())
}

fn validate_reference(value: &str) -> Result<(), AppError> {
    if value.is_empty()
        || value.chars().count() > MAX_REFERENCE_CHARS
        || (!value.starts_with("https://") && !value.starts_with("http://"))
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(AppError::invalid(
            "Arsenal template references must be http or https URLs",
        ));
    }
    Ok(())
}

fn placeholders_in(argument: &str) -> Result<Vec<String>, AppError> {
    let mut found = Vec::new();
    let mut rest = argument;
    while !rest.is_empty() {
        if let Some(open) = rest.find('{') {
            if rest[..open].contains('}') {
                return Err(AppError::invalid(
                    "Arsenal template has an unmatched closing brace",
                ));
            }
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('}') else {
                return Err(AppError::invalid(
                    "Arsenal template has an unclosed placeholder",
                ));
            };
            let name = &after_open[..close];
            if name.is_empty()
                || name.contains('{')
                || !name
                    .chars()
                    .all(|character| character.is_ascii_uppercase() || character == '_')
            {
                return Err(AppError::invalid(
                    "Arsenal template placeholder names must be uppercase identifiers",
                ));
            }
            if !SUPPORTED_VARIABLES.contains(&name) {
                return Err(AppError::invalid(format!(
                    "unsupported Arsenal template variable {{{name}}}"
                )));
            }
            found.push(name.to_string());
            rest = &after_open[close + 1..];
        } else {
            if rest.contains('}') {
                return Err(AppError::invalid(
                    "Arsenal template has an unmatched closing brace",
                ));
            }
            break;
        }
    }
    Ok(found)
}

fn validate_value(name: &str, raw: &str) -> Result<String, AppError> {
    if raw.chars().any(char::is_control) {
        return Err(AppError::invalid(format!(
            "{name} must not contain control characters"
        )));
    }
    let value = raw.trim();
    match name {
        "IP" | "GW" => validate_ip(name, value),
        "PORT" => {
            let port: u16 = value
                .parse()
                .map_err(|_| AppError::invalid("PORT must be an integer between 1 and 65535"))?;
            if port == 0 {
                return Err(AppError::invalid(
                    "PORT must be an integer between 1 and 65535",
                ));
            }
            Ok(port.to_string())
        }
        "MAC" => validate_mac(value),
        "MASK" => {
            let mask: u8 = value
                .parse()
                .map_err(|_| AppError::invalid("MASK must be a prefix length between 0 and 32"))?;
            if mask > 32 {
                return Err(AppError::invalid(
                    "MASK must be a prefix length between 0 and 32",
                ));
            }
            Ok(mask.to_string())
        }
        "USER" => {
            if value.is_empty()
                || value.chars().count() > 64
                || value.starts_with('-')
                || value
                    .chars()
                    .any(|character| character.is_control() || character.is_whitespace())
            {
                return Err(AppError::invalid(
                    "USER must be 1 to 64 printable characters without whitespace",
                ));
            }
            Ok(value.to_string())
        }
        _ => Err(AppError::invalid(format!(
            "unsupported Arsenal template variable {name}"
        ))),
    }
}

fn validate_ip(name: &str, value: &str) -> Result<String, AppError> {
    let address: IpAddr = value
        .parse()
        .map_err(|_| AppError::invalid(format!("{name} must be an IPv4 or IPv6 address")))?;
    Ok(address.to_string())
}

fn validate_mac(value: &str) -> Result<String, AppError> {
    let separator = if value.contains(':') {
        ':'
    } else if value.contains('-') {
        '-'
    } else {
        return Err(AppError::invalid("MAC must look like aa:bb:cc:dd:ee:ff"));
    };
    let parts: Vec<&str> = value.split(separator).collect();
    if parts.len() != 6
        || parts.iter().any(|part| {
            part.len() != 2 || !part.chars().all(|character| character.is_ascii_hexdigit())
        })
    {
        return Err(AppError::invalid("MAC must look like aa:bb:cc:dd:ee:ff"));
    }
    Ok(parts
        .iter()
        .map(|part| part.to_ascii_lowercase())
        .collect::<Vec<String>>()
        .join(":"))
}

fn render(argument: &str, values: &BTreeMap<String, String>) -> Result<String, AppError> {
    let mut output = String::with_capacity(argument.len());
    let mut rest = argument;
    while !rest.is_empty() {
        if let Some(open) = rest.find('{') {
            output.push_str(&rest[..open]);
            let after_open = &rest[open + 1..];
            let close = after_open
                .find('}')
                .ok_or_else(|| AppError::invalid("Arsenal template has an unclosed placeholder"))?;
            let name = &after_open[..close];
            let value = values
                .get(name)
                .ok_or_else(|| AppError::invalid(format!("missing template variable {name}")))?;
            output.push_str(value);
            rest = &after_open[close + 1..];
        } else {
            output.push_str(rest);
            break;
        }
    }
    Ok(output)
}

static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn next_run_id(at: i64) -> String {
    format!(
        "arsenal-{at:x}-{:x}",
        RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

#[tauri::command]
pub fn arsenal_templates() -> Result<Vec<ArsenalTemplate>, AppError> {
    templates()
}

#[tauri::command]
pub fn arsenal_plan(
    template_id: String,
    values: BTreeMap<String, String>,
) -> Result<ArsenalPlan, AppError> {
    let template = find_template(&template_id)?;
    resolve(template, &values)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn arsenal_run(
    app: AppHandle,
    runner: State<'_, JobRunner>,
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    template_id: String,
    values: BTreeMap<String, String>,
    confirmed: bool,
    project_id: Option<String>,
) -> Result<ArsenalRunRecord, AppError> {
    let current = settings.get()?.safety_mode;
    let plan = prepare_run(&template_id, &values, confirmed, current)?;
    let project = project_id.unwrap_or_else(|| SCRATCH_PROJECT_ID.to_string());
    store
        .get_project(&project)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project}")))?;
    let spec = JobSpec {
        tool: plan.tool.clone(),
        args: plan.args.clone(),
        cwd: None,
        timeout_ms: plan.timeout_ms,
    };
    let job_id = start_job(
        &app,
        runner.inner(),
        store.inner(),
        spec,
        Some(project.clone()),
    )
    .await?;
    let record = ArsenalRunRecord {
        id: next_run_id(now_millis()),
        project_id: project,
        template_id: plan.template_id,
        name: plan.name,
        mode: plan.mode,
        tool: plan.tool,
        args: plan.args,
        job_id,
        started_at: now_millis(),
    };
    store.insert_arsenal_run(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn arsenal_runs(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<ArsenalRunRecord>, AppError> {
    store.list_arsenal_runs(project_id.as_deref(), limit.unwrap_or(20))
}

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, State};

use crate::command::capture_argv;
use crate::error::AppError;
use crate::report::sha256_hex;
use crate::runner::{JobRunner, JobSpec, start_job};
use crate::storage::{
    JobStatus, MsfModuleRecord, MsfPayloadRecord, SCRATCH_PROJECT_ID, Store, create_private_dir,
    now_millis,
};
use crate::terminal::{TerminalEventSink, TerminalManager};

const PRESET_SCHEMA: &str = "crucible.msf-presets/v1";
const EXERCISE_SCHEMA: &str = "crucible.msf-lab/v1";
const MAX_CONTENT_BYTES: usize = 512 * 1024;
const MAX_REFERENCES: usize = 8;
const MAX_COMMANDS: usize = 32;
const MAX_COMMAND_CHARS: usize = 1024;
const MAX_STEPS: usize = 32;
const MAX_TEXT_CHARS: usize = 2000;
const MAX_MSF_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MSF_PATIENCE: Duration = Duration::from_secs(30);
const MAX_MODULES: usize = 5000;
const MAX_SESSIONS: usize = 1000;
const MAX_OUTPUT_LINE_CHARS: usize = 4096;
const MAX_MODULE_SOURCE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SINGLE_MODULE_BYTES: usize = 1024 * 1024;
const MAX_MODULE_FILES: usize = 64;
const MAX_MODULE_DEPTH: usize = 8;
const MAX_MODULE_PATH_CHARS: usize = 256;
const MAX_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MSFVENOM_TIMEOUT_MS: u64 = 180_000;
const MODULE_KINDS: [&str; 6] = [
    "exploits",
    "auxiliary",
    "payloads",
    "post",
    "nops",
    "encoders",
];
pub const MODULE_WARNING: &str = "User modules run with the same Metasploit privileges as msfconsole. Crucible does not filter, sandbox, preview, or control installed modules, and installing never runs them.";
const RANKS: [&str; 7] = [
    "excellent",
    "great",
    "good",
    "normal",
    "average",
    "low",
    "manual",
];

const EMBEDDED_PRESETS: &str = include_str!("../../content/msf/presets.json");
const EMBEDDED_EXERCISES: &str = include_str!("../../content/msf/exercises.json");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MsfPreset {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub commands: Vec<String>,
    pub references: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetDocument {
    schema: String,
    presets: Vec<MsfPreset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MsfLabStep {
    pub title: String,
    pub instruction: String,
    pub commands: Vec<String>,
    pub expected: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MsfLabExercise {
    pub id: String,
    pub title: String,
    pub difficulty: String,
    pub objective: String,
    pub target_label: String,
    pub steps: Vec<MsfLabStep>,
    pub reset_note: String,
    pub references: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExerciseDocument {
    schema: String,
    exercises: Vec<MsfLabExercise>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfModule {
    pub path: String,
    pub disclosure: String,
    pub rank: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfModulesView {
    pub category: String,
    pub modules: Vec<MsfModule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfSession {
    pub id: u32,
    pub name: String,
    pub kind: String,
    pub information: String,
    pub connection: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfModuleInstallResult {
    pub modules: Vec<MsfModuleRecord>,
    pub warning: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfvenomPayloadOption {
    pub id: &'static str,
    pub label: &'static str,
    pub needs_host: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfvenomFormatOption {
    pub id: &'static str,
    pub extension: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfvenomOptions {
    pub payloads: Vec<MsfvenomPayloadOption>,
    pub formats: Vec<MsfvenomFormatOption>,
}

pub static PAYLOADS: &[MsfvenomPayloadOption] = &[
    MsfvenomPayloadOption {
        id: "linux/x64/meterpreter/reverse_tcp",
        label: "Linux x64 Meterpreter reverse TCP",
        needs_host: true,
    },
    MsfvenomPayloadOption {
        id: "linux/x64/shell/reverse_tcp",
        label: "Linux x64 shell reverse TCP",
        needs_host: true,
    },
    MsfvenomPayloadOption {
        id: "windows/x64/meterpreter/reverse_tcp",
        label: "Windows x64 Meterpreter reverse TCP",
        needs_host: true,
    },
    MsfvenomPayloadOption {
        id: "windows/x64/shell/reverse_tcp",
        label: "Windows x64 shell reverse TCP",
        needs_host: true,
    },
    MsfvenomPayloadOption {
        id: "linux/x64/meterpreter/bind_tcp",
        label: "Linux x64 Meterpreter bind TCP",
        needs_host: false,
    },
];

pub static FORMATS: &[MsfvenomFormatOption] = &[
    MsfvenomFormatOption {
        id: "elf",
        extension: "elf",
    },
    MsfvenomFormatOption {
        id: "exe",
        extension: "exe",
    },
    MsfvenomFormatOption {
        id: "raw",
        extension: "bin",
    },
    MsfvenomFormatOption {
        id: "c",
        extension: "c",
    },
    MsfvenomFormatOption {
        id: "python",
        extension: "py",
    },
    MsfvenomFormatOption {
        id: "bash",
        extension: "sh",
    },
    MsfvenomFormatOption {
        id: "ps1",
        extension: "ps1",
    },
    MsfvenomFormatOption {
        id: "hex",
        extension: "hex",
    },
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MsfvenomRequest {
    pub payload: String,
    pub format: String,
    #[serde(default)]
    pub lhost: Option<String>,
    pub lport: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfvenomPlan {
    pub payload: String,
    pub format: String,
    pub lhost: Option<String>,
    pub lport: u16,
    pub args: Vec<String>,
    pub output_path: String,
    pub timeout_ms: u64,
}

fn validate_identifier(label: &str, value: &str, maximum: usize) -> Result<(), AppError> {
    if value.is_empty()
        || value.chars().count() > maximum
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(AppError::invalid(format!(
            "{label} must be 1 to {maximum} ASCII alphanumeric, dash or underscore characters"
        )));
    }
    Ok(())
}

fn validate_text(label: &str, value: &str, maximum: usize) -> Result<(), AppError> {
    let length = value.chars().count();
    if length == 0 || length > maximum || value.chars().any(char::is_control) {
        return Err(AppError::invalid(format!(
            "{label} must be 1 to {maximum} printable characters"
        )));
    }
    Ok(())
}

fn validate_reference(value: &str) -> Result<(), AppError> {
    if value.is_empty()
        || value.chars().count() > 2048
        || (!value.starts_with("https://") && !value.starts_with("http://"))
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(AppError::invalid(
            "Metasploit content references must be http or https URLs",
        ));
    }
    Ok(())
}

fn validate_references(references: &[String]) -> Result<(), AppError> {
    if references.is_empty() || references.len() > MAX_REFERENCES {
        return Err(AppError::invalid(format!(
            "references must contain 1 to {MAX_REFERENCES} URLs"
        )));
    }
    for reference in references {
        validate_reference(reference)?;
    }
    Ok(())
}

fn validate_commands(commands: &[String]) -> Result<(), AppError> {
    if commands.is_empty() || commands.len() > MAX_COMMANDS {
        return Err(AppError::invalid(format!(
            "commands must contain 1 to {MAX_COMMANDS} entries"
        )));
    }
    for command in commands {
        validate_text("command", command, MAX_COMMAND_CHARS)?;
    }
    Ok(())
}

pub fn parse_presets(json: &str) -> Result<Vec<MsfPreset>, AppError> {
    if json.len() > MAX_CONTENT_BYTES {
        return Err(AppError::invalid(format!(
            "Metasploit presets exceed {MAX_CONTENT_BYTES} bytes"
        )));
    }
    let document: PresetDocument = serde_json::from_str(json)
        .map_err(|error| AppError::invalid(format!("invalid Metasploit presets JSON: {error}")))?;
    if document.schema != PRESET_SCHEMA {
        return Err(AppError::invalid(format!(
            "Metasploit preset schema must be {PRESET_SCHEMA}"
        )));
    }
    if document.presets.is_empty() || document.presets.len() > 64 {
        return Err(AppError::invalid(
            "Metasploit presets must contain 1 to 64 entries",
        ));
    }
    let mut ids = HashSet::new();
    for preset in &document.presets {
        validate_identifier("preset id", &preset.id, 64)?;
        if !ids.insert(preset.id.clone()) {
            return Err(AppError::invalid(format!(
                "duplicate Metasploit preset id {}",
                preset.id
            )));
        }
        validate_text("preset name", &preset.name, 200)?;
        validate_text("preset category", &preset.category, 64)?;
        validate_text("preset description", &preset.description, MAX_TEXT_CHARS)?;
        validate_commands(&preset.commands)?;
        validate_references(&preset.references)?;
    }
    Ok(document.presets)
}

pub fn parse_exercises(json: &str) -> Result<Vec<MsfLabExercise>, AppError> {
    if json.len() > MAX_CONTENT_BYTES {
        return Err(AppError::invalid(format!(
            "Metasploit lab exercises exceed {MAX_CONTENT_BYTES} bytes"
        )));
    }
    let document: ExerciseDocument = serde_json::from_str(json).map_err(|error| {
        AppError::invalid(format!("invalid Metasploit lab exercises JSON: {error}"))
    })?;
    if document.schema != EXERCISE_SCHEMA {
        return Err(AppError::invalid(format!(
            "Metasploit lab schema must be {EXERCISE_SCHEMA}"
        )));
    }
    if document.exercises.is_empty() || document.exercises.len() > 32 {
        return Err(AppError::invalid(
            "Metasploit lab exercises must contain 1 to 32 entries",
        ));
    }
    let mut ids = HashSet::new();
    for exercise in &document.exercises {
        validate_identifier("exercise id", &exercise.id, 64)?;
        if !ids.insert(exercise.id.clone()) {
            return Err(AppError::invalid(format!(
                "duplicate Metasploit exercise id {}",
                exercise.id
            )));
        }
        validate_text("exercise title", &exercise.title, 200)?;
        if !matches!(
            exercise.difficulty.as_str(),
            "T0" | "T1" | "T2" | "T3" | "T4"
        ) {
            return Err(AppError::invalid(
                "exercise difficulty must be one of T0, T1, T2, T3 or T4",
            ));
        }
        validate_text("exercise objective", &exercise.objective, MAX_TEXT_CHARS)?;
        validate_text("exercise target label", &exercise.target_label, 200)?;
        validate_text("exercise reset note", &exercise.reset_note, MAX_TEXT_CHARS)?;
        validate_references(&exercise.references)?;
        if exercise.steps.is_empty() || exercise.steps.len() > MAX_STEPS {
            return Err(AppError::invalid(format!(
                "exercise steps must contain 1 to {MAX_STEPS} entries"
            )));
        }
        for step in &exercise.steps {
            validate_text("step title", &step.title, 200)?;
            validate_text("step instruction", &step.instruction, MAX_TEXT_CHARS)?;
            validate_text("step expected", &step.expected, MAX_TEXT_CHARS)?;
            validate_commands(&step.commands)?;
        }
    }
    Ok(document.exercises)
}

pub fn presets() -> Result<&'static [MsfPreset], AppError> {
    static PRESETS: OnceLock<Result<Vec<MsfPreset>, String>> = OnceLock::new();
    let parsed =
        PRESETS.get_or_init(|| parse_presets(EMBEDDED_PRESETS).map_err(|error| error.message));
    parsed.as_ref().map(Vec::as_slice).map_err(|message| {
        AppError::new(format!("bundled Metasploit presets are invalid: {message}"))
    })
}

pub fn exercises() -> Result<&'static [MsfLabExercise], AppError> {
    static EXERCISES: OnceLock<Result<Vec<MsfLabExercise>, String>> = OnceLock::new();
    let parsed = EXERCISES
        .get_or_init(|| parse_exercises(EMBEDDED_EXERCISES).map_err(|error| error.message));
    parsed.as_ref().map(Vec::as_slice).map_err(|message| {
        AppError::new(format!(
            "bundled Metasploit lab exercises are invalid: {message}"
        ))
    })
}

pub fn find_exercise(exercise_id: &str) -> Result<&'static MsfLabExercise, AppError> {
    exercises()?
        .iter()
        .find(|exercise| exercise.id == exercise_id)
        .ok_or_else(|| AppError::invalid(format!("unknown Metasploit lab exercise: {exercise_id}")))
}

#[tauri::command]
pub fn msf_presets() -> Result<Vec<MsfPreset>, AppError> {
    Ok(presets()?.to_vec())
}

pub fn normalize_category(category: &str) -> Result<&'static str, AppError> {
    match category.trim().to_ascii_lowercase().as_str() {
        "exploits" => Ok("exploits"),
        "auxiliary" => Ok("auxiliary"),
        _ => Err(AppError::invalid(
            "Metasploit module category must be exploits or auxiliary",
        )),
    }
}

fn is_module_path(token: &str) -> bool {
    !token.starts_with('-')
        && token.contains('/')
        && token.chars().count() <= 256
        && token.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '/' | '_' | '-' | '.')
        })
}

fn looks_like_date(token: &str) -> bool {
    token.len() == 10
        && token.as_bytes().get(4) == Some(&b'-')
        && token.as_bytes().get(7) == Some(&b'-')
        && token.chars().enumerate().all(|(index, character)| {
            if matches!(index, 4 | 7) {
                character == '-'
            } else {
                character.is_ascii_digit()
            }
        })
}

fn skip_check_column<'a>(rest: &'a [&'a str]) -> &'a [&'a str] {
    match rest.first().copied() {
        Some("Yes" | "No") => &rest[1..],
        _ => rest,
    }
}

pub fn parse_module_table(output: &str) -> Vec<MsfModule> {
    let mut modules = Vec::new();
    let mut seen = HashSet::new();
    for line in output.lines().take(20_000) {
        if modules.len() >= MAX_MODULES {
            break;
        }
        if line.chars().count() > MAX_OUTPUT_LINE_CHARS {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        let (path_token, rest) = if tokens[0]
            .chars()
            .all(|character| character.is_ascii_digit())
            && tokens.get(1).is_some_and(|token| is_module_path(token))
        {
            (tokens[1], &tokens[2..])
        } else if is_module_path(tokens[0]) {
            (tokens[0], &tokens[1..])
        } else {
            continue;
        };
        let Some(rank_index) = rest
            .iter()
            .take(6)
            .position(|token| RANKS.contains(&token.to_ascii_lowercase().as_str()))
        else {
            continue;
        };
        let disclosure = if rank_index > 0 && looks_like_date(rest[rank_index - 1]) {
            rest[rank_index - 1].to_string()
        } else {
            String::new()
        };
        let description_tokens = skip_check_column(&rest[rank_index + 1..]);
        if description_tokens.is_empty() {
            continue;
        }
        let name = description_tokens.join(" ");
        if name.chars().count() > 512 {
            continue;
        }
        let path = path_token.to_ascii_lowercase();
        if seen.insert(path.clone()) {
            modules.push(MsfModule {
                path,
                disclosure,
                rank: rest[rank_index].to_ascii_lowercase(),
                name,
            });
        }
    }
    modules
}

fn captured_text(label: &str, captured: crate::command::Captured) -> Result<String, AppError> {
    if captured.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&captured.stderr);
        let excerpt: String = stderr
            .chars()
            .filter(|character| !character.is_control() || *character == ' ')
            .take(200)
            .collect();
        return Err(AppError::new(format!(
            "{label} exited with code {:?}: {excerpt}",
            captured.exit_code
        )));
    }
    Ok(String::from_utf8_lossy(&captured.stdout).into_owned())
}

pub async fn modules_with_binary(
    binary: &Path,
    category: &str,
) -> Result<MsfModulesView, AppError> {
    let category = normalize_category(category)?;
    let command = format!("show {category}; exit");
    let args = ["-q".to_string(), "-x".to_string(), command];
    let captured = capture_argv(binary, &args, MSF_PATIENCE, MAX_MSF_OUTPUT_BYTES).await?;
    let text = captured_text("msfconsole module browser", captured)?;
    Ok(MsfModulesView {
        category: category.to_string(),
        modules: parse_module_table(&text),
    })
}

#[tauri::command]
pub async fn msf_modules(category: String) -> Result<MsfModulesView, AppError> {
    let binary = crate::tools::resolve_binary("msfconsole")?;
    modules_with_binary(&binary, &category).await
}

fn dash_columns(separator: &str) -> Vec<(usize, usize)> {
    let bytes = separator.as_bytes();
    let mut columns = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'-' {
            let start = index;
            while index < bytes.len() && bytes[index] == b'-' {
                index += 1;
            }
            columns.push((start, index));
        } else {
            index += 1;
        }
    }
    columns
}

fn field_for(line: &str, start: usize, end: usize) -> String {
    let end = end.min(line.len());
    line.get(start..end).unwrap_or("").trim().to_string()
}

pub fn parse_sessions(output: &str) -> Vec<MsfSession> {
    let lines: Vec<&str> = output.lines().take(20_000).collect();
    let mut sessions = Vec::new();
    let mut seen = HashSet::new();
    let mut index = 0;
    while index < lines.len() {
        if lines[index].chars().count() > MAX_OUTPUT_LINE_CHARS {
            index += 1;
            continue;
        }
        let header = lines[index];
        let lower = header.to_ascii_lowercase();
        let Some(separator) = lines.get(index + 1).copied() else {
            break;
        };
        let columns = dash_columns(separator);
        if !lower.contains("id")
            || !lower.contains("type")
            || columns.len() < 4
            || columns.iter().any(|(start, end)| end - start < 2)
        {
            index += 1;
            continue;
        }
        index += 2;
        while index < lines.len() {
            if sessions.len() >= MAX_SESSIONS {
                return sessions;
            }
            let line = lines[index];
            if line.chars().count() > MAX_OUTPUT_LINE_CHARS {
                index += 1;
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('=')
                || trimmed.to_ascii_lowercase().starts_with("active sessions")
                || trimmed
                    .to_ascii_lowercase()
                    .starts_with("no active sessions")
            {
                if sessions.is_empty() {
                    index += 1;
                    continue;
                }
                break;
            }
            let field = |column: usize| {
                let start = columns[column].0;
                let end = columns
                    .get(column + 1)
                    .map(|next| next.0)
                    .unwrap_or(line.len());
                field_for(line, start, end)
            };
            let id_text = field(0);
            let Ok(id) = id_text.parse::<u32>() else {
                if sessions.is_empty() {
                    index += 1;
                    continue;
                }
                break;
            };
            if id == 0 {
                index += 1;
                continue;
            }
            let name = field(1);
            let kind = field(2);
            let information = field(3);
            let connection = columns.get(4).map(|_| field(4)).unwrap_or_default();
            if kind.is_empty()
                || kind.chars().count() > 128
                || name.chars().count() > 128
                || information.chars().count() > 512
                || connection.chars().count() > 512
            {
                index += 1;
                continue;
            }
            if seen.insert(id) {
                sessions.push(MsfSession {
                    id,
                    name,
                    kind,
                    information,
                    connection,
                });
            }
            index += 1;
        }
    }
    sessions
}

pub async fn sessions_with_binary(binary: &Path) -> Result<Vec<MsfSession>, AppError> {
    let args = [
        "-q".to_string(),
        "-x".to_string(),
        "sessions -l; exit".to_string(),
    ];
    let captured = capture_argv(binary, &args, MSF_PATIENCE, MAX_MSF_OUTPUT_BYTES).await?;
    let text = captured_text("msfconsole sessions", captured)?;
    Ok(parse_sessions(&text))
}

#[tauri::command]
pub async fn msf_sessions() -> Result<Vec<MsfSession>, AppError> {
    let binary = crate::tools::resolve_binary("msfconsole")?;
    sessions_with_binary(&binary).await
}

fn validate_module_kind(kind: &str) -> Result<String, AppError> {
    let value = kind.trim().to_ascii_lowercase();
    if MODULE_KINDS.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(AppError::invalid(format!(
            "module kind must be one of {}",
            MODULE_KINDS.join(", ")
        )))
    }
}

fn valid_module_component(component: &str) -> bool {
    !component.is_empty()
        && component.len() <= 128
        && !component.starts_with('.')
        && component.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

struct PendingModule {
    relative_path: String,
    name: String,
    kind: String,
    bytes: Vec<u8>,
    sha256: String,
}

fn pending_from_bytes(
    relative_components: &[String],
    default_kind: &str,
    bytes: Vec<u8>,
) -> Result<PendingModule, AppError> {
    if relative_components.is_empty() {
        return Err(AppError::invalid("module file name is missing"));
    }
    let file_name = relative_components
        .last()
        .ok_or_else(|| AppError::invalid("module file name is missing"))?;
    if !file_name.ends_with(".rb") || !valid_module_component(file_name) {
        return Err(AppError::invalid(
            "Metasploit modules must be .rb files with safe names",
        ));
    }
    if relative_components.len() > MAX_MODULE_DEPTH
        || relative_components
            .iter()
            .any(|component| !valid_module_component(component))
    {
        return Err(AppError::invalid("module relative path is invalid"));
    }
    let relative_path = if MODULE_KINDS.contains(&relative_components[0].as_str()) {
        relative_components.join("/")
    } else {
        let mut parts = vec![default_kind.to_string(), "custom".to_string()];
        parts.extend(relative_components.iter().cloned());
        parts.join("/")
    };
    if relative_path.chars().count() > MAX_MODULE_PATH_CHARS
        || relative_path
            .split('/')
            .any(|component| !valid_module_component(component))
    {
        return Err(AppError::invalid("module relative path is invalid"));
    }
    if bytes.is_empty() || bytes.len() > MAX_SINGLE_MODULE_BYTES {
        return Err(AppError::invalid("module file size is invalid"));
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let kind = relative_path
        .split('/')
        .next()
        .unwrap_or(default_kind)
        .to_string();
    Ok(PendingModule {
        relative_path,
        name: file_name.clone(),
        kind,
        bytes,
        sha256,
    })
}

fn read_module_file(
    path: &Path,
    relative_components: &[String],
    default_kind: &str,
) -> Result<PendingModule, AppError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(AppError::invalid("module sources must be regular files"));
    }
    let length = metadata.len() as usize;
    if length == 0 || length > MAX_SINGLE_MODULE_BYTES {
        return Err(AppError::invalid(format!(
            "module files must be 1 byte to {MAX_SINGLE_MODULE_BYTES} bytes"
        )));
    }
    let bytes = fs::read(path)?;
    pending_from_bytes(relative_components, default_kind, bytes)
}

fn read_zip_modules(path: &Path, default_kind: &str) -> Result<Vec<PendingModule>, AppError> {
    let file = fs::File::open(path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|error| AppError::invalid(format!("invalid module zip: {error}")))?;
    if archive.len() > 512 {
        return Err(AppError::invalid("module zip contains too many entries"));
    }
    let mut collected = Vec::new();
    let mut total_bytes = 0usize;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|error| {
            AppError::invalid(format!("module zip entry is unreadable: {error}"))
        })?;
        let name = entry.name().to_string();
        if name.starts_with('/')
            || name.contains('\\')
            || name.contains('\0')
            || name.chars().any(char::is_control)
        {
            return Err(AppError::invalid("module zip entry path is unsafe"));
        }
        let raw_components: Vec<&str> = name.split('/').collect();
        if raw_components
            .iter()
            .any(|component| *component == ".." || *component == ".")
        {
            return Err(AppError::invalid("module zip entry path is unsafe"));
        }
        let components: Vec<String> = raw_components
            .into_iter()
            .filter(|component| !component.is_empty())
            .map(str::to_string)
            .collect();
        if components.is_empty() {
            continue;
        }
        if entry.is_dir() {
            continue;
        }
        if let Some(mode) = entry.unix_mode()
            && mode & 0o170000 == 0o120000
        {
            return Err(AppError::invalid("module zip must not contain symlinks"));
        }
        if !name.ends_with(".rb") {
            continue;
        }
        if collected.len() >= MAX_MODULE_FILES {
            return Err(AppError::invalid(format!(
                "at most {MAX_MODULE_FILES} module files can be installed at once"
            )));
        }
        if components.len() > MAX_MODULE_DEPTH {
            return Err(AppError::invalid("module folder is too deep"));
        }
        let mut bytes = Vec::new();
        entry
            .by_ref()
            .take(MAX_SINGLE_MODULE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let pending = pending_from_bytes(&components, default_kind, bytes)?;
        total_bytes = total_bytes.saturating_add(pending.bytes.len());
        if total_bytes > MAX_MODULE_SOURCE_BYTES {
            return Err(AppError::invalid(format!(
                "module files exceed {MAX_MODULE_SOURCE_BYTES} bytes"
            )));
        }
        collected.push(pending);
    }
    if collected.is_empty() {
        return Err(AppError::invalid("the chosen zip contains no .rb modules"));
    }
    let mut seen = HashSet::new();
    if collected
        .iter()
        .any(|module| !seen.insert(module.relative_path.clone()))
    {
        return Err(AppError::invalid("duplicate module paths in source"));
    }
    Ok(collected)
}

fn collect_module_files(source: &Path, kind: &str) -> Result<Vec<PendingModule>, AppError> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        return Err(AppError::invalid("module source must not be a symlink"));
    }
    if metadata.is_file() {
        let name = source
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| AppError::invalid("module file name is invalid"))?
            .to_string();
        if name.to_ascii_lowercase().ends_with(".zip") {
            return read_zip_modules(source, kind);
        }
        if !name.ends_with(".rb") {
            return Err(AppError::invalid(
                "module source must be a folder, .rb file or .zip archive",
            ));
        }
        return Ok(vec![read_module_file(source, &[name], kind)?]);
    }
    if !metadata.is_dir() {
        return Err(AppError::invalid(
            "module source must be a folder or a .rb file",
        ));
    }
    let mut collected = Vec::new();
    let mut total_bytes = 0usize;
    let mut stack = vec![(source.to_path_buf(), Vec::<String>::new())];
    while let Some((directory, relative)) = stack.pop() {
        if relative.len() > MAX_MODULE_DEPTH {
            return Err(AppError::invalid("module folder is too deep"));
        }
        let mut entries = fs::read_dir(&directory)?
            .map(|entry| entry.map(|value| value.path()))
            .collect::<Result<Vec<PathBuf>, _>>()?;
        entries.sort();
        entries.reverse();
        for entry in entries {
            let entry_metadata = fs::symlink_metadata(&entry)?;
            if entry_metadata.file_type().is_symlink() {
                return Err(AppError::invalid(
                    "module folders must not contain symlinks",
                ));
            }
            let Some(name) = entry.file_name().and_then(|value| value.to_str()) else {
                return Err(AppError::invalid("module path is not valid UTF-8"));
            };
            if entry_metadata.is_dir() {
                if !valid_module_component(name) {
                    return Err(AppError::invalid(format!(
                        "module folder component is invalid: {name}"
                    )));
                }
                let mut next = relative.clone();
                next.push(name.to_string());
                stack.push((entry, next));
                continue;
            }
            if !entry_metadata.is_file() {
                return Err(AppError::invalid(
                    "module folders may only contain files and directories",
                ));
            }
            if !name.ends_with(".rb") {
                continue;
            }
            if collected.len() >= MAX_MODULE_FILES {
                return Err(AppError::invalid(format!(
                    "at most {MAX_MODULE_FILES} module files can be installed at once"
                )));
            }
            let mut components = relative.clone();
            components.push(name.to_string());
            let pending = read_module_file(&entry, &components, kind)?;
            total_bytes = total_bytes.saturating_add(pending.bytes.len());
            if total_bytes > MAX_MODULE_SOURCE_BYTES {
                return Err(AppError::invalid(format!(
                    "module files exceed {MAX_MODULE_SOURCE_BYTES} bytes"
                )));
            }
            collected.push(pending);
        }
    }
    if collected.is_empty() {
        return Err(AppError::invalid(
            "the chosen folder contains no .rb modules",
        ));
    }
    let mut seen = HashSet::new();
    if collected
        .iter()
        .any(|module| !seen.insert(module.relative_path.clone()))
    {
        return Err(AppError::invalid("duplicate module paths in source"));
    }
    Ok(collected)
}

static MODULE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn next_module_id(at: i64) -> String {
    format!(
        "msf-mod-{at:x}-{:x}",
        MODULE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

pub fn install_modules(
    store: &Store,
    source_path: &str,
    kind: Option<&str>,
) -> Result<MsfModuleInstallResult, AppError> {
    if source_path.is_empty()
        || source_path.chars().count() > 4096
        || source_path.chars().any(char::is_control)
    {
        return Err(AppError::invalid("module source path is invalid"));
    }
    let source = PathBuf::from(source_path);
    if !source.is_absolute()
        || source
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AppError::invalid(
            "module source path must be absolute without parent-directory segments",
        ));
    }
    if fs::symlink_metadata(&source)?.file_type().is_symlink() {
        return Err(AppError::invalid("module source must not be a symlink"));
    }
    let source = fs::canonicalize(&source)
        .map_err(|_| AppError::invalid("module source path is unavailable"))?;
    let kind = match kind {
        Some(value) => validate_module_kind(value)?,
        None => "exploits".to_string(),
    };
    let pending = collect_module_files(&source, &kind)?;
    let modules_dir = store.msf_modules_dir();
    create_private_dir(&modules_dir)?;
    let mut records = Vec::with_capacity(pending.len());
    let mut created_files = Vec::new();
    let mut created_ids = Vec::new();
    let result = (|| -> Result<Vec<MsfModuleRecord>, AppError> {
        for module in pending {
            let target = modules_dir.join(&module.relative_path);
            let parent = target
                .parent()
                .ok_or_else(|| AppError::invalid("module target has no parent"))?;
            create_private_dir(parent)?;
            if fs::symlink_metadata(&target).is_ok() {
                return Err(AppError::invalid(format!(
                    "module is already installed: {}",
                    module.relative_path
                )));
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&target)?;
            created_files.push(target.clone());
            file.write_all(&module.bytes)?;
            file.sync_all()?;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
            let now = now_millis();
            let record = MsfModuleRecord {
                id: next_module_id(now),
                name: module.name,
                kind: module.kind,
                relative_path: module.relative_path,
                path: target.display().to_string(),
                sha256: module.sha256,
                source_path: source.display().to_string(),
                installed_at: now,
            };
            store.insert_msf_module(&record)?;
            created_ids.push(record.id.clone());
            records.push(record);
        }
        Ok(records)
    })();
    match result {
        Ok(records) => Ok(MsfModuleInstallResult {
            modules: records,
            warning: MODULE_WARNING.to_string(),
        }),
        Err(error) => {
            for id in created_ids {
                let _ = store.delete_msf_module(&id);
            }
            for file in created_files {
                let _ = fs::remove_file(file);
            }
            Err(error)
        }
    }
}

#[tauri::command]
pub fn msf_module_install(
    store: State<'_, Store>,
    source_path: String,
    kind: Option<String>,
) -> Result<MsfModuleInstallResult, AppError> {
    install_modules(store.inner(), &source_path, kind.as_deref())
}

#[tauri::command]
pub fn msf_module_list(
    store: State<'_, Store>,
    limit: Option<usize>,
) -> Result<Vec<MsfModuleRecord>, AppError> {
    store.list_msf_modules(limit.unwrap_or(100))
}

#[tauri::command]
pub fn msf_module_remove(store: State<'_, Store>, id: String) -> Result<(), AppError> {
    let record = store
        .get_msf_module(&id)?
        .ok_or_else(|| AppError::invalid(format!("unknown installed module: {id}")))?;
    let modules_dir = store.msf_modules_dir();
    let canonical_dir = fs::canonicalize(&modules_dir)?;
    let path = PathBuf::from(&record.path);
    let canonical_path = fs::canonicalize(&path)
        .map_err(|_| AppError::invalid("installed module file is unavailable"))?;
    if !canonical_path.starts_with(&canonical_dir) {
        return Err(AppError::invalid(
            "installed module path is outside the modules directory",
        ));
    }
    fs::remove_file(&canonical_path)?;
    store.delete_msf_module(&id)?;
    Ok(())
}

fn payload_option(id: &str) -> Option<&'static MsfvenomPayloadOption> {
    PAYLOADS.iter().find(|payload| payload.id == id)
}

fn format_option(id: &str) -> Option<&'static MsfvenomFormatOption> {
    FORMATS.iter().find(|format| format.id == id)
}

fn validate_lhost(raw: &str) -> Result<String, AppError> {
    if raw.chars().any(char::is_control) {
        return Err(AppError::invalid(
            "LHOST must not contain control characters",
        ));
    }
    let value = raw.trim();
    if value.is_empty()
        || value.chars().count() > 253
        || value
            .chars()
            .any(|character| character.is_whitespace() || character == '=')
    {
        return Err(AppError::invalid(
            "LHOST must be one IPv4/IPv6 address or hostname",
        ));
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    if value.starts_with('-')
        || value.starts_with('.')
        || value.ends_with('.')
        || value.contains("..")
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
    {
        return Err(AppError::invalid(
            "LHOST must be one IPv4/IPv6 address or hostname",
        ));
    }
    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(AppError::invalid(
                "LHOST must be one IPv4/IPv6 address or hostname",
            ));
        }
    }
    if value
        .chars()
        .all(|character| character.is_ascii_digit() || character == '.')
    {
        return Err(AppError::invalid(
            "LHOST must be one IPv4/IPv6 address or hostname",
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn validate_output_path(path: &str, format: &MsfvenomFormatOption) -> Result<(), AppError> {
    if path.is_empty() || path.chars().count() > 4096 || path.chars().any(char::is_control) {
        return Err(AppError::invalid("payload output path is invalid"));
    }
    let path = PathBuf::from(path);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AppError::invalid(
            "payload output path must be absolute without parent-directory segments",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| AppError::invalid("payload output path has no directory"))?;
    if parent.file_name().and_then(|value| value.to_str()) != Some("payloads") {
        return Err(AppError::invalid(
            "payload output path must be inside the private payloads directory",
        ));
    }
    if path.extension().and_then(|value| value.to_str()) != Some(format.extension) {
        return Err(AppError::invalid(
            "payload output extension does not match the selected format",
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| AppError::invalid("payload output file name is invalid"))?;
    if file_name.is_empty()
        || file_name.len() > 128
        || !file_name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(AppError::invalid("payload output file name is invalid"));
    }
    Ok(())
}

fn build_plan(request: &MsfvenomRequest, output_path: &Path) -> Result<MsfvenomPlan, AppError> {
    let payload = payload_option(request.payload.trim())
        .ok_or_else(|| AppError::invalid(format!("unknown payload: {}", request.payload)))?;
    let format = format_option(request.format.trim())
        .ok_or_else(|| AppError::invalid(format!("unknown payload format: {}", request.format)))?;
    if request.lport == 0 {
        return Err(AppError::invalid("LPORT must be between 1 and 65535"));
    }
    let lhost = match (payload.needs_host, request.lhost.as_deref()) {
        (true, Some(value)) => Some(validate_lhost(value)?),
        (true, None) => {
            return Err(AppError::invalid("this payload requires LHOST"));
        }
        (false, Some(value)) if value.trim().is_empty() => None,
        (false, Some(_)) => {
            return Err(AppError::invalid("this payload does not take LHOST"));
        }
        (false, None) => None,
    };
    let output_text = output_path
        .to_str()
        .ok_or_else(|| AppError::invalid("payload output path is not valid UTF-8"))?
        .to_string();
    validate_output_path(&output_text, format)?;
    let mut args = vec!["-p".to_string(), payload.id.to_string()];
    if let Some(host) = &lhost {
        args.push(format!("LHOST={host}"));
    }
    args.push(format!("LPORT={}", request.lport));
    args.push("-f".to_string());
    args.push(format.id.to_string());
    args.push("-o".to_string());
    args.push(output_text.clone());
    Ok(MsfvenomPlan {
        payload: payload.id.to_string(),
        format: format.id.to_string(),
        lhost,
        lport: request.lport,
        args,
        output_path: output_text,
        timeout_ms: MSFVENOM_TIMEOUT_MS,
    })
}

static PAYLOAD_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn next_output_path(store: &Store, format: &str) -> Result<PathBuf, AppError> {
    let format = format_option(format)
        .ok_or_else(|| AppError::invalid(format!("unknown payload format: {format}")))?;
    let sequence = PAYLOAD_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let now = now_millis();
    Ok(store
        .payloads_dir()
        .join(format!("payload-{now:x}-{sequence:x}.{}", format.extension)))
}

pub fn plan_with_store(store: &Store, request: &MsfvenomRequest) -> Result<MsfvenomPlan, AppError> {
    let format = format_option(request.format.trim())
        .ok_or_else(|| AppError::invalid(format!("unknown payload format: {}", request.format)))?;
    let path = next_output_path(store, format.id)?;
    build_plan(request, &path)
}

pub fn validate_msfvenom_job_args(args: &[String]) -> Result<(), AppError> {
    let mut index = 0usize;
    let mut payload = None;
    let mut lhost = None;
    let mut lport = None;
    let mut format = None;
    let mut output = None;
    while index < args.len() {
        match args[index].as_str() {
            "-p" => {
                if payload.is_some() {
                    return Err(AppError::invalid("msfvenom has duplicate -p"));
                }
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-p requires a payload"))?;
                let option = payload_option(value)
                    .ok_or_else(|| AppError::invalid("msfvenom payload is not allowlisted"))?;
                payload = Some(option);
                index += 2;
            }
            "-f" => {
                if format.is_some() {
                    return Err(AppError::invalid("msfvenom has duplicate -f"));
                }
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-f requires a format"))?;
                let option = format_option(value)
                    .ok_or_else(|| AppError::invalid("msfvenom format is not allowlisted"))?;
                format = Some(option);
                index += 2;
            }
            "-o" => {
                if output.is_some() {
                    return Err(AppError::invalid("msfvenom has duplicate -o"));
                }
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-o requires an output path"))?;
                output = Some(value.as_str());
                index += 2;
            }
            other if other.starts_with("LHOST=") => {
                if lhost.is_some() {
                    return Err(AppError::invalid("msfvenom has duplicate LHOST"));
                }
                lhost = Some(validate_lhost(&other[6..])?);
                index += 1;
            }
            other if other.starts_with("LPORT=") => {
                if lport.is_some() {
                    return Err(AppError::invalid("msfvenom has duplicate LPORT"));
                }
                let port: u16 = other[6..]
                    .parse()
                    .map_err(|_| AppError::invalid("msfvenom LPORT is invalid"))?;
                if port == 0 {
                    return Err(AppError::invalid("msfvenom LPORT is invalid"));
                }
                lport = Some(port);
                index += 1;
            }
            other => {
                return Err(AppError::invalid(format!(
                    "unsupported msfvenom argument: {other}"
                )));
            }
        }
    }
    let payload = payload.ok_or_else(|| AppError::invalid("msfvenom requires -p"))?;
    let format = format.ok_or_else(|| AppError::invalid("msfvenom requires -f"))?;
    let output = output.ok_or_else(|| AppError::invalid("msfvenom requires -o"))?;
    if lport.is_none() {
        return Err(AppError::invalid("msfvenom requires LPORT"));
    }
    if payload.needs_host && lhost.is_none() {
        return Err(AppError::invalid("this payload requires LHOST"));
    }
    if !payload.needs_host && lhost.is_some() {
        return Err(AppError::invalid("this payload does not take LHOST"));
    }
    validate_output_path(output, format)?;
    Ok(())
}

#[tauri::command]
pub fn msfvenom_options() -> MsfvenomOptions {
    MsfvenomOptions {
        payloads: PAYLOADS.to_vec(),
        formats: FORMATS.to_vec(),
    }
}

#[tauri::command]
pub fn msfvenom_plan(
    store: State<'_, Store>,
    request: MsfvenomRequest,
) -> Result<MsfvenomPlan, AppError> {
    plan_with_store(store.inner(), &request)
}

static PAYLOAD_RECORD_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn next_payload_record_id(at: i64) -> String {
    format!(
        "msf-payload-{at:x}-{:x}",
        PAYLOAD_RECORD_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

#[tauri::command]
pub async fn msfvenom_run(
    app: AppHandle,
    runner: State<'_, JobRunner>,
    store: State<'_, Store>,
    request: MsfvenomRequest,
    project_id: Option<String>,
) -> Result<MsfPayloadRecord, AppError> {
    let project_id = project_id.unwrap_or_else(|| SCRATCH_PROJECT_ID.to_string());
    store
        .get_project(&project_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown project: {project_id}")))?;
    create_private_dir(&store.payloads_dir())?;
    let plan = plan_with_store(store.inner(), &request)?;
    let spec = JobSpec {
        tool: "msfvenom".to_string(),
        args: plan.args.clone(),
        cwd: None,
        timeout_ms: plan.timeout_ms,
    };
    let job_id = start_job(
        &app,
        runner.inner(),
        store.inner(),
        spec,
        Some(project_id.clone()),
    )
    .await?;
    let now = now_millis();
    let record = MsfPayloadRecord {
        id: next_payload_record_id(now),
        project_id,
        job_id,
        payload: plan.payload,
        format: plan.format,
        lhost: plan.lhost,
        lport: plan.lport,
        path: plan.output_path,
        sha256: None,
        size_bytes: None,
        status: "running".to_string(),
        created_at: now,
        verified_at: None,
    };
    store.insert_msf_payload(&record)?;
    Ok(record)
}

fn failed_payload(
    store: &Store,
    mut record: MsfPayloadRecord,
) -> Result<MsfPayloadRecord, AppError> {
    record.sha256 = None;
    record.size_bytes = None;
    record.status = "failed".to_string();
    record.verified_at = Some(now_millis());
    store.update_msf_payload(&record)?;
    Ok(record)
}

pub fn verify_payload(store: &Store, payload_id: &str) -> Result<MsfPayloadRecord, AppError> {
    let mut record = store
        .get_msf_payload(payload_id)?
        .ok_or_else(|| AppError::invalid(format!("unknown payload record: {payload_id}")))?;
    if record.status == "verified" {
        return Ok(record);
    }
    let job = store
        .get_job(&record.job_id)?
        .ok_or_else(|| AppError::invalid("payload job is unavailable"))?;
    if job.status == JobStatus::Running {
        return Err(AppError::invalid("payload generation is still running"));
    }
    if job.status != JobStatus::Exited || job.exit_code != Some(0) {
        return failed_payload(store, record);
    }
    let payloads_dir = store.payloads_dir();
    create_private_dir(&payloads_dir)?;
    let canonical_dir = fs::canonicalize(&payloads_dir)?;
    let path = PathBuf::from(&record.path);
    let Ok(canonical_path) = fs::canonicalize(&path) else {
        return failed_payload(store, record);
    };
    if !canonical_path.starts_with(&canonical_dir) {
        return Err(AppError::invalid(
            "payload output is outside the private payloads directory",
        ));
    }
    let metadata = fs::metadata(&canonical_path)?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_PAYLOAD_BYTES {
        return failed_payload(store, record);
    }
    fs::set_permissions(&canonical_path, fs::Permissions::from_mode(0o600))?;
    let bytes = fs::read(&canonical_path)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_PAYLOAD_BYTES {
        return failed_payload(store, record);
    }
    record.sha256 = Some(sha256_hex(&bytes));
    record.size_bytes = Some(bytes.len() as u64);
    record.status = "verified".to_string();
    record.verified_at = Some(now_millis());
    store.update_msf_payload(&record)?;
    Ok(record)
}

#[tauri::command]
pub fn msfvenom_verify(
    store: State<'_, Store>,
    payload_id: String,
) -> Result<MsfPayloadRecord, AppError> {
    verify_payload(store.inner(), &payload_id)
}

#[tauri::command]
pub fn msfvenom_payloads(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<MsfPayloadRecord>, AppError> {
    store.list_msf_payloads(project_id.as_deref(), limit.unwrap_or(50))
}

pub fn validate_profile(profile: &str) -> Result<&'static str, AppError> {
    match profile.trim() {
        "normal" => Ok("normal"),
        "lab" => Ok("lab"),
        _ => Err(AppError::invalid(
            "Metasploit profile must be normal or lab",
        )),
    }
}

pub fn open_console_with_binary(
    manager: &TerminalManager,
    binary: &Path,
    profile: &str,
    cols: u16,
    rows: u16,
    sink: Arc<dyn TerminalEventSink>,
) -> Result<String, AppError> {
    validate_profile(profile)?;
    manager.open_program(binary, &[], cols, rows, sink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::{JobEvent, JobEventSink};
    use crate::runner::{JobRunner, JobSpec};
    use crate::storage::{JobRecord, JobStatus};
    use tempfile::tempdir;

    struct SilentSink;

    impl JobEventSink for SilentSink {
        fn emit(&self, _event: JobEvent) {}
    }

    #[tokio::test]
    async fn fake_msfvenom_process_generates_payload_and_verification_hashes_it() {
        let directory = tempdir().expect("temp dir");
        let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
        create_private_dir(&store.payloads_dir()).expect("payload dir");
        let plan = plan_with_store(
            &store,
            &MsfvenomRequest {
                payload: "linux/x64/meterpreter/reverse_tcp".to_string(),
                format: "elf".to_string(),
                lhost: Some("127.0.0.1".to_string()),
                lport: 4444,
            },
        )
        .expect("plan");
        validate_msfvenom_job_args(&plan.args).expect("valid plan");
        let job = JobRecord::with_id(
            "job-fake-msfvenom",
            "scratch",
            "msfvenom",
            plan.args.clone(),
            None,
        );
        store.insert_job(&job).expect("insert job");
        let record = MsfPayloadRecord {
            id: "msf-payload-fake".to_string(),
            project_id: "scratch".to_string(),
            job_id: job.id.clone(),
            payload: plan.payload.clone(),
            format: plan.format.clone(),
            lhost: plan.lhost.clone(),
            lport: plan.lport,
            path: plan.output_path.clone(),
            sha256: None,
            size_bytes: None,
            status: "running".to_string(),
            created_at: 100,
            verified_at: None,
        };
        store.insert_msf_payload(&record).expect("insert payload");
        let python = which::which("python3").expect("python3");
        let spec = JobSpec {
            tool: "msfvenom".to_string(),
            args: vec![
                "-c".to_string(),
                "import sys; open(sys.argv[1], 'wb').write(b'CRUCIBLE-FAKE-PAYLOAD')".to_string(),
                plan.output_path.clone(),
            ],
            cwd: None,
            timeout_ms: 10_000,
        };
        let runner = JobRunner::default();
        runner
            .spawn("job-fake-msfvenom", &python, &spec, Arc::new(SilentSink))
            .expect("spawn fake msfvenom");
        let control = runner.control("job-fake-msfvenom").expect("job control");
        let mut finished = control.finished.subscribe();
        if !*finished.borrow() {
            tokio::time::timeout(Duration::from_secs(10), finished.changed())
                .await
                .expect("finished before timeout")
                .expect("finished signal");
        }
        store
            .finish_job(&job.id, JobStatus::Exited, Some(0))
            .expect("finish job");
        let verified = verify_payload(&store, &record.id).expect("verify payload");
        assert_eq!(verified.status, "verified");
        assert_eq!(verified.size_bytes, Some(21));
        assert_eq!(
            verified.sha256.as_deref(),
            Some(sha256_hex(b"CRUCIBLE-FAKE-PAYLOAD").as_str())
        );
    }
}

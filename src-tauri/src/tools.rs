use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use tokio::task::JoinSet;

use crate::command::capture_argv;
use crate::error::AppError;

const VERSION_PATIENCE: Duration = Duration::from_secs(5);
const VERSION_OUTPUT_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub id: &'static str,
    pub binary: &'static str,
    pub version_args: &'static [&'static str],
    pub required: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolReport {
    pub id: String,
    pub binary: String,
    pub installed: bool,
    pub version: Option<String>,
    pub required: bool,
}

pub static TOOL_SPECS: &[ToolSpec] = &[
    ToolSpec {
        id: "nmap",
        binary: "nmap",
        version_args: &["--version"],
        required: true,
    },
    ToolSpec {
        id: "aircrack-ng",
        binary: "aircrack-ng",
        version_args: &["--help"],
        required: true,
    },
    ToolSpec {
        id: "airodump-ng",
        binary: "airodump-ng",
        version_args: &["--help"],
        required: false,
    },
    ToolSpec {
        id: "aireplay-ng",
        binary: "aireplay-ng",
        version_args: &["--help"],
        required: false,
    },
    ToolSpec {
        id: "iw",
        binary: "iw",
        version_args: &["--version"],
        required: true,
    },
    ToolSpec {
        id: "bettercap",
        binary: "bettercap",
        version_args: &["-version"],
        required: false,
    },
    ToolSpec {
        id: "hydra",
        binary: "hydra",
        version_args: &["-h"],
        required: false,
    },
    ToolSpec {
        id: "hashcat",
        binary: "hashcat",
        version_args: &["--version"],
        required: false,
    },
    ToolSpec {
        id: "msfconsole",
        binary: "msfconsole",
        version_args: &["--version"],
        required: false,
    },
    ToolSpec {
        id: "nuclei",
        binary: "nuclei",
        version_args: &["-version"],
        required: false,
    },
    ToolSpec {
        id: "searchsploit",
        binary: "searchsploit",
        version_args: &["--version"],
        required: false,
    },
    ToolSpec {
        id: "reaver",
        binary: "reaver",
        version_args: &["-h"],
        required: false,
    },
    ToolSpec {
        id: "macchanger",
        binary: "macchanger",
        version_args: &["--version"],
        required: false,
    },
    ToolSpec {
        id: "cameradar",
        binary: "cameradar",
        version_args: &["--version"],
        required: false,
    },
];

pub fn find_tool(id: &str) -> Option<&'static ToolSpec> {
    TOOL_SPECS.iter().find(|spec| spec.id == id)
}

pub fn resolve_binary(id: &str) -> Result<PathBuf, AppError> {
    let spec = find_tool(id).ok_or_else(|| AppError::invalid(format!("unknown tool: {id}")))?;
    which::which(spec.binary)
        .map_err(|_| AppError::new(format!("{} is not installed or not on PATH", spec.binary)))
}

pub fn validate_specs(specs: &[ToolSpec]) -> Result<(), String> {
    let mut ids = HashSet::new();
    for spec in specs {
        if spec.id.is_empty()
            || !spec.id.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
            })
        {
            return Err(format!("invalid tool id: {}", spec.id));
        }
        if spec.binary.is_empty() || spec.binary.contains('/') || spec.binary.contains('\0') {
            return Err(format!("invalid tool binary for {}", spec.id));
        }
        if spec.version_args.is_empty()
            || spec
                .version_args
                .iter()
                .any(|argument| argument.is_empty() || argument.contains('\0'))
        {
            return Err(format!("invalid version arguments for {}", spec.id));
        }
        if !ids.insert(spec.id) {
            return Err(format!("duplicate tool id: {}", spec.id));
        }
    }
    Ok(())
}

pub async fn detect_all() -> Vec<ToolReport> {
    if validate_specs(TOOL_SPECS).is_err() {
        return Vec::new();
    }
    let mut tasks = JoinSet::new();
    for (index, spec) in TOOL_SPECS.iter().enumerate() {
        tasks.spawn(async move { (index, detect_tool(spec).await) });
    }
    let mut reports: Vec<Option<ToolReport>> = vec![None; TOOL_SPECS.len()];
    while let Some(joined) = tasks.join_next().await {
        if let Ok((index, report)) = joined
            && let Some(slot) = reports.get_mut(index)
        {
            *slot = Some(report);
        }
    }
    reports.into_iter().flatten().collect()
}

async fn detect_tool(spec: &'static ToolSpec) -> ToolReport {
    let binary = which::which(spec.binary).ok();
    let (installed, binary_path, version) = match binary {
        Some(path) => {
            let version = read_version(&path, spec.version_args).await;
            (true, path.display().to_string(), version)
        }
        None => (false, spec.binary.to_string(), None),
    };
    ToolReport {
        id: spec.id.to_string(),
        binary: binary_path,
        installed,
        version,
        required: spec.required,
    }
}

async fn read_version(binary: &Path, args: &[&str]) -> Option<String> {
    let captured = capture_argv(binary, args, VERSION_PATIENCE, VERSION_OUTPUT_LIMIT)
        .await
        .ok()?;
    let mut text = String::from_utf8_lossy(&captured.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&captured.stderr));
    extract_version(&text)
}

fn extract_version(output: &str) -> Option<String> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    for line in &lines {
        if line.to_ascii_lowercase().contains("version")
            && let Some(version) = version_token(line)
        {
            return Some(version);
        }
    }
    lines.iter().find_map(|line| version_token(line))
}

fn version_token(line: &str) -> Option<String> {
    let start = line
        .char_indices()
        .find(|(_, character)| character.is_ascii_digit())
        .map(|(index, _)| index)?;
    let token: String = line[start..]
        .chars()
        .take_while(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | '+')
        })
        .take(64)
        .collect();
    if token.is_empty() { None } else { Some(token) }
}

#[tauri::command]
pub async fn list_tools() -> Vec<ToolReport> {
    detect_all().await
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERSION_ARGS: &[&str] = &["--version"];

    #[test]
    fn registry_specs_are_valid() {
        validate_specs(TOOL_SPECS).expect("valid registry");
        assert_eq!(TOOL_SPECS.len(), 14);
        assert!(find_tool("nmap").is_some());
        assert!(find_tool("airodump-ng").is_some());
        assert!(find_tool("not-a-tool").is_none());
    }

    #[test]
    fn registry_rejects_invalid_and_duplicate_specs() {
        let invalid_binary = [ToolSpec {
            id: "nmap",
            binary: "/usr/bin/nmap",
            version_args: VERSION_ARGS,
            required: true,
        }];
        assert!(validate_specs(&invalid_binary).is_err());

        let duplicate = [
            ToolSpec {
                id: "nmap",
                binary: "nmap",
                version_args: VERSION_ARGS,
                required: true,
            },
            ToolSpec {
                id: "nmap",
                binary: "nmap",
                version_args: VERSION_ARGS,
                required: false,
            },
        ];
        assert!(validate_specs(&duplicate).is_err());
    }

    #[test]
    fn version_extraction_prefers_version_lines() {
        assert_eq!(
            extract_version("Nmap version 7.95 ( https://nmap.org )\n"),
            Some("7.95".to_string())
        );
        assert_eq!(
            extract_version("Hydra v9.5 (c) 2023 by van Hauser/THC\n"),
            Some("9.5".to_string())
        );
        assert_eq!(extract_version("7.1.2\n"), Some("7.1.2".to_string()));
        assert_eq!(extract_version("no numeric version here"), None);
    }
}

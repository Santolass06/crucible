use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use tokio::task::JoinSet;

use crate::command::capture_argv;
use crate::error::AppError;

const VERSION_PATIENCE: Duration = Duration::from_millis(1500);
const VERSION_OUTPUT_LIMIT: usize = 64 * 1024;
const VERSION_CACHE_TTL: Duration = Duration::from_secs(300);

struct CachedVersion {
    path: PathBuf,
    modified: SystemTime,
    length: u64,
    inode: u64,
    version: Option<String>,
    checked: Instant,
}

fn version_cache() -> &'static Mutex<HashMap<&'static str, CachedVersion>> {
    static CACHE: OnceLock<Mutex<HashMap<&'static str, CachedVersion>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn metadata_key(path: &Path) -> Option<(SystemTime, u64, u64)> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.modified().ok()?, metadata.len(), metadata.ino()))
}

fn cached_version(spec: &'static ToolSpec, path: &Path) -> Option<Option<String>> {
    let (modified, length, inode) = metadata_key(path)?;
    let cache = version_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry = cache.get(spec.id)?;
    if entry.path != path
        || entry.modified != modified
        || entry.length != length
        || entry.inode != inode
        || entry.checked.elapsed() >= VERSION_CACHE_TTL
    {
        return None;
    }
    Some(entry.version.clone())
}

fn store_version(spec: &'static ToolSpec, path: &Path, version: Option<String>) {
    let Some((modified, length, inode)) = metadata_key(path) else {
        return;
    };
    version_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            spec.id,
            CachedVersion {
                path: path.to_path_buf(),
                modified,
                length,
                inode,
                version,
                checked: Instant::now(),
            },
        );
}

#[cfg(test)]
pub(crate) fn clear_version_cache() {
    version_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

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
        id: "msfvenom",
        binary: "msfvenom",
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
    locate_binary(spec.binary)
        .ok_or_else(|| AppError::new(format!("{} is not installed or not trusted", spec.binary)))
}

pub fn locate_binary(binary: &str) -> Option<PathBuf> {
    let candidate = which::which(binary).ok()?;
    let canonical = std::fs::canonicalize(candidate).ok()?;
    trusted_binary(&canonical).then_some(canonical)
}

pub(crate) fn trusted_binary(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return false;
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return false;
    }
    let effective = nix::unistd::geteuid().as_raw();
    metadata.uid() == 0 || metadata.uid() == effective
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

pub(crate) async fn detect_tool(spec: &'static ToolSpec) -> ToolReport {
    let binary = locate_binary(spec.binary);
    let (installed, binary_path, version) = match binary {
        Some(path) => {
            let version = match cached_version(spec, &path) {
                Some(version) => version,
                None => {
                    let version = read_version(&path, spec.version_args).await;
                    store_version(spec, &path, version.clone());
                    version
                }
            };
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
    let cleaned = strip_ansi(output);
    let lines: Vec<&str> = cleaned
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

fn strip_ansi(output: &str) -> String {
    let mut cleaned = String::with_capacity(output.len());
    let mut characters = output.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '\u{1b}' {
            cleaned.push(character);
            continue;
        }
        if characters.peek() == Some(&'[') {
            characters.next();
            for next in characters.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        }
    }
    cleaned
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

#[cfg(test)]
mod tests {
    use super::*;

    const VERSION_ARGS: &[&str] = &["--version"];

    #[test]
    fn registry_specs_are_valid() {
        validate_specs(TOOL_SPECS).expect("valid registry");
        assert_eq!(TOOL_SPECS.len(), 15);
        assert!(find_tool("nmap").is_some());
        assert!(find_tool("airodump-ng").is_some());
        assert!(find_tool("msfconsole").is_some());
        assert!(find_tool("msfvenom").is_some());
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

    #[test]
    fn version_extraction_ignores_ansi_escape_sequences() {
        let output = "\u{1b}[0m\n  Airodump-ng 1.7  - (C) 2006-2022 Thomas d'Otreppe\n";
        assert_eq!(extract_version(output), Some("1.7".to_string()));
        assert_eq!(strip_ansi("\u{1b}[31mred\u{1b}[0m"), "red");
    }

    #[test]
    fn trusted_binary_rejects_group_or_world_writable_files() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("tool");
        std::fs::write(&path, b"#!/bin/sh\n").expect("write tool");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("set mode");
        assert!(trusted_binary(&path));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).expect("set mode");
        assert!(!trusted_binary(&path));
    }

    static CACHE_SPEC: ToolSpec = ToolSpec {
        id: "cache-test",
        binary: "cache-test",
        version_args: &["--version"],
        required: false,
    };

    #[test]
    fn version_cache_hits_and_invalidates_on_file_change() {
        clear_version_cache();
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("cache-tool");
        std::fs::write(&path, b"one").expect("write tool");
        store_version(&CACHE_SPEC, &path, Some("1.0".to_string()));
        assert_eq!(
            cached_version(&CACHE_SPEC, &path),
            Some(Some("1.0".to_string()))
        );

        std::fs::write(&path, b"two-two").expect("rewrite tool");
        assert_eq!(cached_version(&CACHE_SPEC, &path), None);
        clear_version_cache();
    }
}

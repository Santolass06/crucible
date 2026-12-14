use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::error::AppError;

const MAX_TARGET_CHARS: usize = 255;
const MAX_EXTRA_ARGS: usize = 64;
const MAX_EXTRA_ARG_BYTES: usize = 4096;
const APP_DIRECTORY: &str = "crucible";
const REPORTS_DIRECTORY: &str = "reports";
const OUTPUT_FLAGS: [&str; 6] = ["-oN", "-oX", "-oG", "-oA", "-oS", "--output"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NmapProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub root_required: bool,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NmapPlan {
    pub profile_id: String,
    pub args: Vec<String>,
    pub output_path: String,
    pub root_required: bool,
    pub warning: Option<String>,
}

struct ProfileSpec {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    root_required: bool,
    args: &'static [&'static str],
}

static PROFILE_SPECS: &[ProfileSpec] = &[
    ProfileSpec {
        id: "discovery",
        name: "Discovery",
        description: "Host discovery without a port scan.",
        root_required: false,
        args: &["-sn"],
    },
    ProfileSpec {
        id: "quick",
        name: "Quick ports",
        description: "Fast scan of the most common TCP ports.",
        root_required: false,
        args: &["-T4", "-F"],
    },
    ProfileSpec {
        id: "service",
        name: "Service versions",
        description: "TCP connect scan with light service version detection.",
        root_required: false,
        args: &["-sT", "-sV", "--version-light"],
    },
    ProfileSpec {
        id: "default",
        name: "Default",
        description: "TCP connect scan with service versions and fast timing.",
        root_required: false,
        args: &["-sT", "-sV", "-T4"],
    },
    ProfileSpec {
        id: "syn",
        name: "SYN stealth",
        description: "Half-open SYN scan.",
        root_required: true,
        args: &["-sS", "-T4"],
    },
    ProfileSpec {
        id: "os",
        name: "OS detection",
        description: "Operating system fingerprinting.",
        root_required: true,
        args: &["-O", "-T4"],
    },
    ProfileSpec {
        id: "udp",
        name: "UDP top ports",
        description: "UDP scan of the top 50 ports.",
        root_required: true,
        args: &["-sU", "--top-ports", "50"],
    },
];

pub fn profiles() -> Vec<NmapProfile> {
    PROFILE_SPECS.iter().map(profile_from_spec).collect()
}

pub fn plan(profile_id: &str, target: &str, extra_args: Vec<String>) -> Result<NmapPlan, AppError> {
    plan_into(&reports_directory()?, profile_id, target, extra_args)
}

#[tauri::command]
pub fn nmap_profiles() -> Vec<NmapProfile> {
    profiles()
}

#[tauri::command]
pub fn nmap_plan(
    profile_id: String,
    target: String,
    extra_args: Vec<String>,
) -> Result<NmapPlan, AppError> {
    plan(&profile_id, &target, extra_args)
}

fn profile_from_spec(spec: &ProfileSpec) -> NmapProfile {
    NmapProfile {
        id: spec.id.to_string(),
        name: spec.name.to_string(),
        description: spec.description.to_string(),
        root_required: spec.root_required,
        args: spec
            .args
            .iter()
            .map(|argument| (*argument).to_string())
            .collect(),
    }
}

fn plan_into(
    reports_directory: &Path,
    profile_id: &str,
    target: &str,
    extra_args: Vec<String>,
) -> Result<NmapPlan, AppError> {
    let spec = PROFILE_SPECS
        .iter()
        .find(|spec| spec.id == profile_id)
        .ok_or_else(|| AppError::invalid(format!("unknown Nmap profile: {profile_id}")))?;
    validate_target(target)?;
    validate_extra_args(&extra_args)?;
    ensure_reports_directory(reports_directory)?;

    let output_path = next_output_path(reports_directory);
    let output_path_text = output_path
        .to_str()
        .ok_or_else(|| AppError::new("the reports path is not valid UTF-8"))?
        .to_string();

    let mut args = Vec::with_capacity(spec.args.len() + extra_args.len() + 3);
    args.extend(spec.args.iter().map(|argument| (*argument).to_string()));
    args.extend(extra_args.iter().cloned());
    args.push("-oX".to_string());
    args.push(output_path_text.clone());
    args.push(target.to_string());

    Ok(NmapPlan {
        profile_id: spec.id.to_string(),
        args,
        output_path: output_path_text,
        root_required: spec.root_required,
        warning: warning_for(spec, &extra_args),
    })
}

fn warning_for(spec: &ProfileSpec, extra_args: &[String]) -> Option<String> {
    let mut warnings = Vec::new();
    if spec.root_required {
        warnings.push(format!(
            "{} requires root privileges and is blocked until the privileged path lands.",
            spec.name
        ));
    }
    if extra_args.iter().any(|argument| executes_scripts(argument)) {
        warnings.push(
            "NSE scripts and script data directories execute code; use only trusted scripts."
                .to_string(),
        );
    }
    if warnings.is_empty() {
        None
    } else {
        Some(warnings.join(" "))
    }
}

fn executes_scripts(argument: &str) -> bool {
    argument.starts_with("--script") || argument.starts_with("--datadir")
}

fn validate_target(target: &str) -> Result<(), AppError> {
    let characters = target.chars().count();
    if characters == 0 || characters > MAX_TARGET_CHARS {
        return Err(AppError::invalid(format!(
            "target must be 1 to {MAX_TARGET_CHARS} characters"
        )));
    }
    if target.starts_with('-') {
        return Err(AppError::invalid("target must not start with a dash"));
    }
    if !target.chars().all(is_target_character) {
        return Err(AppError::invalid(
            "target may only contain ASCII letters, digits, '.', ':', '%', '/', '_' and '-'",
        ));
    }
    Ok(())
}

fn is_target_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | ':' | '%' | '/' | '_' | '-')
}

pub fn validate_job_args(args: &[String]) -> Result<(), AppError> {
    let reports = reports_directory()?;
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if argument == "-oX" {
            let output = args
                .get(index + 1)
                .ok_or_else(|| AppError::invalid("-oX requires an output path"))?;
            let path = Path::new(output);
            if !path.is_absolute()
                || !path.starts_with(&reports)
                || path
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                return Err(AppError::invalid(
                    "Nmap XML output must stay inside the Crucible reports directory",
                ));
            }
            index += 2;
            continue;
        }
        validate_argument(argument)?;
        index += 1;
    }
    Ok(())
}

fn validate_argument(argument: &str) -> Result<(), AppError> {
    let lower = argument.to_ascii_lowercase();
    if argument == "--" {
        return Err(AppError::invalid(
            "Nmap option terminator is not allowed in a Crucible job",
        ));
    }
    if overrides_output(argument) {
        return Err(AppError::invalid(
            "Nmap output flags are managed by Crucible",
        ));
    }
    if lower == "--resume" || lower.starts_with("--resume=") {
        return Err(AppError::invalid("Nmap --resume is not allowed"));
    }
    if argument.starts_with("-iL") || argument.starts_with("-iR") {
        return Err(AppError::invalid("Nmap target-list flags are not allowed"));
    }
    if lower == "--script"
        || lower.starts_with("--script=")
        || lower == "--script-args"
        || lower.starts_with("--script-args=")
        || lower == "--datadir"
        || lower.starts_with("--datadir=")
        || argument == "-sC"
    {
        return Err(AppError::invalid(
            "Nmap scripts execute code and are not available in M1",
        ));
    }
    let root_flag = matches!(
        argument,
        "-sS" | "-sU" | "-sA" | "-sW" | "-sM" | "-sN" | "-sF" | "-sX" | "-sI" | "-O" | "-A" | "-b"
    ) || lower.starts_with("--osscan")
        || lower == "--privileged"
        || lower == "--send-eth";
    if root_flag {
        return Err(AppError::invalid(
            "this Nmap flag requires root or raw sockets and is blocked in M1",
        ));
    }
    Ok(())
}

fn validate_extra_args(extra_args: &[String]) -> Result<(), AppError> {
    if extra_args.len() > MAX_EXTRA_ARGS {
        return Err(AppError::invalid(format!(
            "at most {MAX_EXTRA_ARGS} extra arguments are allowed"
        )));
    }
    for argument in extra_args {
        if argument.is_empty() {
            return Err(AppError::invalid("extra arguments must not be empty"));
        }
        if argument.len() > MAX_EXTRA_ARG_BYTES {
            return Err(AppError::invalid(format!(
                "extra arguments must be at most {MAX_EXTRA_ARG_BYTES} bytes"
            )));
        }
        if argument.contains('\0') {
            return Err(AppError::invalid(
                "extra arguments must not contain NUL bytes",
            ));
        }
        validate_argument(argument)?;
    }
    Ok(())
}

fn overrides_output(argument: &str) -> bool {
    OUTPUT_FLAGS
        .into_iter()
        .any(|flag| argument == flag || argument.starts_with(flag))
}

fn reports_directory() -> Result<PathBuf, AppError> {
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME");
    let home = std::env::var_os("HOME");
    resolve_reports_directory(xdg_data_home.as_deref(), home.as_deref())
}

fn resolve_reports_directory(
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    if let Some(xdg_data_home) = xdg_data_home {
        let candidate = Path::new(xdg_data_home);
        if candidate.is_absolute() {
            return Ok(candidate.join(APP_DIRECTORY).join(REPORTS_DIRECTORY));
        }
    }
    let home =
        home.ok_or_else(|| AppError::new("HOME is not set and XDG_DATA_HOME is not absolute"))?;
    let home = Path::new(home);
    if !home.is_absolute() {
        return Err(AppError::new("HOME must be an absolute path"));
    }
    Ok(home
        .join(".local")
        .join("share")
        .join(APP_DIRECTORY)
        .join(REPORTS_DIRECTORY))
}

fn ensure_reports_directory(path: &Path) -> Result<(), AppError> {
    crate::storage::create_private_dir(path)
}

fn next_output_path(reports_directory: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let millis = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_millis(),
        Err(_) => 0,
    };
    reports_directory.join(format!("nmap-{millis}-{sequence}.xml"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn reports_directory_prefers_an_absolute_xdg_data_home() {
        let resolved = resolve_reports_directory(Some(OsStr::new("/custom/data")), None)
            .expect("resolve xdg data");
        assert_eq!(resolved, PathBuf::from("/custom/data/crucible/reports"));
    }

    #[test]
    fn reports_directory_falls_back_to_home_for_a_relative_xdg_data_home() {
        let resolved = resolve_reports_directory(
            Some(OsStr::new("relative/data")),
            Some(OsStr::new("/home/tester")),
        )
        .expect("resolve home data");
        assert_eq!(
            resolved,
            PathBuf::from("/home/tester/.local/share/crucible/reports")
        );
    }

    #[test]
    fn reports_directory_requires_a_home_when_xdg_is_unusable() {
        assert!(resolve_reports_directory(Some(OsStr::new("relative")), None).is_err());
        assert!(resolve_reports_directory(None, Some(OsStr::new("relative/home"))).is_err());
    }

    #[test]
    fn reports_directory_is_private_and_output_names_are_unique() {
        let directory = tempdir().expect("temp dir");
        let reports = directory.path().join("crucible").join("reports");

        ensure_reports_directory(&reports).expect("create reports");

        let mode = fs::metadata(&reports)
            .expect("reports metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        assert_eq!(mode & 0o700, 0o700);

        let first = next_output_path(&reports);
        let second = next_output_path(&reports);
        assert_ne!(first, second);
        assert_eq!(
            first.extension().and_then(|extension| extension.to_str()),
            Some("xml")
        );
        assert!(
            first
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("nmap-"))
        );
    }
}

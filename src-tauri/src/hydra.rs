use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Component, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::error::AppError;
use crate::storage::Store;

const MAX_TARGET_CHARS: usize = 253;
const MAX_PATH_CHARS: usize = 4096;
const MAX_TASKS: u8 = 16;
const DEFAULT_TASKS: u8 = 4;
const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = 3_600_000;
const DEFAULT_TIMEOUT_MS: u64 = 300_000;
const MAX_FINDINGS: usize = 500;
const MAX_OUTPUT_LINES: usize = 20_000;
const MAX_OUTPUT_LINE_CHARS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HydraService {
    pub id: &'static str,
    pub label: &'static str,
    pub default_port: u16,
}

pub static SERVICES: &[HydraService] = &[
    HydraService {
        id: "ssh",
        label: "SSH",
        default_port: 22,
    },
    HydraService {
        id: "ftp",
        label: "FTP",
        default_port: 21,
    },
    HydraService {
        id: "rdp",
        label: "RDP",
        default_port: 3389,
    },
    HydraService {
        id: "smb",
        label: "SMB",
        default_port: 445,
    },
    HydraService {
        id: "mysql",
        label: "MySQL",
        default_port: 3306,
    },
    HydraService {
        id: "postgres",
        label: "PostgreSQL",
        default_port: 5432,
    },
    HydraService {
        id: "telnet",
        label: "Telnet",
        default_port: 23,
    },
    HydraService {
        id: "smtp",
        label: "SMTP",
        default_port: 25,
    },
    HydraService {
        id: "pop3",
        label: "POP3",
        default_port: 110,
    },
    HydraService {
        id: "imap",
        label: "IMAP",
        default_port: 143,
    },
    HydraService {
        id: "vnc",
        label: "VNC",
        default_port: 5900,
    },
    HydraService {
        id: "http-get",
        label: "HTTP GET",
        default_port: 80,
    },
    HydraService {
        id: "https-get",
        label: "HTTPS GET",
        default_port: 443,
    },
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HydraRequest {
    pub target: String,
    pub service: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub userlist_id: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub wordlist_id: Option<String>,
    #[serde(default)]
    pub tasks: Option<u8>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HydraPlan {
    pub target: String,
    pub service: String,
    pub port: u16,
    pub tasks: u8,
    pub timeout_ms: u64,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HydraFinding {
    pub port: u16,
    pub service: String,
    pub host: String,
    pub login: String,
    pub password: String,
}

pub fn services() -> Vec<HydraService> {
    SERVICES.to_vec()
}

pub fn service(id: &str) -> Option<HydraService> {
    let normalized = id.trim().to_ascii_lowercase();
    SERVICES
        .iter()
        .copied()
        .find(|candidate| candidate.id == normalized)
}

pub(crate) fn normalize_host(value: &str, allow_ipv6: bool) -> Result<String, AppError> {
    if value.is_empty()
        || value.chars().count() > MAX_TARGET_CHARS
        || value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(AppError::invalid(
            "target must be one host or IP address without spaces",
        ));
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        return match address {
            IpAddr::V4(v4) => Ok(v4.to_string()),
            IpAddr::V6(v6) if allow_ipv6 => Ok(format!("[{v6}]")),
            IpAddr::V6(_) => Err(AppError::invalid(
                "target must be an IPv4 address or hostname",
            )),
        };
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
            "target must be a valid IPv4 address or hostname",
        ));
    }
    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(AppError::invalid(
                "target must be a valid IPv4 address or hostname",
            ));
        }
    }
    if value
        .chars()
        .all(|character| character.is_ascii_digit() || character == '.')
    {
        return Err(AppError::invalid(
            "target must be a valid IPv4 address or hostname",
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn validate_username(value: &str) -> Result<String, AppError> {
    if value.chars().any(char::is_control) {
        return Err(AppError::invalid(
            "username must not contain control characters",
        ));
    }
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 64
        || trimmed
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(AppError::invalid(
            "username must be 1 to 64 printable characters without whitespace",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_password(value: &str) -> Result<String, AppError> {
    let length = value.chars().count();
    if !(1..=128).contains(&length)
        || value
            .chars()
            .any(|character| character.is_control() || character == '\0')
    {
        return Err(AppError::invalid(
            "password must be 1 to 128 printable characters",
        ));
    }
    Ok(value.to_string())
}

fn validate_wordlist_path(value: &str) -> Result<PathBuf, AppError> {
    if value.is_empty()
        || value.chars().count() > MAX_PATH_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(AppError::invalid("wordlist path is invalid"));
    }
    let path = PathBuf::from(value);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AppError::invalid(
            "wordlist path must be absolute without parent-directory segments",
        ));
    }
    if !path.is_file() {
        return Err(AppError::invalid("wordlist file is unavailable"));
    }
    Ok(path)
}

pub fn plan_with_lookup(
    request: &HydraRequest,
    lookup: &dyn Fn(&str) -> Result<PathBuf, AppError>,
) -> Result<HydraPlan, AppError> {
    let host = normalize_host(&request.target, true)?;
    let selected = service(&request.service)
        .ok_or_else(|| AppError::invalid(format!("unknown Hydra service: {}", request.service)))?;
    let port = match request.port {
        Some(0) => return Err(AppError::invalid("port must be between 1 and 65535")),
        Some(port) => port,
        None => selected.default_port,
    };
    let tasks = request.tasks.unwrap_or(DEFAULT_TASKS);
    if tasks == 0 || tasks > MAX_TASKS {
        return Err(AppError::invalid(format!(
            "tasks must be between 1 and {MAX_TASKS}"
        )));
    }
    let timeout_ms = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(AppError::invalid(format!(
            "timeout must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS} ms"
        )));
    }
    let login_args = match (request.username.as_deref(), request.userlist_id.as_deref()) {
        (Some(username), None) => vec!["-l".to_string(), validate_username(username)?],
        (None, Some(id)) => {
            let path = lookup(id.trim())?;
            let path = validate_wordlist_path(
                path.to_str()
                    .ok_or_else(|| AppError::invalid("wordlist path is not valid UTF-8"))?,
            )?;
            vec!["-L".to_string(), path.to_string_lossy().into_owned()]
        }
        _ => {
            return Err(AppError::invalid(
                "provide exactly one username or username list",
            ));
        }
    };
    let password_args = match (request.password.as_deref(), request.wordlist_id.as_deref()) {
        (Some(password), None) => vec!["-p".to_string(), validate_password(password)?],
        (None, Some(id)) => {
            let path = lookup(id.trim())?;
            let path = validate_wordlist_path(
                path.to_str()
                    .ok_or_else(|| AppError::invalid("wordlist path is not valid UTF-8"))?,
            )?;
            vec!["-P".to_string(), path.to_string_lossy().into_owned()]
        }
        _ => {
            return Err(AppError::invalid(
                "provide exactly one password or password list",
            ));
        }
    };
    let mut args = vec![
        "-t".to_string(),
        tasks.to_string(),
        "-f".to_string(),
        "-I".to_string(),
    ];
    args.extend(login_args);
    args.extend(password_args);
    args.push(format!("{}://{host}:{port}", selected.id));
    Ok(HydraPlan {
        target: host,
        service: selected.id.to_string(),
        port,
        tasks,
        timeout_ms,
        args,
    })
}

fn parse_service_url(url: &str) -> Result<(String, u16), AppError> {
    let (service_id, rest) = url
        .split_once("://")
        .ok_or_else(|| AppError::invalid("Hydra target must use service://host:port"))?;
    if service(service_id).is_none() {
        return Err(AppError::invalid(format!(
            "unknown Hydra service: {service_id}"
        )));
    }
    let (host, port_text) = if let Some(stripped) = rest.strip_prefix('[') {
        let close = stripped
            .find(']')
            .ok_or_else(|| AppError::invalid("Hydra IPv6 target is malformed"))?;
        let host = &stripped[..close];
        let remainder = &stripped[close + 1..];
        let port_text = remainder
            .strip_prefix(':')
            .ok_or_else(|| AppError::invalid("Hydra target port is missing"))?;
        (host.to_string(), port_text)
    } else {
        let (host, port_text) = rest
            .rsplit_once(':')
            .ok_or_else(|| AppError::invalid("Hydra target port is missing"))?;
        (host.to_string(), port_text)
    };
    let normalized = normalize_host(&host, true)?;
    let port: u16 = port_text
        .parse()
        .map_err(|_| AppError::invalid("Hydra target port is invalid"))?;
    if port == 0 {
        return Err(AppError::invalid("Hydra target port is invalid"));
    }
    Ok((normalized, port))
}

pub fn validate_job_args(args: &[String]) -> Result<(), AppError> {
    let mut index = 0;
    let mut tasks = None;
    let mut stop = false;
    let mut ignore = false;
    let mut login = 0;
    let mut password = 0;
    let mut target = None;
    while index < args.len() {
        match args[index].as_str() {
            "-t" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-t requires a task count"))?;
                let parsed: u8 = value
                    .parse()
                    .map_err(|_| AppError::invalid("Hydra task count is invalid"))?;
                if parsed == 0 || parsed > MAX_TASKS {
                    return Err(AppError::invalid("Hydra task count is invalid"));
                }
                tasks = Some(parsed);
                index += 2;
            }
            "-f" => {
                stop = true;
                index += 1;
            }
            "-I" => {
                ignore = true;
                index += 1;
            }
            "-l" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-l requires a username"))?;
                validate_username(value)?;
                login += 1;
                index += 2;
            }
            "-L" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-L requires a username list"))?;
                validate_wordlist_path(value)?;
                login += 1;
                index += 2;
            }
            "-p" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-p requires a password"))?;
                validate_password(value)?;
                password += 1;
                index += 2;
            }
            "-P" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| AppError::invalid("-P requires a password list"))?;
                validate_wordlist_path(value)?;
                password += 1;
                index += 2;
            }
            other if index + 1 == args.len() && target.is_none() => {
                parse_service_url(other)?;
                target = Some(other.to_string());
                index += 1;
            }
            other => {
                return Err(AppError::invalid(format!(
                    "unsupported Hydra argument: {other}"
                )));
            }
        }
    }
    if !stop || !ignore || tasks.is_none() || login != 1 || password != 1 || target.is_none() {
        return Err(AppError::invalid(
            "Hydra jobs must use the Crucible plan flags",
        ));
    }
    Ok(())
}

#[tauri::command]
pub fn hydra_services() -> Vec<HydraService> {
    services()
}

#[tauri::command]
pub fn hydra_plan(store: State<'_, Store>, request: HydraRequest) -> Result<HydraPlan, AppError> {
    let store = store.inner();
    plan_with_lookup(&request, &|id| {
        if id.is_empty()
            || id.chars().count() > 128
            || !id.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
        {
            return Err(AppError::invalid("wordlist id is invalid"));
        }
        let record = store
            .get_wordlist(id)?
            .ok_or_else(|| AppError::invalid(format!("unknown wordlist: {id}")))?;
        Ok(PathBuf::from(record.path))
    })
}

pub fn parse_output(text: &str) -> Vec<HydraFinding> {
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for line in text.lines().take(MAX_OUTPUT_LINES) {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        if line.chars().count() > MAX_OUTPUT_LINE_CHARS {
            continue;
        }
        let Some(finding) = parse_line(line) else {
            continue;
        };
        let key = (
            finding.port,
            finding.service.clone(),
            finding.host.clone(),
            finding.login.clone(),
            finding.password.clone(),
        );
        if seen.insert(key) {
            findings.push(finding);
        }
    }
    findings
}

fn parse_line(line: &str) -> Option<HydraFinding> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let close_port = trimmed.find(']')?;
    let port: u16 = trimmed[1..close_port].parse().ok()?;
    if port == 0 {
        return None;
    }
    let after_port = trimmed[close_port + 1..].strip_prefix('[')?;
    let close_service = after_port.find(']')?;
    let service_id = &after_port[..close_service];
    service(service_id)?;
    let remainder = &after_port[close_service + 1..];
    let after_service = remainder.strip_prefix(" host: ")?;
    let (host, after_host) = after_service.split_once("   login: ")?;
    let (login, password) = after_host.split_once("   password: ")?;
    let host = host.trim();
    let login = login.trim();
    let password = password.trim();
    if host.is_empty()
        || login.is_empty()
        || login.chars().count() > 128
        || login.chars().any(char::is_control)
        || password.len() > 512
        || password.chars().any(char::is_control)
    {
        return None;
    }
    normalize_host(host, true).ok()?;
    Some(HydraFinding {
        port,
        service: service_id.to_ascii_lowercase(),
        host: host.to_string(),
        login: login.to_string(),
        password: password.to_string(),
    })
}

#[tauri::command]
pub fn hydra_parse_output(text: String) -> Vec<HydraFinding> {
    parse_output(&text)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::tempdir;

    use super::*;
    use crate::runner::{JobEvent, JobEventKind, JobEventSink, JobRunner, cancel_control};

    #[derive(Default)]
    struct RecordingSink {
        events: Mutex<Vec<JobEvent>>,
    }

    impl RecordingSink {
        fn events(&self) -> Vec<JobEvent> {
            self.events
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        }
    }

    impl JobEventSink for RecordingSink {
        fn emit(&self, event: JobEvent) {
            self.events
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(event);
        }
    }

    fn request() -> HydraRequest {
        HydraRequest {
            target: "127.0.0.1".to_string(),
            service: "ssh".to_string(),
            port: None,
            username: Some("admin".to_string()),
            userlist_id: None,
            password: Some("labpass".to_string()),
            wordlist_id: None,
            tasks: None,
            timeout_ms: None,
        }
    }

    #[tokio::test]
    async fn fake_hydra_run_emits_parseable_findings() {
        let python = which::which("python3").expect("python3");
        let script =
            "print('[22][ssh] host: 127.0.0.1   login: admin   password: labpass', flush=True)";
        let runner = JobRunner::default();
        let sink = Arc::new(RecordingSink::default());
        let spec = crate::runner::JobSpec {
            tool: "hydra".to_string(),
            args: vec!["-c".to_string(), script.to_string()],
            cwd: None,
            timeout_ms: 10_000,
        };
        runner
            .spawn("hydra-fake-run", &python, &spec, sink.clone())
            .expect("spawn fake hydra");
        let control = runner.control("hydra-fake-run").expect("job control");
        let mut finished = control.finished.subscribe();
        if !*finished.borrow() {
            tokio::time::timeout(Duration::from_secs(10), finished.changed())
                .await
                .expect("fake hydra finished")
                .expect("finished signal");
        }
        let stdout: Vec<String> = sink
            .events()
            .into_iter()
            .filter(|event| event.event == JobEventKind::Stdout)
            .filter_map(|event| event.stdout)
            .collect();
        let findings = parse_output(&stdout.join("\n"));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].login, "admin");
        assert_eq!(findings[0].password, "labpass");
        assert_eq!(findings[0].service, "ssh");
        assert_eq!(findings[0].port, 22);
    }

    #[tokio::test]
    async fn fake_hydra_cancel_stops_the_process() {
        let python = which::which("python3").expect("python3");
        let runner = JobRunner::default();
        let sink = Arc::new(RecordingSink::default());
        let spec = crate::runner::JobSpec {
            tool: "hydra".to_string(),
            args: vec!["-c".to_string(), "import time; time.sleep(30)".to_string()],
            cwd: None,
            timeout_ms: 30_000,
        };
        runner
            .spawn("hydra-fake-cancel", &python, &spec, sink)
            .expect("spawn fake hydra");
        let control = runner.control("hydra-fake-cancel").expect("job control");
        cancel_control(&control).await.expect("cancel fake hydra");
        assert!(runner.control("hydra-fake-cancel").is_none());
    }

    #[test]
    fn plan_validates_single_credentials_and_service_url() {
        let plan =
            plan_with_lookup(&request(), &|_| Err(AppError::invalid("unexpected"))).expect("plan");
        assert_eq!(plan.port, 22);
        assert_eq!(plan.tasks, 4);
        assert_eq!(
            plan.args,
            vec![
                "-t",
                "4",
                "-f",
                "-I",
                "-l",
                "admin",
                "-p",
                "labpass",
                "ssh://127.0.0.1:22"
            ]
        );
        validate_job_args(&plan.args).expect("planned args pass validation");

        let mut v6 = request();
        v6.target = "::1".to_string();
        let v6_plan =
            plan_with_lookup(&v6, &|_| Err(AppError::invalid("unexpected"))).expect("v6 plan");
        assert_eq!(
            v6_plan.args.last().map(String::as_str),
            Some("ssh://[::1]:22")
        );
        validate_job_args(&v6_plan.args).expect("v6 planned args pass validation");

        let directory = tempdir().expect("temp dir");
        let list = directory.path().join("users.txt");
        fs::write(&list, "admin\n").expect("write list");
        fs::set_permissions(&list, fs::Permissions::from_mode(0o600)).expect("mode");
        let mut listed = request();
        listed.username = None;
        listed.userlist_id = Some("users".to_string());
        listed.password = None;
        listed.wordlist_id = Some("passwords".to_string());
        listed.service = "https-get".to_string();
        listed.port = Some(8443);
        listed.tasks = Some(8);
        let plan = plan_with_lookup(&listed, &|id| {
            assert!(id == "users" || id == "passwords");
            Ok(list.clone())
        })
        .expect("listed plan");
        assert_eq!(plan.port, 8443);
        assert_eq!(
            plan.args.last().map(String::as_str),
            Some("https-get://127.0.0.1:8443")
        );
        assert!(plan.args.iter().any(|argument| argument == "-L"));
        assert!(plan.args.iter().any(|argument| argument == "-P"));
        validate_job_args(&plan.args).expect("listed plan validates");
    }

    #[test]
    fn plan_rejects_bad_credentials_targets_services_and_tasks() {
        let rejected = [
            HydraRequest {
                target: "127.0.0.1;reboot".to_string(),
                ..request()
            },
            HydraRequest {
                target: "999.1.1.1".to_string(),
                ..request()
            },
            HydraRequest {
                service: "http-post-form".to_string(),
                ..request()
            },
            HydraRequest {
                username: None,
                ..request()
            },
            HydraRequest {
                username: Some("admin".to_string()),
                userlist_id: Some("list".to_string()),
                ..request()
            },
            HydraRequest {
                password: None,
                ..request()
            },
            HydraRequest {
                password: Some(String::new()),
                ..request()
            },
            HydraRequest {
                tasks: Some(0),
                ..request()
            },
            HydraRequest {
                tasks: Some(17),
                ..request()
            },
            HydraRequest {
                port: Some(0),
                ..request()
            },
        ];
        for candidate in rejected {
            assert!(
                plan_with_lookup(&candidate, &|_| Ok(PathBuf::from("/tmp/none"))).is_err(),
                "accepted {candidate:?}"
            );
        }
    }

    #[test]
    fn validate_job_args_rejects_arbitrary_hydra_flags() {
        for args in [
            vec![
                "-t",
                "4",
                "-f",
                "-I",
                "-l",
                "admin",
                "-p",
                "x",
                "ssh://127.0.0.1:22",
                "-V",
            ],
            vec!["-t", "4", "-l", "admin", "-p", "x", "ssh://127.0.0.1:22"],
            vec![
                "-t",
                "0",
                "-f",
                "-I",
                "-l",
                "admin",
                "-p",
                "x",
                "ssh://127.0.0.1:22",
            ],
            vec![
                "-t",
                "4",
                "-f",
                "-I",
                "-l",
                "admin",
                "-p",
                "x",
                "ftp://127.0.0.1",
            ],
            vec![
                "-t",
                "4",
                "-f",
                "-I",
                "-l",
                "admin",
                "-P",
                "relative.txt",
                "ssh://127.0.0.1:22",
            ],
        ] {
            let owned: Vec<String> = args.into_iter().map(str::to_string).collect();
            assert!(validate_job_args(&owned).is_err(), "accepted {owned:?}");
        }
    }

    #[test]
    fn parser_reads_hydra_found_lines_and_ignores_noise() {
        let output = "Hydra v9.5 (c) 2023 by van Hauser/THC\n\
            [DATA] max 4 tasks per 1 server, overall 4 tasks\n\
            [22][ssh] host: 127.0.0.1   login: admin   password: labpass\n\
            [22][ssh] host: 127.0.0.1   login: admin   password: labpass\n\
            [443][https-get] host: example.lab   login: bobby   password: two words\n\
            [STATUS] 4 of 4 tasks completed\n";
        let findings = parse_output(output);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].host, "127.0.0.1");
        assert_eq!(findings[1].port, 443);
        assert_eq!(findings[1].service, "https-get");
        assert_eq!(findings[1].password, "two words");
    }
}

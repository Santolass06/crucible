use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_ARGS: usize = 256;
pub const MAX_ARG_BYTES: usize = 4096;
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

pub const ALLOWED_TOOLS: &[&str] = &[
    "/usr/bin/nmap",
    "/usr/bin/aircrack-ng",
    "/usr/bin/airodump-ng",
    "/usr/bin/aireplay-ng",
    "/usr/bin/iw",
    "/usr/bin/bettercap",
    "/usr/bin/hydra",
    "/usr/bin/hashcat",
    "/usr/bin/msfconsole",
    "/usr/bin/nuclei",
    "/usr/bin/searchsploit",
    "/usr/bin/reaver",
    "/usr/bin/macchanger",
    "/usr/bin/cameradar",
    "/usr/local/bin/nuclei",
    "/usr/local/bin/cameradar",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    verb: Verb,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Verb {
    SelfCheck,
    Run,
}

#[derive(Debug, Serialize)]
pub struct HelperResponse {
    pub ok: bool,
    pub verb: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub euid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl HelperResponse {
    fn error(verb: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            verb: verb.to_string(),
            version: None,
            euid: None,
            allowed_tools: None,
            exit: None,
            stdout: None,
            stderr: None,
            error: Some(message.into()),
        }
    }

    fn self_check() -> Self {
        Self {
            ok: true,
            verb: "self-check".to_string(),
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            euid: Some(nix::unistd::geteuid().as_raw()),
            allowed_tools: Some(
                ALLOWED_TOOLS
                    .iter()
                    .map(|tool| (*tool).to_string())
                    .collect(),
            ),
            exit: None,
            stdout: None,
            stderr: None,
            error: None,
        }
    }

    fn executed(exit: i32, stdout: String, stderr: String) -> Self {
        Self {
            ok: true,
            verb: "run".to_string(),
            version: None,
            euid: None,
            allowed_tools: None,
            exit: Some(exit),
            stdout: Some(stdout),
            stderr: Some(stderr),
            error: None,
        }
    }
}

pub fn handle_request(input: &str) -> HelperResponse {
    if input.len() > MAX_REQUEST_BYTES {
        return HelperResponse::error(
            "unknown",
            format!("request exceeds {MAX_REQUEST_BYTES} bytes"),
        );
    }
    let request: Request = match serde_json::from_str(input) {
        Ok(request) => request,
        Err(error) => {
            return HelperResponse::error("unknown", format!("invalid request: {error}"));
        }
    };
    match request.verb {
        Verb::SelfCheck => {
            if request.tool.is_some()
                || request
                    .args
                    .as_ref()
                    .is_some_and(|arguments| !arguments.is_empty())
            {
                HelperResponse::error("self-check", "self-check does not accept tool or args")
            } else {
                HelperResponse::self_check()
            }
        }
        Verb::Run => run_request(&request),
    }
}

fn run_request(request: &Request) -> HelperResponse {
    let Some(tool) = request.tool.as_deref() else {
        return HelperResponse::error("run", "run requires a tool path");
    };
    let Some(args) = request.args.as_deref() else {
        return HelperResponse::error("run", "run requires an args array");
    };
    if let Err(error) = check_allowlisted(tool) {
        return HelperResponse::error("run", error);
    }
    if let Err(error) = validate_args(args) {
        return HelperResponse::error("run", error);
    }
    let path = match resolve_tool(tool) {
        Ok(path) => path,
        Err(error) => return HelperResponse::error("run", error),
    };
    execute(&path, args)
}

fn check_allowlisted(tool: &str) -> Result<(), String> {
    if !Path::new(tool).is_absolute() {
        return Err("tool path must be absolute".to_string());
    }
    if !ALLOWED_TOOLS.contains(&tool) {
        return Err("tool path is not in the allowlist".to_string());
    }
    Ok(())
}

fn validate_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_ARGS {
        return Err(format!("argument count exceeds {MAX_ARGS}"));
    }
    let mut total = 0usize;
    for argument in args {
        if argument.contains('\0') {
            return Err("arguments must not contain NUL bytes".to_string());
        }
        if argument.len() > MAX_ARG_BYTES {
            return Err(format!("argument exceeds {MAX_ARG_BYTES} bytes"));
        }
        total = total.saturating_add(argument.len());
    }
    if total > MAX_REQUEST_BYTES {
        return Err("arguments exceed the request size limit".to_string());
    }
    Ok(())
}

fn resolve_tool(tool: &str) -> Result<PathBuf, String> {
    let canonical =
        std::fs::canonicalize(tool).map_err(|_| format!("tool is not available at {tool}"))?;
    if !canonical.is_file() {
        return Err(format!("tool is not a file: {tool}"));
    }
    Ok(canonical)
}

fn execute(path: &Path, args: &[String]) -> HelperResponse {
    let output = Command::new(path).args(args).stdin(Stdio::null()).output();
    match output {
        Ok(output) => {
            use std::os::unix::process::ExitStatusExt;
            let exit = output
                .status
                .code()
                .unwrap_or_else(|| output.status.signal().map_or(1, |signal| 128 + signal));
            HelperResponse::executed(
                exit,
                limited_output(&output.stdout),
                limited_output(&output.stderr),
            )
        }
        Err(error) => HelperResponse::error(
            "run",
            format!("failed to execute {}: {error}", path.display()),
        ),
    }
}

fn limited_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() > MAX_OUTPUT_BYTES {
        text.chars().take(MAX_OUTPUT_BYTES).collect()
    } else {
        text.into_owned()
    }
}

pub fn run_stdio() -> i32 {
    let mut input = String::new();
    let stdin = std::io::stdin();
    let mut limited = stdin
        .lock()
        .take(u64::try_from(MAX_REQUEST_BYTES + 1).unwrap_or(u64::MAX));
    if let Err(error) = limited.read_to_string(&mut input) {
        print_response(&HelperResponse::error(
            "unknown",
            format!("failed to read request: {error}"),
        ));
        return 2;
    }
    if input.len() > MAX_REQUEST_BYTES {
        print_response(&HelperResponse::error(
            "unknown",
            format!("request exceeds {MAX_REQUEST_BYTES} bytes"),
        ));
        return 2;
    }
    let response = handle_request(&input);
    let ok = response.ok;
    print_response(&response);
    if ok { 0 } else { 2 }
}

fn print_response(response: &HelperResponse) {
    let line = serde_json::to_string(response).unwrap_or_else(|error| {
        format!(
            "{{\"ok\":false,\"verb\":\"unknown\",\"error\":\"failed to serialize response: {error}\"}}"
        )
    });
    let _ = writeln!(std::io::stdout(), "{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(verb: &str, tool: Option<&str>, args: Option<&[&str]>) -> String {
        let mut value = serde_json::json!({ "verb": verb });
        if let Some(tool) = tool {
            value["tool"] = serde_json::Value::String(tool.to_string());
        }
        if let Some(args) = args {
            value["args"] = serde_json::Value::Array(
                args.iter()
                    .map(|argument| serde_json::Value::String((*argument).to_string()))
                    .collect(),
            );
        }
        value.to_string()
    }

    #[test]
    fn self_check_reports_the_allowlist() {
        let response = handle_request(&request("self-check", None, None));
        assert!(response.ok);
        assert_eq!(response.verb, "self-check");
        assert!(response.version.is_some());
        assert!(
            response
                .allowed_tools
                .as_ref()
                .is_some_and(|tools| tools.iter().any(|tool| tool == "/usr/bin/nmap"))
        );
    }

    #[test]
    fn allowed_tools_are_absolute_paths_in_trusted_locations() {
        for tool in ALLOWED_TOOLS {
            let path = Path::new(tool);
            assert!(path.is_absolute(), "relative allowlist entry: {tool}");
            assert!(
                tool.starts_with("/usr/bin/") || tool.starts_with("/usr/local/bin/"),
                "untrusted allowlist entry: {tool}"
            );
        }
    }

    #[test]
    fn helper_rejects_tool_paths_outside_the_allowlist() {
        for tool in [
            "/tmp/evil",
            "/usr/bin/../bin/nmap",
            "/bin/sh",
            "/usr/local/bin/unknown",
        ] {
            let response = handle_request(&request("run", Some(tool), Some(&[])));
            assert!(!response.ok, "accepted {tool}");
            assert!(
                response
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("allowlist")),
                "missing allowlist error for {tool}: {:?}",
                response.error
            );
        }
        let response = handle_request(&request("run", Some("nmap"), Some(&[])));
        assert!(!response.ok);
        assert!(
            response
                .error
                .as_deref()
                .is_some_and(|error| error.contains("absolute"))
        );
    }

    #[test]
    fn helper_rejects_nul_bytes_and_oversized_arguments() {
        let response = handle_request(&request("run", Some("/usr/bin/nmap"), Some(&["-sT\0"])));
        assert!(!response.ok);
        assert!(
            response
                .error
                .as_deref()
                .is_some_and(|error| error.contains("NUL"))
        );

        let oversized = "a".repeat(MAX_ARG_BYTES + 1);
        let response = handle_request(&request("run", Some("/usr/bin/nmap"), Some(&[&oversized])));
        assert!(!response.ok);
        assert!(
            response
                .error
                .as_deref()
                .is_some_and(|error| error.contains("exceeds"))
        );
    }

    #[test]
    fn helper_rejects_unknown_fields_verbs_and_self_check_arguments() {
        let unknown_field = handle_request(r#"{"verb":"self-check","extra":true}"#);
        assert!(!unknown_field.ok);

        let unknown_verb = handle_request(r#"{"verb":"netns.start"}"#);
        assert!(!unknown_verb.ok);

        let self_check_with_tool =
            handle_request(r#"{"verb":"self-check","tool":"/usr/bin/nmap"}"#);
        assert!(!self_check_with_tool.ok);
    }

    #[test]
    fn helper_rejects_oversized_requests() {
        let oversized = format!(
            r#"{{"verb":"self-check","args":["{}"]}}"#,
            "a".repeat(MAX_REQUEST_BYTES)
        );
        let response = handle_request(&oversized);
        assert!(!response.ok);
        assert!(
            response
                .error
                .as_deref()
                .is_some_and(|error| error.contains("exceeds"))
        );
    }
}

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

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
    pub error: Option<String>,
}

impl HelperResponse {
    fn error(verb: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            verb: verb.to_string(),
            version: None,
            euid: None,
            error: Some(message.into()),
        }
    }

    fn self_check() -> Self {
        Self {
            ok: true,
            verb: "self-check".to_string(),
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            euid: Some(nix::unistd::geteuid().as_raw()),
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

    fn request(verb: &str) -> String {
        serde_json::json!({ "verb": verb }).to_string()
    }

    #[test]
    fn self_check_reports_the_helper_identity() {
        let response = handle_request(&request("self-check"));
        assert!(response.ok);
        assert_eq!(response.verb, "self-check");
        assert!(response.version.is_some());
        assert_eq!(response.euid, Some(nix::unistd::geteuid().as_raw()));
    }

    #[test]
    fn helper_rejects_generic_execution_verbs() {
        for payload in [
            r#"{"verb":"run","tool":"/usr/bin/nmap","args":[]}"#,
            r#"{"verb":"netns.start"}"#,
            r#"{"verb":"self-check","tool":"/usr/bin/nmap"}"#,
            r#"{"verb":"self-check","args":["--help"]}"#,
        ] {
            let response = handle_request(payload);
            assert!(!response.ok, "accepted {payload}");
            assert!(response.error.is_some());
        }
    }

    #[test]
    fn helper_rejects_unknown_fields_and_oversized_requests() {
        let unknown_field = handle_request(r#"{"verb":"self-check","extra":true}"#);
        assert!(!unknown_field.ok);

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

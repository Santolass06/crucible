use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::wifi::ops;
use crate::wifi::policy::AdapterIdentity;

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "verb", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    #[serde(rename = "self-check")]
    SelfCheck,
    #[serde(rename = "netns.start")]
    NetnsStart {
        adapter: AdapterIdentity,
        shared: bool,
        shared_ack: bool,
    },
    #[serde(rename = "netns.monitor")]
    NetnsMonitor { channel: u32 },
    #[serde(rename = "netns.scan")]
    NetnsScan,
    #[serde(rename = "netns.probe")]
    NetnsProbe,
    #[serde(rename = "netns.capture")]
    NetnsCapture {
        prefix: String,
        #[serde(default)]
        bssid: Option<String>,
        duration_ms: u64,
    },
    #[serde(rename = "netns.deauth")]
    NetnsDeauth {
        bssid: String,
        #[serde(default)]
        client: Option<String>,
        count: u32,
        #[serde(default)]
        broadcast: bool,
        channel: u32,
    },
    #[serde(rename = "netns.wps")]
    NetnsWps {
        bssid: String,
        channel: u32,
        duration_ms: u64,
    },
    #[serde(rename = "netns.mac")]
    NetnsMac { mac: String },
    #[serde(rename = "netns.stop")]
    NetnsStop,
    #[serde(rename = "netns.recover")]
    NetnsRecover,
    #[serde(rename = "netns.state")]
    NetnsState,
}

impl Request {
    pub fn verb_name(&self) -> &'static str {
        match self {
            Request::SelfCheck => "self-check",
            Request::NetnsStart { .. } => "netns.start",
            Request::NetnsMonitor { .. } => "netns.monitor",
            Request::NetnsScan => "netns.scan",
            Request::NetnsProbe => "netns.probe",
            Request::NetnsCapture { .. } => "netns.capture",
            Request::NetnsDeauth { .. } => "netns.deauth",
            Request::NetnsWps { .. } => "netns.wps",
            Request::NetnsMac { .. } => "netns.mac",
            Request::NetnsStop => "netns.stop",
            Request::NetnsRecover => "netns.recover",
            Request::NetnsState => "netns.state",
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperResponse {
    pub ok: bool,
    pub verb: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub euid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timed_out: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl HelperResponse {
    pub fn error(verb: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            verb: verb.to_string(),
            version: None,
            euid: None,
            error: Some(message.into()),
            stdout: None,
            stderr: None,
            exit_code: None,
            timed_out: None,
            data: None,
        }
    }

    pub fn success(verb: &str, data: serde_json::Value) -> Self {
        Self {
            ok: true,
            verb: verb.to_string(),
            version: None,
            euid: None,
            error: None,
            stdout: None,
            stderr: None,
            exit_code: None,
            timed_out: None,
            data: (!data.is_null()).then_some(data),
        }
    }

    fn self_check() -> Self {
        Self {
            ok: true,
            verb: "self-check".to_string(),
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            euid: Some(nix::unistd::geteuid().as_raw()),
            error: None,
            stdout: None,
            stderr: None,
            exit_code: None,
            timed_out: None,
            data: None,
        }
    }
}

fn allowed_fields(verb: &str) -> Option<&'static [&'static str]> {
    match verb {
        "self-check" => Some(&["verb"]),
        "netns.start" => Some(&["verb", "adapter", "shared", "shared_ack"]),
        "netns.monitor" => Some(&["verb", "channel"]),
        "netns.scan" | "netns.probe" | "netns.stop" | "netns.recover" | "netns.state" => {
            Some(&["verb"])
        }
        "netns.capture" => Some(&["verb", "prefix", "bssid", "duration_ms"]),
        "netns.deauth" => Some(&["verb", "bssid", "client", "count", "broadcast", "channel"]),
        "netns.wps" => Some(&["verb", "bssid", "channel", "duration_ms"]),
        "netns.mac" => Some(&["verb", "mac"]),
        _ => None,
    }
}

pub fn handle_request(input: &str) -> HelperResponse {
    if input.len() > MAX_REQUEST_BYTES {
        return HelperResponse::error(
            "unknown",
            format!("request exceeds {MAX_REQUEST_BYTES} bytes"),
        );
    }
    let value: serde_json::Value = match serde_json::from_str(input) {
        Ok(value) => value,
        Err(error) => {
            return HelperResponse::error("unknown", format!("invalid request: {error}"));
        }
    };
    if let Some(object) = value.as_object()
        && let Some(verb) = object.get("verb").and_then(|value| value.as_str())
        && let Some(allowed) = allowed_fields(verb)
        && let Some(unknown) = object.keys().find(|key| !allowed.contains(&key.as_str()))
    {
        return HelperResponse::error("unknown", format!("unknown field: {unknown}"));
    }
    let request: Request = match serde_json::from_value(value) {
        Ok(request) => request,
        Err(error) => {
            return HelperResponse::error("unknown", format!("invalid request: {error}"));
        }
    };
    match request {
        Request::SelfCheck => HelperResponse::self_check(),
        _ => ops::execute(&request, &ops::RealHost, Path::new(ops::RUN_DIR)),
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

    #[test]
    fn helper_parses_typed_netns_requests() {
        let payload = serde_json::json!({
            "verb": "netns.monitor",
            "channel": 6
        })
        .to_string();
        let request: Request = serde_json::from_str(&payload).expect("parse monitor");
        assert_eq!(request.verb_name(), "netns.monitor");
        let unknown = serde_json::from_str::<Request>(
            r#"{"verb":"netns.monitor","channel":6,"interface":"wlo1"}"#,
        );
        assert!(unknown.is_err());
        let start = serde_json::json!({
            "verb": "netns.start",
            "adapter": {"mac":"00:c0:ca:00:00:01","phy":"phy0","usbPath":"usb2/2-1/2-1:1.0"},
            "shared": false,
            "shared_ack": false
        })
        .to_string();
        assert!(serde_json::from_str::<Request>(&start).is_ok());
    }
}

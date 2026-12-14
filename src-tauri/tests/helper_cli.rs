use std::io::Write;
use std::process::{Command, Stdio};

fn run_helper(payload: &str) -> (bool, serde_json::Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crucible-helper"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn crucible-helper");
    {
        let mut stdin = child.stdin.take().expect("helper stdin");
        stdin
            .write_all(payload.as_bytes())
            .expect("write helper request");
    }
    let output = child.wait_with_output().expect("helper output");
    let response: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("helper prints one JSON response");
    (output.status.success(), response)
}

#[test]
fn self_check_round_trips_json_through_stdin() {
    let (success, response) = run_helper(r#"{"verb":"self-check"}"#);
    assert!(success);
    assert_eq!(response["ok"], true);
    assert_eq!(response["verb"], "self-check");
    assert!(response["version"].is_string());
    assert!(response["euid"].is_number());
}

#[test]
fn cli_rejects_generic_execution_and_unknown_verbs() {
    for payload in [
        r#"{"verb":"run","tool":"/usr/bin/nmap","args":[]}"#,
        r#"{"verb":"netns.start"}"#,
        r#"{"verb":"self-check","args":["--help"]}"#,
    ] {
        let (success, response) = run_helper(payload);
        assert!(!success, "helper accepted {payload}");
        assert_eq!(response["ok"], false);
        assert!(response["error"].is_string(), "missing error for {payload}");
    }
}

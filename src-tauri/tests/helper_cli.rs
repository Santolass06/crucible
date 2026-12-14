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
    assert!(
        response["allowed_tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|tool| tool == "/usr/bin/nmap"))
    );
}

#[test]
fn cli_rejects_allowlist_escapes_and_unknown_verbs() {
    for (payload, expected) in [
        (
            r#"{"verb":"run","tool":"/tmp/evil","args":[]}"#,
            "allowlist",
        ),
        (
            r#"{"verb":"run","tool":"/usr/bin/../bin/nmap","args":[]}"#,
            "allowlist",
        ),
        (r#"{"verb":"netns.start"}"#, "invalid request"),
    ] {
        let (success, response) = run_helper(payload);
        assert!(!success, "helper accepted {payload}");
        assert_eq!(response["ok"], false);
        assert!(
            response["error"]
                .as_str()
                .is_some_and(|error| error.contains(expected)),
            "unexpected error for {payload}: {}",
            response["error"]
        );
    }
}

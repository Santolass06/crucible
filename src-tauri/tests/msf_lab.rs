use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use crucible_lib::msf_lab::{
    MsfLabState, list_lab_sessions, replay_lab_session, reset_lab_session, save_lab_transcript,
    start_lab_session, validate_lab_host, validate_lab_target,
};
use crucible_lib::storage::Store;
use tempfile::tempdir;

fn http_request(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect lab target");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
}

#[test]
fn lab_target_guard_refuses_public_ip_and_host_interfaces() {
    assert_eq!(
        validate_lab_host("127.0.0.1").expect("loopback"),
        "127.0.0.1"
    );
    for host in [
        "8.8.8.8",
        "192.168.1.1",
        "10.0.0.5",
        "172.16.0.1",
        "wlo1",
        "eth0",
        "localhost",
        "::1",
        "127.0.0.2",
        "127.0.0.1;id",
        "-127.0.0.1",
        "",
        " 127.0.0.1",
        "127.0.0.1 ",
        "127.0.0.1\n",
    ] {
        assert!(validate_lab_host(host).is_err(), "accepted {host:?}");
    }
    let port = 40123;
    assert_eq!(
        validate_lab_target("127.0.0.1", Some(port), "127.0.0.1", port).expect("managed target"),
        ("127.0.0.1".to_string(), port)
    );
    assert_eq!(
        validate_lab_target("127.0.0.1", None, "127.0.0.1", port).expect("default port"),
        ("127.0.0.1".to_string(), port)
    );
    assert!(validate_lab_target("127.0.0.1", Some(port + 1), "127.0.0.1", port).is_err());
    assert!(validate_lab_target("127.0.0.1", Some(0), "127.0.0.1", port).is_err());
    assert!(validate_lab_target("8.8.8.8", Some(port), "127.0.0.1", port).is_err());
    assert!(validate_lab_target("wlo1", Some(port), "127.0.0.1", port).is_err());
    assert!(validate_lab_target("127.0.0.1", Some(port), "8.8.8.8", port).is_err());
}

#[test]
fn lab_target_serves_http_writes_state_and_reset_clears_state_only() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let lab = MsfLabState::new();
    let state_path = store.msf_lab_dir().join("target-state.log");
    let (host, port) = lab.ensure(&state_path).expect("start target");
    assert_eq!(host, "127.0.0.1");
    assert!(port > 0);
    assert!(!state_path.exists());

    let first = http_request(port, "/");
    assert!(first.contains("HTTP/1.1 200 OK"));
    assert!(first.contains("Server: CrucibleLab/1.0"));
    assert!(first.contains("Crucible disposable lab target"));
    assert!(first.contains("requests: 1"));
    assert!(state_path.exists());
    let mode = fs::metadata(&state_path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let content = fs::read_to_string(&state_path).expect("state");
    assert!(content.contains("requests=1"));
    assert!(content.contains("GET /"));

    let second = http_request(port, "/anything");
    assert!(second.contains("requests: 2"));
    let content = fs::read_to_string(&state_path).expect("state");
    assert!(content.contains("GET /anything"));

    lab.reset(&state_path).expect("reset target state");
    assert!(!state_path.exists());
    let third = http_request(port, "/after-reset");
    assert!(third.contains("requests: 1"));
    let content = fs::read_to_string(&state_path).expect("state");
    assert!(!content.contains("/anything"));
    assert!(content.contains("/after-reset"));

    let again = lab.ensure(&state_path).expect("reuse target");
    assert_eq!(again, (host, port));
}

#[test]
fn lab_session_start_refuses_public_targets_before_storing_anything() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let lab = MsfLabState::new();
    for (host, port) in [
        (Some("8.8.8.8"), None),
        (Some("192.168.1.10"), None),
        (Some("wlo1"), None),
        (Some("127.0.0.1"), Some(1)),
    ] {
        assert!(
            start_lab_session(&store, &lab, "http-version-scan", None, host, port).is_err(),
            "accepted {host:?} {port:?}"
        );
    }
    assert!(
        list_lab_sessions(&store, None, 50)
            .expect("sessions")
            .is_empty()
    );
    assert!(start_lab_session(&store, &lab, "missing-exercise", None, None, None).is_err());
    assert!(
        list_lab_sessions(&store, None, 50)
            .expect("sessions")
            .is_empty()
    );
}

#[test]
fn lab_reset_keeps_transcript_and_code_and_replay_gets_new_run_id() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let lab = MsfLabState::new();
    let created = start_lab_session(&store, &lab, "http-version-scan", None, None, None)
        .expect("start lab session");
    assert_eq!(created.status, "active");
    assert_eq!(created.target_host, "127.0.0.1");
    assert!(created.target_port > 0);
    assert!(created.transcript.is_empty());
    assert!(created.code.len() >= 3);
    assert!(
        created
            .code
            .iter()
            .any(|step| step.commands.iter().any(|command| command == "run"))
    );
    assert!(created.run_id.starts_with("msf-run-"));
    assert!(created.id.starts_with("msf-lab-"));

    let target_page = http_request(created.target_port, "/exercise");
    assert!(target_page.contains("requests: 1"));
    let state_path = store.msf_lab_dir().join("target-state.log");
    assert!(state_path.exists());

    let saved = save_lab_transcript(
        &store,
        &created.id,
        "msf6 > use auxiliary/scanner/http/http_version\nmsf6 auxiliary(scanner/http/http_version) > run\n",
    )
    .expect("save transcript");
    assert!(
        saved
            .transcript
            .contains("use auxiliary/scanner/http/http_version")
    );
    assert_eq!(saved.code, created.code);

    let reset = reset_lab_session(&store, &lab, &created.id).expect("reset");
    assert_eq!(reset.status, "reset");
    assert!(reset.reset_at.is_some());
    assert_eq!(reset.transcript, saved.transcript);
    assert_eq!(reset.code, created.code);
    assert!(!state_path.exists());
    let after_reset = http_request(created.target_port, "/after-reset");
    assert!(after_reset.contains("requests: 1"));

    let replay = replay_lab_session(&store, &lab, &created.id).expect("replay");
    assert_ne!(replay.id, created.id);
    assert_ne!(replay.run_id, created.run_id);
    assert_eq!(replay.exercise_id, created.exercise_id);
    assert_eq!(replay.status, "active");
    assert!(replay.transcript.is_empty());
    assert_eq!(replay.code, created.code);
    assert_eq!(replay.target_host, "127.0.0.1");

    let old = store
        .get_msf_lab_session(&created.id)
        .expect("load old")
        .expect("old kept");
    assert_eq!(old.status, "replayed");
    assert_eq!(old.transcript, saved.transcript);
    assert_eq!(
        old.code_json,
        serde_json::to_string(&created.code).expect("code json")
    );

    let sessions = list_lab_sessions(&store, None, 50).expect("list");
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].id, replay.id);
    assert_eq!(sessions[1].id, created.id);
    assert_eq!(sessions[1].transcript, saved.transcript);
    assert!(list_lab_sessions(&store, Some("missing"), 50).is_err());
    assert!(save_lab_transcript(&store, "missing-session", "x").is_err());
    assert!(reset_lab_session(&store, &lab, "missing-session").is_err());
    assert!(replay_lab_session(&store, &lab, "missing-session").is_err());
}

#[test]
fn lab_transcript_is_bounded_and_rejects_nul() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let lab = MsfLabState::new();
    let created = start_lab_session(&store, &lab, "payload-verify", None, None, None)
        .expect("start lab session");
    assert!(save_lab_transcript(&store, &created.id, "bad\0value").is_err());
    let big = "x".repeat(300 * 1024);
    let saved = save_lab_transcript(&store, &created.id, &big).expect("bounded transcript");
    assert_eq!(saved.transcript.len(), 256 * 1024);
    let appended = save_lab_transcript(&store, &created.id, "tail").expect("append");
    assert!(appended.transcript.ends_with("tail"));
    assert_eq!(appended.transcript.len(), 256 * 1024);
}

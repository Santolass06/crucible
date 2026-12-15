use std::fs;
use std::os::unix::fs::PermissionsExt;

use crucible_lib::cameradar::{CameraCredential, export, parse_output, plan, validate_job_args};
use crucible_lib::storage::Store;
use tempfile::tempdir;

const OUTPUT: &str = "\
[*] Starting scan on 127.0.0.1
[+] Camera found: rtsp://install:secret@127.0.0.1:8554/live
Username: admin
Password: camerapass
[*] second camera
[+] rtsp://127.0.0.1:554/stream1
Username: viewer
Password: viewpass
[STATUS] done
";

#[test]
fn plan_validates_the_target_and_builds_exact_args() {
    let planned = plan("127.0.0.1").expect("plan");
    assert_eq!(planned.target, "127.0.0.1");
    assert_eq!(planned.timeout_ms, 600_000);
    assert_eq!(
        planned.args,
        vec!["--targets", "127.0.0.1", "--ui", "plain"]
    );
    validate_job_args(&planned.args).expect("planned args validate");
    assert_eq!(plan("Camera.Lab").expect("hostname").target, "camera.lab");
    assert_eq!(plan("::1").ok(), None);

    for bad in [
        "",
        "127.0.0.1/24",
        "rtsp://127.0.0.1",
        "--targets",
        "127.0.0.1 --debug",
        "127.0.0.1;id",
        "127.0.0.1\n",
        "999.1.1.1",
    ] {
        assert!(plan(bad).is_err(), "accepted target {bad:?}");
    }
}

#[test]
fn job_args_reject_arbitrary_cameradar_flags() {
    for args in [
        vec!["--targets", "127.0.0.1", "--ui", "plain", "--debug"],
        vec!["--targets", "127.0.0.1", "--ui", "cli"],
        vec!["--targets", "127.0.0.1/24", "--ui", "plain"],
        vec!["-t", "127.0.0.1", "--ui", "plain"],
    ] {
        let owned: Vec<String> = args.into_iter().map(str::to_string).collect();
        assert!(validate_job_args(&owned).is_err(), "accepted {owned:?}");
    }
    validate_job_args(&[
        "--targets".to_string(),
        "127.0.0.1".to_string(),
        "--ui".to_string(),
        "plain".to_string(),
    ])
    .expect("planned args");
}

#[test]
fn parser_extracts_cameras_and_credentials_without_rtsp_userinfo() {
    let report = parse_output("127.0.0.1", OUTPUT).expect("parse output");
    assert_eq!(report.target, "127.0.0.1");
    assert_eq!(
        report.cameras,
        vec![
            "rtsp://127.0.0.1:8554/live".to_string(),
            "rtsp://127.0.0.1:554/stream1".to_string()
        ]
    );
    assert_eq!(report.credentials.len(), 2);
    assert_eq!(
        report.credentials[0],
        CameraCredential {
            camera: Some("rtsp://127.0.0.1:8554/live".to_string()),
            username: "admin".to_string(),
            password: "camerapass".to_string(),
        }
    );
    assert_eq!(report.credentials[1].username, "viewer");
    assert_eq!(report.credentials[1].password, "viewpass");
    let serialized = serde_json::to_string(&report).expect("report json");
    assert!(!serialized.contains("install:secret"));
    for camera in &report.cameras {
        assert!(!camera.contains('@'));
    }
}

#[test]
fn parser_ignores_malformed_credentials_and_hostile_input() {
    let report = parse_output(
        "127.0.0.1",
        "Password: orphan\nUsername:\nPassword: x\nUsername: good\nPassword: bad\u{7}\n\
         rtsp://127.0.0.1:554/ok\nUsername: admin\nPassword: pass|word\n",
    )
    .expect("parse output");
    assert_eq!(report.cameras, vec!["rtsp://127.0.0.1:554/ok".to_string()]);
    assert_eq!(report.credentials.len(), 1);
    assert_eq!(report.credentials[0].password, "pass|word");
    assert!(parse_output("127.0.0.1;id", "nothing").is_err());
}

#[test]
fn export_writes_private_redacted_and_local_files_without_overwrite() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let report = parse_output("127.0.0.1", OUTPUT).expect("report");

    let redacted = export(&store, report.clone(), "markdown", true).expect("redacted export");
    assert!(redacted.redacted);
    assert!(redacted.content.contains("[redacted]"));
    assert!(!redacted.content.contains("camerapass"));
    assert!(!redacted.content.contains("viewpass"));
    assert!(!redacted.content.contains("admin"));
    assert!(redacted.content.contains("rtsp://127.0.0.1:8554/live"));
    let path = std::path::Path::new(&redacted.path);
    assert!(path.starts_with(store.reports_dir()));
    let mode = fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let json = export(&store, report.clone(), "json", true).expect("json export");
    let parsed: serde_json::Value = serde_json::from_str(&json.content).expect("export json");
    assert_eq!(parsed["redacted"], true);
    assert_eq!(parsed["credentials"][0]["password"], "[redacted]");
    assert_eq!(parsed["credentials"][0]["username"], "[redacted]");
    assert!(!json.content.contains("camerapass"));
    assert_ne!(json.path, redacted.path);

    let local = export(&store, report, "markdown", false).expect("local export");
    assert!(local.content.contains("camerapass"));
    assert!(local.content.contains("viewpass"));
    assert_ne!(local.path, redacted.path);
    assert_ne!(local.path, json.path);

    let bad_format = export(
        &store,
        parse_output("127.0.0.1", OUTPUT).expect("report"),
        "text",
        true,
    );
    assert!(bad_format.is_err());
    let mut forged = parse_output("127.0.0.1", OUTPUT).expect("report");
    forged.cameras = vec!["rtsp://user:pass@127.0.0.1:554/live".to_string()];
    assert!(export(&store, forged, "json", true).is_err());
}

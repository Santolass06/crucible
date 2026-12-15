use std::fs;
use std::os::unix::fs::PermissionsExt;

use crucible_lib::SafetyMode;
use crucible_lib::report::{build, build_to_file, sha256_hex};
use crucible_lib::storage::{
    ArsenalRunRecord, AuditCheck, AuditDevice, AuditFinding, AuditLevel, AuditObservation,
    AuditRecord, AuditStatus, CveConfidence, CveEvidence, CveRunRecord, CveStatus, HandshakeRecord,
    JobRecord, Store,
};
use serde_json::Value;
use tempfile::tempdir;

const HYDRA_SECRET: &str = "Sup3rSecret!Pass";
const HANDSHAKE_SECRET: &str = "crackedpassphrase";
const SSID: &str = "PrivateHomeNet";
const BSSID: &str = "02:00:00:00:00:44";

fn seed_store() -> (tempfile::TempDir, Store, String) {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let project = store
        .create_project("Report fixture", "192.168.50.0/24 owned lab")
        .expect("project");

    let job = JobRecord::new(
        project.id.clone(),
        "hydra",
        vec![
            "-t".to_string(),
            "4".to_string(),
            "-f".to_string(),
            "-I".to_string(),
            "-l".to_string(),
            "admin".to_string(),
            "-p".to_string(),
            HYDRA_SECRET.to_string(),
            "ssh://192.168.50.10:22".to_string(),
        ],
        None,
    );
    store.insert_job(&job).expect("insert job");
    let log = b"{\"event\":\"exit\",\"exit\":0}\n";
    fs::write(store.job_output_path(&job.id), log).expect("write job log");

    let audit = AuditRecord {
        id: "audit-report-1".to_string(),
        project_id: project.id.clone(),
        interface: "eth0".to_string(),
        subnet: "192.168.50.0/24".to_string(),
        gateway: Some("192.168.50.1".to_string()),
        level: AuditLevel::Safe,
        global_mode_start: SafetyMode::Safe,
        global_mode_end: Some(SafetyMode::Safe),
        status: AuditStatus::Completed,
        abort_reason: None,
        attestation_at: 100,
        pack_version: "2026.12.1".to_string(),
        app_version: "0.1.0".to_string(),
        started_at: 100,
        finished_at: Some(200),
        retest_of: None,
        devices: Vec::new(),
        observations: Vec::new(),
        checks: Vec::new(),
        findings: Vec::new(),
        events: Vec::new(),
    };
    let device = AuditDevice {
        id: "device-report-1".to_string(),
        audit_id: audit.id.clone(),
        ip: "192.168.50.10".to_string(),
        mac: Some("00:11:22:33:44:55".to_string()),
        randomized_mac: false,
        oui: Some("00:11:22".to_string()),
        hostname: Some("router-private".to_string()),
        device_class: "router".to_string(),
        vendor: Some("Test".to_string()),
        model: Some("Model".to_string()),
        firmware: None,
        identity_confidence: CveConfidence::Likely,
        is_gateway: true,
        is_self: false,
        critical: true,
        spare: false,
        intrusive: false,
        fragile: false,
        included: true,
        first_seen: 100,
        last_seen: 200,
    };
    store
        .create_audit(&audit, std::slice::from_ref(&device))
        .expect("create audit");
    store
        .insert_audit_observation(&AuditObservation {
            id: "obs-report-1".to_string(),
            audit_id: audit.id.clone(),
            device_id: device.id.clone(),
            protocol: "http".to_string(),
            field: "title".to_string(),
            value: "Test router".to_string(),
            source: "GET /".to_string(),
            observed_at: 100,
        })
        .expect("observation");
    store
        .insert_audit_check(&AuditCheck {
            id: "check-report-1".to_string(),
            audit_id: audit.id.clone(),
            device_id: device.id.clone(),
            entry_id: "CVE-2024-3080".to_string(),
            variant_id: "wizard-prefix-bypass".to_string(),
            mode: SafetyMode::Safe,
            result: CveStatus::Safe,
            confidence: CveConfidence::Confirmed,
            reason: "fixed_behavior".to_string(),
            evidence: CveEvidence::default(),
            started_at: 100,
            finished_at: 200,
        })
        .expect("check");
    store
        .insert_audit_finding(&AuditFinding {
            id: "finding-report-1".to_string(),
            audit_id: audit.id.clone(),
            device_id: device.id.clone(),
            source_key: "config:telnet-open".to_string(),
            entry_id: None,
            cve: None,
            category: "config".to_string(),
            severity: "medium".to_string(),
            confidence: CveConfidence::Confirmed,
            status: "open".to_string(),
            title: "Telnet management is reachable".to_string(),
            evidence: "TCP port 23 accepted a connection on 192.168.50.10.".to_string(),
            remediation: "Disable Telnet.".to_string(),
            exposure: "lan".to_string(),
            kev: false,
            first_seen: 100,
            last_seen: 200,
            retest_of: None,
        })
        .expect("finding");

    let handshake = HandshakeRecord {
        id: "hs-report-1".to_string(),
        project_id: project.id.clone(),
        name: "Home network handshake".to_string(),
        bssid: Some(BSSID.to_string()),
        ssid: Some(SSID.to_string()),
        channel: Some(6),
        kind: "pcap".to_string(),
        hash_type: "wpa-handshake".to_string(),
        source: "import".to_string(),
        path: directory.path().join("handshake.cap").display().to_string(),
        sha256: "a".repeat(64),
        size_bytes: 512,
        status: "verified".to_string(),
        verify_detail: "1 handshake".to_string(),
        cracked: true,
        passphrase: Some(HANDSHAKE_SECRET.to_string()),
        crack_status: "cracked".to_string(),
        crack_tool: Some("aircrack-ng".to_string()),
        crack_message: Some("Found".to_string()),
        created_at: 100,
        updated_at: 200,
        cracked_at: Some(200),
    };
    store.insert_handshake(&handshake).expect("handshake");

    let run = CveRunRecord {
        id: "cve-report-1".to_string(),
        entry_id: "CVE-2017-7921".to_string(),
        variant_id: "device-info-read".to_string(),
        target: "192.168.50.10".to_string(),
        mode: SafetyMode::Safe,
        variant_mode: SafetyMode::Safe,
        status: CveStatus::Safe,
        confidence: CveConfidence::Confirmed,
        reason: "fixed_behavior".to_string(),
        evidence: CveEvidence {
            baseline_status: Some(401),
            probe_status: Some(401),
            content_type: Some("application/xml".to_string()),
            body_sha256: Some("b".repeat(64)),
            body_bytes: Some(64),
            matched: vec![],
            failed: vec!["status".to_string()],
            requests_sent: 2,
            duration_ms: 5,
        },
        started_at: 100,
        finished_at: 105,
        project_id: project.id.clone(),
    };
    store.insert_cve_run(&run).expect("cve run");

    let arsenal = ArsenalRunRecord {
        id: "arsenal-report-1".to_string(),
        project_id: project.id.clone(),
        template_id: "tcp-port-check".to_string(),
        name: "TCP port check".to_string(),
        mode: SafetyMode::Safe,
        tool: "nmap".to_string(),
        args: vec![
            "-sT".to_string(),
            "-Pn".to_string(),
            "-p".to_string(),
            "80".to_string(),
            "192.168.50.10".to_string(),
        ],
        job_id: job.id.clone(),
        started_at: 100,
    };
    store.insert_arsenal_run(&arsenal).expect("arsenal run");
    (directory, store, project.id)
}

#[test]
fn redacted_markdown_and_json_contain_evidence_without_secrets() {
    let (_directory, store, project_id) = seed_store();
    let markdown = build(&store, &project_id, "markdown", true).expect("redacted markdown");
    assert_eq!(markdown.format, "markdown");
    assert_eq!(markdown.extension, "md");
    assert_eq!(markdown.evidence_count, 5);
    let expected_log_hash = sha256_hex(b"{\"event\":\"exit\",\"exit\":0}\n");
    assert!(markdown.content.contains(&expected_log_hash));
    assert!(markdown.content.contains("Telnet management is reachable"));
    assert!(
        markdown
            .content
            .contains("TCP port 23 accepted a connection")
    );
    assert!(markdown.content.contains("Project evidence report"));
    for secret in [HYDRA_SECRET, HANDSHAKE_SECRET, SSID, BSSID] {
        assert!(
            !markdown.content.contains(secret),
            "redacted markdown leaked {secret}"
        );
    }
    assert!(markdown.content.contains("[redacted]"));

    let json = build(&store, &project_id, "json", true).expect("redacted json");
    let parsed: Value = serde_json::from_str(&json.content).expect("json");
    assert_eq!(parsed["redacted"], true);
    assert_eq!(parsed["summary"]["evidence"], 5);
    assert_eq!(parsed["summary"]["findings"], 1);
    assert_eq!(parsed["handshakes"][0]["passphrase"], Value::Null);
    assert_eq!(parsed["handshakes"][0]["ssid"], Value::Null);
    assert_eq!(parsed["handshakes"][0]["bssid"], Value::Null);
    assert_eq!(parsed["handshakes"][0]["name"], Value::Null);
    let job_args = parsed["jobs"][0]["args"].as_array().expect("job args");
    assert!(!job_args.iter().any(|value| value == HYDRA_SECRET));
    let evidence = parsed["evidence"].as_array().expect("evidence");
    assert!(
        evidence.iter().any(|item| {
            item["kind"] == "job-log" && item["sha256"] == expected_log_hash.as_str()
        })
    );
    assert!(
        evidence
            .iter()
            .any(|item| item["kind"] == "handshake" && item["sha256"] == "a".repeat(64))
    );
    for secret in [HYDRA_SECRET, HANDSHAKE_SECRET, SSID, BSSID] {
        assert!(
            !json.content.contains(secret),
            "redacted json leaked {secret}"
        );
    }
}

#[test]
fn local_report_keeps_local_evidence_and_validates_requests() {
    let (_directory, store, project_id) = seed_store();
    let local = build(&store, &project_id, "markdown", false).expect("local markdown");
    assert!(local.content.contains(HYDRA_SECRET));
    assert!(local.content.contains(HANDSHAKE_SECRET));
    assert!(local.content.contains(SSID));
    assert!(local.content.contains(BSSID));
    assert!(local.content.contains("local report"));
    assert!(build(&store, "missing-project", "markdown", true).is_err());
    assert!(build(&store, &project_id, "html", true).is_err());
}

#[test]
fn saved_reports_are_private_exclusive_and_distinct() {
    let (_directory, store, project_id) = seed_store();
    let first = build_to_file(&store, &project_id, "markdown", true).expect("first report");
    let second = build_to_file(&store, &project_id, "json", true).expect("second report");
    assert!(first.redacted);
    assert_eq!(first.evidence_count, 5);
    assert_eq!(first.sha256, sha256_hex(first.content.as_bytes()));
    assert_ne!(first.path, second.path);
    for view in [&first, &second] {
        let path = std::path::Path::new(&view.path);
        assert!(path.starts_with(store.reports_dir()));
        let mode = fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(path).expect("read report"), view.content);
    }
}

#[test]
fn empty_project_report_is_valid_and_marked_empty() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let report = build(&store, "scratch", "markdown", true).expect("scratch report");
    assert_eq!(report.evidence_count, 0);
    assert!(report.content.contains("Jobs: 0"));
    assert!(report.content.contains("No stored jobs in this project."));
    let view = build_to_file(&store, "scratch", "markdown", true).expect("scratch file");
    let path = std::path::Path::new(&view.path);
    let mode = fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

use crucible_lib::SafetyMode;
use crucible_lib::audit::AuditGate;
use crucible_lib::storage::{
    AuditCheck, AuditDevice, AuditEvent, AuditFinding, AuditLevel, AuditObservation, AuditRecord,
    AuditStatus, CveConfidence, CveEvidence, CveStatus, JobRecord, JobStatus, SearchKind, Store,
};

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn store() -> Store {
    Store::open_in_memory().expect("store")
}

fn audit() -> AuditRecord {
    let now = now_millis();
    AuditRecord {
        id: "audit-test-1".to_string(),
        project_id: "scratch".to_string(),
        interface: "test0".to_string(),
        subnet: "192.168.1.0/24".to_string(),
        gateway: Some("192.168.1.1".to_string()),
        level: AuditLevel::Safe,
        global_mode_start: SafetyMode::Safe,
        global_mode_end: None,
        status: AuditStatus::Review,
        abort_reason: None,
        attestation_at: now,
        pack_version: "2026.12.1".to_string(),
        app_version: "0.1.0".to_string(),
        started_at: now,
        finished_at: None,
        retest_of: None,
        devices: Vec::new(),
        observations: Vec::new(),
        checks: Vec::new(),
        findings: Vec::new(),
        events: Vec::new(),
    }
}

fn device(audit_id: &str, ip: &str) -> AuditDevice {
    let now = now_millis();
    AuditDevice {
        id: "dev-test-1".to_string(),
        audit_id: audit_id.to_string(),
        ip: ip.to_string(),
        mac: Some("00:11:22:33:44:55".to_string()),
        randomized_mac: false,
        oui: Some("00:11:22".to_string()),
        hostname: Some("test-device".to_string()),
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
        first_seen: now,
        last_seen: now,
    }
}

#[test]
fn audit_rows_round_trip_and_cascade_on_delete() {
    let store = store();
    let audit = audit();
    let device = device(&audit.id, "192.168.1.1");
    store
        .create_audit(&audit, std::slice::from_ref(&device))
        .expect("create audit");
    store
        .insert_audit_observation(&AuditObservation {
            id: "obs-1".to_string(),
            audit_id: audit.id.clone(),
            device_id: device.id.clone(),
            protocol: "http".to_string(),
            field: "title".to_string(),
            value: "Test router".to_string(),
            source: "GET /".to_string(),
            observed_at: now_millis(),
        })
        .expect("observation");
    store
        .insert_audit_check(&AuditCheck {
            id: "check-1".to_string(),
            audit_id: audit.id.clone(),
            device_id: device.id.clone(),
            entry_id: "CVE-2024-3080".to_string(),
            variant_id: "wizard-prefix-bypass".to_string(),
            mode: SafetyMode::Safe,
            result: CveStatus::Safe,
            confidence: CveConfidence::Confirmed,
            reason: "fixed_behavior".to_string(),
            evidence: CveEvidence::default(),
            started_at: now_millis(),
            finished_at: now_millis(),
        })
        .expect("check");
    let finding = AuditFinding {
        id: "finding-1".to_string(),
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
        evidence: "TCP port 23 accepted a connection.".to_string(),
        remediation: "Disable Telnet.".to_string(),
        exposure: "lan".to_string(),
        kev: false,
        first_seen: now_millis(),
        last_seen: now_millis(),
        retest_of: None,
    };
    assert!(store.insert_audit_finding(&finding).expect("first finding"));
    assert!(
        !store
            .insert_audit_finding(&finding)
            .expect("duplicate finding")
    );
    store
        .insert_audit_event(&AuditEvent {
            id: "event-1".to_string(),
            audit_id: audit.id.clone(),
            kind: "created".to_string(),
            payload: "{\"devices\":1}".to_string(),
            at: now_millis(),
        })
        .expect("event");

    let loaded = store.get_audit(&audit.id).expect("get").expect("audit");
    assert_eq!(loaded.devices.len(), 1);
    assert_eq!(loaded.observations.len(), 1);
    assert_eq!(loaded.checks.len(), 1);
    assert_eq!(loaded.findings.len(), 1);
    assert_eq!(loaded.events.len(), 1);
    assert_eq!(loaded.findings[0].severity, "medium");

    let summaries = store.list_audits(None, 20).expect("list");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].device_count, 1);
    assert_eq!(summaries[0].finding_count, 1);

    store
        .update_audit_status(
            &audit.id,
            AuditStatus::Completed,
            None,
            Some(SafetyMode::Safe),
            Some(now_millis()),
        )
        .expect("finish");
    let loaded = store.get_audit(&audit.id).expect("get").expect("audit");
    assert_eq!(loaded.status, AuditStatus::Completed);
    assert!(loaded.finished_at.is_some());

    store.delete_audit(&audit.id).expect("delete");
    assert!(store.get_audit(&audit.id).expect("get").is_none());
    assert!(store.list_audits(None, 20).expect("list").is_empty());
}

#[test]
fn audits_only_accept_private_narrow_scopes_and_contained_gateways() {
    let store = store();
    for (subnet, gateway) in [
        ("203.0.113.0/24", "203.0.113.1"),
        ("100.64.0.0/24", "100.64.0.1"),
        ("10.0.0.0/16", "10.0.0.1"),
        ("192.168.1.0/24", "192.168.2.1"),
        ("127.0.0.0/8", "127.0.0.1"),
    ] {
        let mut audit = audit();
        audit.subnet = subnet.to_string();
        audit.gateway = Some(gateway.to_string());
        assert!(
            store
                .create_audit(&audit, &[device(&audit.id, "192.168.1.1")])
                .is_err(),
            "{subnet} should be rejected"
        );
    }
}

#[test]
fn audit_rows_require_known_devices_and_valid_ids() {
    let store = store();
    let audit = audit();
    let device = device(&audit.id, "192.168.1.1");
    store
        .create_audit(&audit, std::slice::from_ref(&device))
        .expect("create audit");
    assert!(
        store
            .insert_audit_observation(&AuditObservation {
                id: "obs-bad".to_string(),
                audit_id: audit.id.clone(),
                device_id: "missing-device".to_string(),
                protocol: "http".to_string(),
                field: "title".to_string(),
                value: "x".to_string(),
                source: "GET /".to_string(),
                observed_at: now_millis(),
            })
            .is_err()
    );
    let mut bad = audit.clone();
    bad.id = "bad id".to_string();
    assert!(
        store
            .create_audit(&bad, std::slice::from_ref(&device))
            .is_err()
    );
}

#[test]
fn the_audit_gate_is_single_flight() {
    let gate = AuditGate::default();
    let first = gate.try_start().expect("first audit");
    assert!(gate.try_start().is_none());
    drop(first);
    assert!(gate.try_start().is_some());
}

#[test]
fn audit_search_indexes_audit_device_and_finding_without_identifiers() {
    let store = store();
    let audit = audit();
    let device = device(&audit.id, "192.168.1.1");
    store
        .create_audit(&audit, std::slice::from_ref(&device))
        .expect("create audit");
    let now = now_millis();
    store
        .insert_audit_finding(&AuditFinding {
            id: "finding-search-1".to_string(),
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
            evidence: "TCP port 23 accepted a connection from the audit host.".to_string(),
            remediation: "Disable Telnet on the device and use SSH.".to_string(),
            exposure: "lan".to_string(),
            kev: false,
            first_seen: now,
            last_seen: now,
            retest_of: None,
        })
        .expect("finding");

    let audits = store
        .search("audit", Some("scratch"), 20)
        .expect("audit search");
    assert!(
        audits.iter().any(|hit| hit.kind == SearchKind::Audit
            && hit.id == audit.id
            && hit.audit_id.as_deref() == Some(audit.id.as_str())),
        "{audits:?}"
    );
    let devices = store
        .search("test-device", Some("scratch"), 20)
        .expect("device search");
    let device_hit = devices
        .iter()
        .find(|hit| hit.kind == SearchKind::Device && hit.id == device.id)
        .expect("device hit");
    assert_eq!(device_hit.audit_id.as_deref(), Some(audit.id.as_str()));
    let findings = store
        .search("telnet", Some("scratch"), 20)
        .expect("finding search");
    let finding_hit = findings
        .iter()
        .find(|hit| hit.kind == SearchKind::Finding && hit.id == "finding-search-1")
        .expect("finding hit");
    assert_eq!(finding_hit.audit_id.as_deref(), Some(audit.id.as_str()));
    for hit in audits.iter().chain(devices.iter()).chain(findings.iter()) {
        assert!(!hit.title.contains("00:11:22:33:44:55"));
        assert!(!hit.snippet.contains("00:11:22:33:44:55"));
    }
    let mac_hits = store
        .search("00:11:22:33:44:55", Some("scratch"), 20)
        .expect("mac search");
    assert!(
        mac_hits
            .iter()
            .all(|hit| !matches!(hit.kind, SearchKind::Device | SearchKind::Finding)),
        "{mac_hits:?}"
    );

    store.delete_audit(&audit.id).expect("delete");
    assert!(
        store
            .search("test-device", Some("scratch"), 20)
            .expect("device search after delete")
            .iter()
            .all(|hit| hit.kind != SearchKind::Device)
    );
    assert!(
        store
            .search("telnet", Some("scratch"), 20)
            .expect("finding search after delete")
            .iter()
            .all(|hit| hit.kind != SearchKind::Finding)
    );
}

#[test]
fn job_records_carry_audit_id_and_stage() {
    let store = store();
    let audit = audit();
    store
        .create_audit(&audit, &[device(&audit.id, "192.168.1.1")])
        .expect("audit");
    let mut job = JobRecord::with_id(
        "job-audit-stage-1",
        "scratch",
        "crucible-audit",
        vec!["discover".to_string(), audit.subnet.clone()],
        None,
    )
    .in_audit(&audit.id, "discovery");
    job.status = JobStatus::Exited;
    job.exit_code = Some(0);
    job.finished_at = Some(job.started_at + 5);
    store.insert_job(&job).expect("insert job");
    let jobs = store.list_jobs(Some("scratch"), 50).expect("jobs");
    let stored = jobs
        .iter()
        .find(|record| record.id == job.id)
        .expect("stored job");
    assert_eq!(stored.audit_id.as_deref(), Some(audit.id.as_str()));
    assert_eq!(stored.audit_stage.as_deref(), Some("discovery"));
}

#[test]
fn retests_link_to_the_source_audit_and_keep_finding_history() {
    let store = store();
    let previous = audit();
    let previous_device = device(&previous.id, "192.168.1.1");
    store
        .create_audit(&previous, std::slice::from_ref(&previous_device))
        .expect("previous audit");
    store
        .update_audit_status(
            &previous.id,
            AuditStatus::Completed,
            None,
            Some(SafetyMode::Safe),
            Some(now_millis()),
        )
        .expect("complete previous");
    let now = now_millis();
    store
        .insert_audit_finding(&AuditFinding {
            id: "finding-prior-1".to_string(),
            audit_id: previous.id.clone(),
            device_id: previous_device.id.clone(),
            source_key: "config:telnet-open".to_string(),
            entry_id: None,
            cve: None,
            category: "config".to_string(),
            severity: "medium".to_string(),
            confidence: CveConfidence::Confirmed,
            status: "open".to_string(),
            title: "Telnet management is reachable".to_string(),
            evidence: "TCP port 23 accepted a connection.".to_string(),
            remediation: "Disable Telnet.".to_string(),
            exposure: "lan".to_string(),
            kev: false,
            first_seen: now,
            last_seen: now,
            retest_of: None,
        })
        .expect("prior finding");

    let mut retest = audit();
    retest.id = "audit-test-2".to_string();
    retest.retest_of = Some(previous.id.clone());
    retest.started_at = now + 1;
    retest.attestation_at = now + 1;
    let mut retest_device = device(&retest.id, "192.168.1.1");
    retest_device.id = "dev-test-2".to_string();
    retest_device.audit_id = retest.id.clone();
    store
        .create_audit(&retest, std::slice::from_ref(&retest_device))
        .expect("retest audit");
    let summaries = store.list_audits(Some("scratch"), 20).expect("summaries");
    assert_eq!(
        summaries
            .iter()
            .find(|summary| summary.id == retest.id)
            .and_then(|summary| summary.retest_of.as_deref()),
        Some(previous.id.as_str())
    );

    let updated = store
        .update_audit_finding_status("finding-prior-1", "resolved")
        .expect("update status")
        .expect("finding exists");
    assert_eq!(updated.status, "resolved");
    let loaded = store
        .get_audit(&previous.id)
        .expect("load")
        .expect("previous");
    assert_eq!(loaded.findings[0].status, "resolved");

    let mut wrong_project = audit();
    wrong_project.id = "audit-test-3".to_string();
    wrong_project.project_id = "other-project".to_string();
    wrong_project.retest_of = Some(previous.id.clone());
    store.create_project("Other", "").expect("project");
    let other_id = store
        .list_projects()
        .expect("projects")
        .into_iter()
        .find(|project| project.name == "Other")
        .expect("other project")
        .id;
    wrong_project.project_id = other_id;
    assert!(store.create_audit(&wrong_project, &[]).is_err());
}

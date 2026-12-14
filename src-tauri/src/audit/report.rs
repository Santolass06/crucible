use serde::Serialize;

use crate::error::AppError;
use crate::storage::{AuditDevice, AuditObservation, AuditRecord, CveStatus};

const MAX_REPORT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReportView {
    pub audit_id: String,
    pub format: String,
    pub redacted: bool,
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltReport {
    pub format: String,
    pub extension: &'static str,
    pub content: String,
}

pub fn build(audit: &AuditRecord, format: &str, redacted: bool) -> Result<BuiltReport, AppError> {
    let format = match format.trim().to_ascii_lowercase().as_str() {
        "md" | "markdown" => "markdown",
        "json" => "json",
        _ => {
            return Err(AppError::invalid("report format must be markdown or json"));
        }
    };
    let content = if format == "json" {
        build_json(audit, redacted)?
    } else {
        build_markdown(audit, redacted)
    };
    if content.len() > MAX_REPORT_BYTES {
        return Err(AppError::invalid(format!(
            "report exceeds {MAX_REPORT_BYTES} bytes"
        )));
    }
    Ok(BuiltReport {
        format: format.to_string(),
        extension: if format == "json" { "json" } else { "md" },
        content,
    })
}

fn build_json(audit: &AuditRecord, redacted: bool) -> Result<String, AppError> {
    let devices: Vec<serde_json::Value> = audit
        .devices
        .iter()
        .map(|device| {
            let mut value = serde_json::json!({
                "ip": device.ip,
                "deviceClass": device.device_class,
                "vendor": device.vendor,
                "model": device.model,
                "firmware": device.firmware,
                "identityConfidence": device.identity_confidence,
                "isGateway": device.is_gateway,
                "isSelf": device.is_self,
                "critical": device.critical,
                "fragile": device.fragile,
                "included": device.included,
                "observations": observations_for_device(&audit.observations, &device.id, redacted),
            });
            if !redacted {
                value["mac"] = serde_json::json!(device.mac);
                value["hostname"] = serde_json::json!(device.hostname);
                value["oui"] = serde_json::json!(device.oui);
                value["randomizedMac"] = serde_json::json!(device.randomized_mac);
            }
            value
        })
        .collect();
    let findings: Vec<serde_json::Value> = audit
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "device": device_ip(&audit.devices, &finding.device_id),
                "sourceKey": finding.source_key,
                "entryId": finding.entry_id,
                "cve": finding.cve,
                "category": finding.category,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "status": finding.status,
                "title": finding.title,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "exposure": finding.exposure,
                "kev": finding.kev,
                "firstSeen": finding.first_seen,
                "lastSeen": finding.last_seen,
                "status": finding.status,
                "retestOf": finding.retest_of,
            })
        })
        .collect();
    let checks: Vec<serde_json::Value> = audit
        .checks
        .iter()
        .map(|check| {
            serde_json::json!({
                "device": device_ip(&audit.devices, &check.device_id),
                "entryId": check.entry_id,
                "variantId": check.variant_id,
                "mode": check.mode,
                "result": check.result,
                "confidence": check.confidence,
                "reason": check.reason,
                "evidence": check.evidence,
                "startedAt": check.started_at,
                "finishedAt": check.finished_at,
            })
        })
        .collect();
    let report = serde_json::json!({
        "title": "Home Network Audit",
        "auditId": audit.id,
        "projectId": audit.project_id,
        "scope": {
            "interface": audit.interface,
            "subnet": audit.subnet,
            "gateway": audit.gateway,
        },
        "levels": {
            "audit": audit.level,
            "globalStart": audit.global_mode_start,
            "globalEnd": audit.global_mode_end,
        },
        "status": audit.status,
        "abortReason": audit.abort_reason,
        "attestationAt": audit.attestation_at,
        "packVersion": audit.pack_version,
        "appVersion": audit.app_version,
        "startedAt": audit.started_at,
        "finishedAt": audit.finished_at,
        "retestOf": audit.retest_of,
        "redacted": redacted,
        "devices": devices,
        "findings": findings,
        "checks": checks,
        "coverage": coverage(),
        "limits": limits(),
    });
    serde_json::to_string_pretty(&report).map_err(Into::into)
}

fn build_markdown(audit: &AuditRecord, redacted: bool) -> String {
    let mut output = String::new();
    output.push_str("# Home Network Audit\n\n");
    output.push_str(&format!(
        "Generated by Crucible {} · pack {} · {}\n\n",
        audit.app_version,
        audit.pack_version,
        if redacted {
            "share export (redacted)"
        } else {
            "local report"
        }
    ));
    output.push_str("## Scope\n\n");
    output.push_str(&format!(
        "- Interface: `{}`\n- Subnet: `{}`\n- Gateway: {}\n- Audit level: {}\n- Global Safety Mode at start: {}\n- Global Safety Mode at end: {}\n- Status: {}\n",
        audit.interface,
        audit.subnet,
        audit.gateway.as_deref().unwrap_or("none"),
        audit.level.as_str(),
        audit.global_mode_start.as_str(),
        audit
            .global_mode_end
            .map(|mode| mode.as_str())
            .unwrap_or("not recorded"),
        audit.status.as_str()
    ));
    if let Some(reason) = &audit.abort_reason {
        output.push_str(&format!("- Abort reason: {reason}\n"));
    }
    if let Some(retest_of) = &audit.retest_of {
        output.push_str(&format!("- Retest of: `{retest_of}`\n"));
    }
    output.push_str(&format!(
        "- Ownership attestation recorded at {} (the attestation text is not repeated here)\n\n",
        audit.attestation_at
    ));
    output.push_str("## Summary\n\n");
    let critical = count_severity(audit, "critical");
    let high = count_severity(audit, "high");
    let medium = count_severity(audit, "medium");
    let low = count_severity(audit, "low");
    let info = count_severity(audit, "info");
    let included = audit
        .devices
        .iter()
        .filter(|device| device.included)
        .count();
    let open = audit
        .findings
        .iter()
        .filter(|finding| finding.status != "resolved")
        .count();
    let resolved = audit.findings.len().saturating_sub(open);
    output.push_str(&format!(
        "- Devices: {} discovered, {} included in checks\n- Findings: {} critical, {} high, {} medium, {} low, {} info ({} open, {} resolved)\n- Checks: {} completed\n\n",
        audit.devices.len(),
        included,
        critical,
        high,
        medium,
        low,
        info,
        open,
        resolved,
        audit.checks.len()
    ));
    if audit.findings.is_empty() {
        output.push_str("No known issues were confirmed by the checks that ran. Read the coverage and limits below before treating the network as secure.\n\n");
    }
    output.push_str("## Findings\n\n");
    if audit.findings.is_empty() {
        output.push_str("No confirmed findings.\n\n");
    } else {
        for finding in &audit.findings {
            output.push_str(&format!(
                "### [{}] {}\n\n",
                finding.severity.to_ascii_uppercase(),
                markdown_text(&finding.title)
            ));
            output.push_str(&format!(
                "- Device: {} ({})\n- Confidence: {}\n- Exposure: {}\n- CVE: {}\n- KEV: {}\n- Status: {}\n- Retest of earlier finding: {}\n- Evidence: {}\n- Remediation: {}\n\n",
                device_label(audit, &finding.device_id, redacted),
                device_class(&audit.devices, &finding.device_id),
                finding.confidence.as_str(),
                finding.exposure,
                finding.cve.as_deref().unwrap_or("configuration / hygiene"),
                if finding.kev { "yes" } else { "no" },
                finding.status,
                finding.retest_of.as_deref().unwrap_or("not a retest"),
                markdown_text(&finding.evidence),
                markdown_text(&finding.remediation)
            ));
        }
    }
    output.push_str("## Devices\n\n");
    for (index, device) in audit.devices.iter().enumerate() {
        output.push_str(&format!(
            "### Device {} — {} ({})\n\n",
            index + 1,
            device.ip,
            device.device_class
        ));
        output.push_str(&format!(
            "- Included in checks: {}\n- Identity confidence: {}\n- Vendor: {}\n- Model: {}\n- Firmware: {}\n- Gateway: {}\n- Fragile: {}\n",
            if device.included { "yes" } else { "no" },
            device.identity_confidence.as_str(),
            device.vendor.as_deref().unwrap_or("unknown"),
            device.model.as_deref().unwrap_or("unknown"),
            device.firmware.as_deref().unwrap_or("unknown"),
            if device.is_gateway { "yes" } else { "no" },
            if device.fragile { "yes" } else { "no" }
        ));
        if redacted {
            output.push_str("- MAC: [redacted]\n- Hostname: [redacted]\n");
        } else {
            output.push_str(&format!(
                "- MAC: {}\n- Hostname: {}\n",
                device.mac.as_deref().unwrap_or("unknown"),
                device.hostname.as_deref().unwrap_or("unknown")
            ));
        }
        output.push('\n');
        let observations = observations_for_device(&audit.observations, &device.id, redacted);
        if !observations.is_empty() {
            output.push_str("Observations:\n\n");
            for observation in observations {
                output.push_str(&format!(
                    "- {} / {}: {} ({})\n",
                    observation.protocol,
                    observation.field,
                    markdown_text(&observation.value),
                    observation.source
                ));
            }
            output.push('\n');
        }
    }
    output.push_str("## Checks\n\n");
    if audit.checks.is_empty() {
        output.push_str("No curated checks ran. Unknown devices stay passive until they are selected and fingerprinted.\n\n");
    } else {
        output
            .push_str("| Device | Entry | Result | Confidence | Reason |\n|---|---|---|---|---|\n");
        for check in &audit.checks {
            output.push_str(&format!(
                "| {} | {} / {} | {} | {} | {} |\n",
                device_ip(&audit.devices, &check.device_id),
                markdown_text(&check.entry_id),
                markdown_text(&check.variant_id),
                status_label(check.result),
                check.confidence.as_str(),
                markdown_text(&check.reason)
            ));
        }
        output.push('\n');
    }
    output.push_str("## Coverage and limits\n\n");
    for line in coverage() {
        output.push_str(&format!("- {line}\n"));
    }
    for line in limits() {
        output.push_str(&format!("- {line}\n"));
    }
    output.push_str("\nThe report is evidence, not a guarantee. A device that timed out, returned an ambiguous banner or was not selected is unknown, not safe. No configuration was changed.\n");
    output
}

fn observations_for_device(
    observations: &[AuditObservation],
    device_id: &str,
    redacted: bool,
) -> Vec<AuditObservation> {
    observations
        .iter()
        .filter(|observation| observation.device_id == device_id)
        .filter(|observation| !redacted || !is_identifying_field(&observation.field))
        .cloned()
        .collect()
}

fn is_identifying_field(field: &str) -> bool {
    matches!(
        field.to_ascii_lowercase().as_str(),
        "friendlyname"
            | "hostname"
            | "serial"
            | "serialnumber"
            | "devicename"
            | "ssid"
            | "note"
            | "subject"
            | "issuer"
            | "scope"
            | "computername"
            | "workgroup"
    )
}

fn device_ip(devices: &[AuditDevice], device_id: &str) -> String {
    devices
        .iter()
        .find(|device| device.id == device_id)
        .map(|device| device.ip.clone())
        .unwrap_or_else(|| "unknown".to_string())
}

fn device_class<'a>(devices: &'a [AuditDevice], device_id: &str) -> &'a str {
    devices
        .iter()
        .find(|device| device.id == device_id)
        .map(|device| device.device_class.as_str())
        .unwrap_or("unknown")
}

fn device_label(audit: &AuditRecord, device_id: &str, _redacted: bool) -> String {
    device_ip(&audit.devices, device_id)
}

fn count_severity(audit: &AuditRecord, severity: &str) -> usize {
    audit
        .findings
        .iter()
        .filter(|finding| finding.severity == severity)
        .count()
}

fn status_label(status: CveStatus) -> &'static str {
    match status {
        CveStatus::Vulnerable => "vulnerable",
        CveStatus::Safe => "safe",
        CveStatus::Unknown => "unknown",
        CveStatus::Error => "error",
        CveStatus::Skipped => "skipped",
    }
}

fn markdown_text(value: &str) -> String {
    value
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
        .chars()
        .take(1000)
        .collect()
}

fn coverage() -> Vec<String> {
    vec![
        "Discovery: Nmap host discovery without DNS (`nmap -sn -n`), the ARP/neighbour table, the gateway and audit host, one bounded mDNS PTR query and one SSDP M-SEARCH window.".to_string(),
        "Fingerprint: bounded HTTP GET (title, Server, content-type), TLS certificate subject/issuer on 443/8443 when reachable, RTSP OPTIONS (Server and authentication challenge), UPnP description (friendly name, manufacturer, model, WAN service), ONVIF WS-Discovery plus one GetDeviceInformation, SMB2/SMB1 negotiate, optional Nmap smb-os-discovery, and TCP connect checks for 23, 443, 445, 554, 8000, 8080, 8443 and 8554.".to_string(),
        "Checks: curated GET checks whose device class and fingerprint match the device and whose variant is permitted by the audit level, the global Safety Mode and per-device intrusive opt-in. Intrusive variants retrieve the documented configuration export on explicitly opted-in devices and are hashed and discarded. No POST, login, credential, configuration change, shell, upload, media stream or redirect is sent.".to_string(),
        "Unknown devices are inventoried but stay passive until selected and fingerprinted; the audit host is inventoried but never checked. A retest is a new audit linked to the earlier one and updates finding status in both records.".to_string(),
        "No port sweep, default-credential attempt, destructive availability proof, configuration write, firmware upload or cloud lookup is performed in this build.".to_string(),
    ]
}

fn limits() -> Vec<String> {
    vec![
        "A timeout, WAF, unsupported protocol or ambiguous banner is unknown, never safe.".to_string(),
        "A missing finding is not evidence of security; it means no curated check matched the observed fingerprint and class.".to_string(),
        "Device identity can be wrong: OUI names a radio or chip vendor, hostnames are user-controlled and MAC randomization removes the MAC signal.".to_string(),
        "No numerical risk score is shown. Severity, confidence, exposure and KEV are inputs, not a guarantee of exploitability.".to_string(),
        "The report can contain addresses and device names; the share export omits MAC, OUI, hostname, UPnP friendly names, ONVIF serial numbers and other identifying observation fields.".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::SafetyMode;
    use crate::storage::{
        AuditCheck, AuditFinding, AuditLevel, AuditRecord, AuditStatus, CveConfidence, CveEvidence,
        CveStatus,
    };

    fn audit() -> AuditRecord {
        AuditRecord {
            id: "audit-1".to_string(),
            project_id: "scratch".to_string(),
            interface: "test0".to_string(),
            subnet: "192.168.1.0/24".to_string(),
            gateway: Some("192.168.1.1".to_string()),
            level: AuditLevel::Safe,
            global_mode_start: SafetyMode::Safe,
            global_mode_end: Some(SafetyMode::Safe),
            status: AuditStatus::Completed,
            abort_reason: None,
            attestation_at: 1,
            pack_version: "2026.12.1".to_string(),
            app_version: "0.1.0".to_string(),
            started_at: 1,
            finished_at: Some(2),
            retest_of: None,
            devices: vec![AuditDevice {
                id: "dev-1".to_string(),
                audit_id: "audit-1".to_string(),
                ip: "192.168.1.42".to_string(),
                mac: Some("00:11:22:33:44:55".to_string()),
                randomized_mac: false,
                oui: Some("00:11:22".to_string()),
                hostname: Some("private-camera.lan".to_string()),
                device_class: "camera".to_string(),
                vendor: Some("Hikvision".to_string()),
                model: Some("DS-2CD".to_string()),
                firmware: None,
                identity_confidence: CveConfidence::Likely,
                is_gateway: false,
                is_self: false,
                critical: false,
                spare: false,
                intrusive: false,
                fragile: true,
                included: true,
                first_seen: 1,
                last_seen: 2,
            }],
            observations: vec![
                AuditObservation {
                    id: "obs-1".to_string(),
                    audit_id: "audit-1".to_string(),
                    device_id: "dev-1".to_string(),
                    protocol: "upnp".to_string(),
                    field: "friendlyName".to_string(),
                    value: "Private Camera Name".to_string(),
                    source: "description".to_string(),
                    observed_at: 1,
                },
                AuditObservation {
                    id: "obs-2".to_string(),
                    audit_id: "audit-1".to_string(),
                    device_id: "dev-1".to_string(),
                    protocol: "onvif".to_string(),
                    field: "serialNumber".to_string(),
                    value: "PRIVATE-SERIAL-0001".to_string(),
                    source: "GetDeviceInformation".to_string(),
                    observed_at: 1,
                },
                AuditObservation {
                    id: "obs-3".to_string(),
                    audit_id: "audit-1".to_string(),
                    device_id: "dev-1".to_string(),
                    protocol: "tls".to_string(),
                    field: "subject".to_string(),
                    value: "CN = private-camera.lan".to_string(),
                    source: "s_client :443".to_string(),
                    observed_at: 1,
                },
                AuditObservation {
                    id: "obs-4".to_string(),
                    audit_id: "audit-1".to_string(),
                    device_id: "dev-1".to_string(),
                    protocol: "smb".to_string(),
                    field: "computerName".to_string(),
                    value: "PRIVATE-PC".to_string(),
                    source: "smb-os-discovery".to_string(),
                    observed_at: 1,
                },
            ],
            checks: vec![AuditCheck {
                id: "check-1".to_string(),
                audit_id: "audit-1".to_string(),
                device_id: "dev-1".to_string(),
                entry_id: "CVE-2017-7921".to_string(),
                variant_id: "device-info-read".to_string(),
                mode: SafetyMode::Safe,
                result: CveStatus::Vulnerable,
                confidence: CveConfidence::Confirmed,
                reason: "vulnerable_behavior".to_string(),
                evidence: CveEvidence::default(),
                started_at: 1,
                finished_at: 2,
            }],
            findings: vec![AuditFinding {
                id: "finding-1".to_string(),
                audit_id: "audit-1".to_string(),
                device_id: "dev-1".to_string(),
                source_key: "cve:CVE-2017-7921".to_string(),
                entry_id: Some("CVE-2017-7921".to_string()),
                cve: Some("CVE-2017-7921".to_string()),
                category: "cve".to_string(),
                severity: "critical".to_string(),
                confidence: CveConfidence::Confirmed,
                status: "open".to_string(),
                title: "Camera authentication bypass".to_string(),
                evidence: "Probe matched.".to_string(),
                remediation: "Update the firmware.".to_string(),
                exposure: "lan".to_string(),
                kev: true,
                first_seen: 1,
                last_seen: 2,
                retest_of: None,
            }],
            events: Vec::new(),
        }
    }

    #[test]
    fn share_markdown_redacts_identifiers_and_local_keeps_them() {
        let audit = audit();
        let share = build(&audit, "markdown", true).expect("share");
        assert!(!share.content.contains("00:11:22:33:44:55"));
        assert!(!share.content.contains("private-camera.lan"));
        assert!(!share.content.contains("Private Camera Name"));
        assert!(!share.content.contains("PRIVATE-SERIAL-0001"));
        assert!(!share.content.contains("PRIVATE-PC"));
        assert!(!share.content.contains("CN = private-camera.lan"));
        assert!(share.content.contains("192.168.1.42"));
        let local = build(&audit, "markdown", false).expect("local");
        assert!(local.content.contains("00:11:22:33:44:55"));
        assert!(local.content.contains("private-camera.lan"));
        assert!(local.content.contains("Private Camera Name"));
        assert!(local.content.contains("PRIVATE-SERIAL-0001"));
    }

    #[test]
    fn json_report_carries_findings_and_redacts_identifiers() {
        let audit = audit();
        let share = build(&audit, "json", true).expect("json");
        let value: serde_json::Value = serde_json::from_str(&share.content).expect("json");
        assert_eq!(value["findings"][0]["cve"], "CVE-2017-7921");
        assert!(value["devices"][0].get("mac").is_none());
        assert!(value["devices"][0].get("hostname").is_none());
        assert!(!share.content.contains("00:11:22:33:44:55"));
        assert!(!share.content.contains("private-camera.lan"));
        assert!(!share.content.contains("Private Camera Name"));
        assert!(!share.content.contains("PRIVATE-SERIAL-0001"));
        assert!(!share.content.contains("PRIVATE-PC"));
    }

    #[test]
    fn invalid_formats_are_rejected() {
        assert!(build(&audit(), "pdf", true).is_err());
    }
}

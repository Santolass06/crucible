use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;

use crucible_lib::SafetyMode;
use crucible_lib::audit::policy::{AuditTransition, advance_status, variant_permitted};
use crucible_lib::audit::scope::{scope_policy_allows, usable_host};
use crucible_lib::storage::{AuditLevel, AuditStatus};

const NETWORKS: [u32; 18] = [
    0, 167772160, 167772161, 167772416, 2886729728, 2887778048, 2887778304, 3232235520, 3232235776,
    3232301056, 1681915904, 1686044672, 1686110208, 2851995648, 3758096384, 2130706432, 134744064,
    3405803776,
];
const PREFIXES: [u8; 7] = [16, 23, 24, 25, 30, 31, 32];
const STATUSES: [&str; 6] = [
    "review",
    "running",
    "completed",
    "aborted-link-lost",
    "aborted-scope",
    "failed",
];
const EVENTS: [&str; 7] = [
    "start-scan",
    "device-done",
    "scope-changed",
    "link-lost",
    "complete",
    "fail",
    "retest",
];
const MODES: [&str; 3] = ["safe", "intrusive", "destructive"];

fn find_lean() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("LEAN_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Ok(path) = which::which("lean") {
        return Some(path);
    }
    let home = std::env::var_os("HOME")?;
    let candidate = PathBuf::from(home).join(".elan/bin/lean");
    candidate.is_file().then_some(candidate)
}

fn parse_level(value: &str) -> AuditLevel {
    match value {
        "safe" => AuditLevel::Safe,
        "intrusive" => AuditLevel::Intrusive,
        "destructive" => AuditLevel::Destructive,
        other => panic!("unknown level {other}"),
    }
}

fn parse_mode(value: &str) -> SafetyMode {
    match value {
        "safe" => SafetyMode::Safe,
        "intrusive" => SafetyMode::Intrusive,
        "destructive" => SafetyMode::Destructive,
        other => panic!("unknown mode {other}"),
    }
}

fn parse_status(value: &str) -> AuditStatus {
    match value {
        "review" => AuditStatus::Review,
        "running" => AuditStatus::Running,
        "completed" => AuditStatus::Completed,
        "aborted-link-lost" => AuditStatus::AbortedLinkLost,
        "aborted-scope" => AuditStatus::AbortedScope,
        "failed" => AuditStatus::Failed,
        other => panic!("unknown status {other}"),
    }
}

fn status_text(value: AuditStatus) -> &'static str {
    match value {
        AuditStatus::Review => "review",
        AuditStatus::Running => "running",
        AuditStatus::Completed => "completed",
        AuditStatus::AbortedLinkLost => "aborted-link-lost",
        AuditStatus::AbortedScope => "aborted-scope",
        AuditStatus::Failed => "failed",
    }
}

fn parse_transition(value: &str) -> AuditTransition {
    match value {
        "start-scan" => AuditTransition::StartScan,
        "device-done" => AuditTransition::DeviceDone,
        "scope-changed" => AuditTransition::ScopeChanged,
        "link-lost" => AuditTransition::LinkLost,
        "complete" => AuditTransition::Complete,
        "fail" => AuditTransition::Fail,
        "retest" => AuditTransition::Retest,
        other => panic!("unknown event {other}"),
    }
}

fn bool_text(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn expected_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for network in NETWORKS {
        let network_addr = Ipv4Addr::from(network);
        for prefix in PREFIXES {
            for gateway in [None, Some(network + 1), Some(network + 255)] {
                let gateway_text = gateway
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "none".to_string());
                let allowed =
                    scope_policy_allows(network_addr, prefix, gateway.map(Ipv4Addr::from));
                lines.push(format!(
                    "scope={network},{prefix},{gateway_text}={}",
                    bool_text(allowed)
                ));
            }
        }
    }
    for network in NETWORKS {
        let network_addr = Ipv4Addr::from(network);
        for prefix in PREFIXES {
            for gateway in [network + 1, network + 255] {
                let allowed = usable_host(network_addr, Ipv4Addr::from(gateway), prefix);
                lines.push(format!(
                    "gate={network},{prefix},{gateway}={}",
                    bool_text(allowed)
                ));
            }
        }
    }
    for status in STATUSES {
        for event in EVENTS {
            let next = advance_status(parse_status(status), parse_transition(event));
            lines.push(format!("status={status},{event}={}", status_text(next)));
        }
    }
    for variant in MODES {
        for level in MODES {
            for mode in MODES {
                for intrusive in [false, true] {
                    for spare in [false, true] {
                        let allowed = variant_permitted(
                            parse_mode(variant),
                            parse_level(level),
                            parse_mode(mode),
                            intrusive,
                            spare,
                        );
                        lines.push(format!(
                            "variant={variant},{level},{mode},{},{spare}={}",
                            bool_text(intrusive),
                            bool_text(allowed)
                        ));
                    }
                }
            }
        }
    }
    lines
}

#[test]
fn the_lean_audit_model_agrees_with_the_rust_policy() {
    let Some(lean) = find_lean() else {
        println!(
            "audit-model differential: SKIP because no Lean 4 toolchain was found; install Lean and rerun"
        );
        return;
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf();
    let output = Command::new(&lean)
        .current_dir(&root)
        .args(["--run", "proofs/AuditModel.lean"])
        .output()
        .expect("run Lean audit model");
    assert!(
        output.status.success(),
        "Lean audit model failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actual: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    let expected = expected_lines();
    assert_eq!(actual.len(), expected.len(), "line count mismatch");
    for (index, (left, right)) in expected.iter().zip(actual.iter()).enumerate() {
        assert_eq!(left, right, "differential mismatch at line {}", index + 1);
    }
}

#[test]
fn model_vectors_are_non_empty_and_include_the_proven_cases() {
    let lines = expected_lines();
    assert_eq!(lines.len(), 780);
    assert!(lines.contains(&"scope=3232235776,24,3232235777=true".to_string()));
    assert!(lines.contains(&"scope=3232235776,24,3232236031=false".to_string()));
    assert!(lines.contains(&"scope=2851995648,24,2851995649=false".to_string()));
    assert!(lines.contains(&"scope=3232235520,16,3232235521=false".to_string()));
    assert!(lines.contains(&"gate=3232235776,24,3232235777=true".to_string()));
    assert!(lines.contains(&"gate=3232235776,24,3232236031=false".to_string()));
    assert!(lines.contains(&"status=running,link-lost=aborted-link-lost".to_string()));
    assert!(lines.contains(&"status=completed,link-lost=completed".to_string()));
    assert!(lines.contains(&"variant=intrusive,intrusive,intrusive,true,false=true".to_string()));
    assert!(lines.contains(&"variant=intrusive,intrusive,intrusive,false,false=false".to_string()));
    assert!(lines.contains(&"variant=safe,safe,safe,false,false=true".to_string()));
}

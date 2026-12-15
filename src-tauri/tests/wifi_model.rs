use std::path::PathBuf;
use std::process::Command;

use crucible_lib::SafetyMode;
use crucible_lib::wifi::policy::{
    WifiAction, WifiCapabilities, WifiEvent, WifiPhase, action_allowed, advance_phase,
    capability_matrix, shared_mac_change_allowed,
};

const PHASES: [&str; 8] = [
    "host",
    "preparing",
    "isolated",
    "monitor",
    "running",
    "stopping",
    "restoring",
    "recovering",
];
const EVENTS: [&str; 10] = [
    "start", "prepared", "isolated", "monitor", "run", "stop", "stopped", "recover", "restored",
    "fail",
];
const ACTIONS: [&str; 5] = ["scan", "capture", "deauth", "wps", "mac-change"];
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

fn bool_text(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn parse_phase(value: &str) -> WifiPhase {
    match value {
        "host" => WifiPhase::Host,
        "preparing" => WifiPhase::Preparing,
        "isolated" => WifiPhase::Isolated,
        "monitor" => WifiPhase::Monitor,
        "running" => WifiPhase::Running,
        "stopping" => WifiPhase::Stopping,
        "restoring" => WifiPhase::Restoring,
        "recovering" => WifiPhase::Recovering,
        other => panic!("unknown phase {other}"),
    }
}

fn phase_text(phase: WifiPhase) -> &'static str {
    match phase {
        WifiPhase::Host => "host",
        WifiPhase::Preparing => "preparing",
        WifiPhase::Isolated => "isolated",
        WifiPhase::Monitor => "monitor",
        WifiPhase::Running => "running",
        WifiPhase::Stopping => "stopping",
        WifiPhase::Restoring => "restoring",
        WifiPhase::Recovering => "recovering",
    }
}

fn parse_event(value: &str) -> WifiEvent {
    match value {
        "start" => WifiEvent::Start,
        "prepared" => WifiEvent::Prepared,
        "isolated" => WifiEvent::Isolated,
        "monitor" => WifiEvent::Monitor,
        "run" => WifiEvent::Run,
        "stop" => WifiEvent::Stop,
        "stopped" => WifiEvent::Stopped,
        "recover" => WifiEvent::Recover,
        "restored" => WifiEvent::Restored,
        "fail" => WifiEvent::Fail,
        other => panic!("unknown event {other}"),
    }
}

fn parse_action(value: &str) -> WifiAction {
    match value {
        "scan" => WifiAction::Scan,
        "capture" => WifiAction::Capture,
        "deauth" => WifiAction::Deauth,
        "wps" => WifiAction::Wps,
        "mac-change" => WifiAction::MacChange,
        other => panic!("unknown action {other}"),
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

fn expected_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for phase in PHASES {
        for event in EVENTS {
            let next = advance_phase(parse_phase(phase), parse_event(event));
            lines.push(format!("phase={phase},{event}={}", phase_text(next)));
        }
    }
    for has_adapter in [false, true] {
        for monitor_proven in [false, true] {
            for injection_proven in [false, true] {
                for ap_proven in [false, true] {
                    let capabilities =
                        capability_matrix(has_adapter, monitor_proven, injection_proven, ap_proven);
                    for action in ACTIONS {
                        for mode in MODES {
                            let allowed = action_allowed(
                                parse_action(action),
                                &capabilities,
                                parse_mode(mode),
                            );
                            lines.push(format!(
                                "cap={},{},{},{},{},{}={}",
                                bool_text(has_adapter),
                                bool_text(monitor_proven),
                                bool_text(injection_proven),
                                bool_text(ap_proven),
                                action,
                                mode,
                                bool_text(allowed)
                            ));
                        }
                    }
                }
            }
        }
    }
    for shared in [false, true] {
        for has_adapter in [false, true] {
            for monitor_proven in [false, true] {
                for injection_proven in [false, true] {
                    let capabilities =
                        capability_matrix(has_adapter, monitor_proven, injection_proven, false);
                    let allowed = shared_mac_change_allowed(shared, &capabilities);
                    lines.push(format!(
                        "sharedMac={},{},{},{}={}",
                        bool_text(shared),
                        bool_text(has_adapter),
                        bool_text(monitor_proven),
                        bool_text(injection_proven),
                        bool_text(allowed)
                    ));
                }
            }
        }
    }
    lines
}

#[test]
fn the_lean_wifi_model_agrees_with_the_rust_policy() {
    let Some(lean) = find_lean() else {
        println!(
            "wifi-model differential: SKIP because no Lean 4 toolchain was found; install Lean and rerun"
        );
        return;
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf();
    let output = Command::new(&lean)
        .current_dir(&root)
        .args(["--run", "proofs/WifiModel.lean"])
        .output()
        .expect("run Lean wifi model");
    assert!(
        output.status.success(),
        "Lean wifi model failed: {}",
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
fn wifi_model_vectors_are_non_empty_and_include_the_proven_cases() {
    let lines = expected_lines();
    assert_eq!(lines.len(), 80 + 240 + 16);
    assert!(lines.contains(&"phase=host,start=preparing".to_string()));
    assert!(lines.contains(&"phase=monitor,stop=stopping".to_string()));
    assert!(lines.contains(&"phase=recovering,run=recovering".to_string()));
    assert!(lines.contains(&"phase=recovering,recover=recovering".to_string()));
    assert!(lines.contains(&"phase=restoring,restored=host".to_string()));
    assert!(lines.contains(&"cap=true,true,true,false,deauth,safe=false".to_string()));
    assert!(lines.contains(&"cap=true,true,true,false,deauth,intrusive=false".to_string()));
    assert!(lines.contains(&"cap=true,true,true,false,deauth,destructive=true".to_string()));
    assert!(lines.contains(&"cap=true,true,false,false,capture,safe=true".to_string()));
    assert!(lines.contains(&"cap=true,false,false,false,capture,safe=false".to_string()));
    assert!(lines.contains(&"cap=true,false,false,false,scan,safe=true".to_string()));
    assert!(lines.contains(&"cap=true,true,false,false,deauth,destructive=false".to_string()));
    assert!(lines.contains(&"sharedMac=true,true,true,true=true".to_string()));
    assert!(lines.contains(&"sharedMac=true,true,true,false=false".to_string()));
    let _ = WifiCapabilities {
        managed: false,
        monitor: false,
        injection: false,
        ap: false,
    };
}

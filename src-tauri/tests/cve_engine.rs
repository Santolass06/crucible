mod common;

use std::collections::HashMap;

use crucible_lib::SafetyMode;
use crucible_lib::cve::{CvePack, embedded_pack, run_variant, run_variant_guarded};
use crucible_lib::storage::CveStatus;

use common::{
    Fixture, FixtureServer, RawServer, Route, SilentServer, load_fixture, synthetic_fixture,
    synthetic_pack,
};

fn mode_variants() -> Vec<(&'static str, &'static str, Option<&'static str>)> {
    vec![
        ("safe", "safe", None),
        ("intrusive", "intrusive", None),
        (
            "destructive",
            "destructive",
            Some("Synthetic availability warning."),
        ),
    ]
}

fn synthetic() -> CvePack {
    CvePack::parse(&synthetic_pack(&mode_variants(), 5000)).expect("synthetic pack")
}

#[test]
fn every_curated_entry_classifies_vulnerable_patched_and_ambiguous_fixtures() {
    let pack = embedded_pack().expect("embedded pack");
    for entry in &pack.entries {
        for variant in &entry.variants {
            for (case, fixture_path, expected, confidence) in [
                (
                    "vulnerable",
                    &entry.fixtures.vulnerable,
                    CveStatus::Vulnerable,
                    "confirmed",
                ),
                (
                    "patched",
                    &entry.fixtures.patched,
                    CveStatus::Safe,
                    "confirmed",
                ),
                (
                    "ambiguous",
                    &entry.fixtures.ambiguous,
                    CveStatus::Unknown,
                    "unknown",
                ),
            ] {
                let fixture = load_fixture(fixture_path);
                let server = FixtureServer::start(fixture);
                let result =
                    run_variant(pack, &entry.id, &variant.id, &server.target(), variant.mode)
                        .expect("run fixture");
                assert_eq!(
                    result.status, expected,
                    "{} {} {}: {:?}",
                    entry.id, variant.id, case, result.reason
                );
                assert_eq!(
                    result.confidence.as_str(),
                    confidence,
                    "{} {} {}",
                    entry.id,
                    variant.id,
                    case
                );
                assert_eq!(result.evidence.requests_sent, 2);
                assert!(
                    result
                        .evidence
                        .body_sha256
                        .as_deref()
                        .is_some_and(|hash| hash.len() == 64),
                    "{} {} {} has no evidence hash",
                    entry.id,
                    variant.id,
                    case
                );
                assert!(
                    !serde_json::to_string(&result.evidence)
                        .expect("evidence json")
                        .contains("root:"),
                    "evidence leaked a body marker"
                );
            }
        }
    }
}

#[test]
fn the_mode_gate_refuses_before_opening_a_socket() {
    let pack = synthetic();
    let server = FixtureServer::start(synthetic_fixture());
    for (variant, mode) in [
        ("intrusive", SafetyMode::Safe),
        ("destructive", SafetyMode::Safe),
        ("destructive", SafetyMode::Intrusive),
    ] {
        let error = run_variant(&pack, "TEST-2026-0001", variant, &server.target(), mode)
            .expect_err("mode gate");
        assert!(error.message.contains("requires"), "{}", error.message);
    }
    assert_eq!(server.connections(), 0);

    let safe = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("safe run");
    assert_eq!(safe.status, CveStatus::Vulnerable);
    assert_eq!(server.connections(), 2);

    let intrusive = run_variant(
        &pack,
        "TEST-2026-0001",
        "intrusive",
        &server.target(),
        SafetyMode::Intrusive,
    )
    .expect("intrusive run");
    assert_eq!(intrusive.status, CveStatus::Vulnerable);
    assert_eq!(server.connections(), 4);

    let destructive = run_variant(
        &pack,
        "TEST-2026-0001",
        "destructive",
        &server.target(),
        SafetyMode::Destructive,
    )
    .expect("destructive run");
    assert_eq!(destructive.status, CveStatus::Vulnerable);
    assert_eq!(server.connections(), 6);
}

#[test]
fn lowering_the_mode_between_baseline_and_probe_stops_the_probe() {
    let pack = synthetic();
    let server = FixtureServer::start(synthetic_fixture());
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let live = || {
        if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            SafetyMode::Destructive
        } else {
            SafetyMode::Safe
        }
    };
    let result = run_variant_guarded(
        &pack,
        "TEST-2026-0001",
        "destructive",
        &server.target(),
        SafetyMode::Destructive,
        &live,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Skipped);
    assert_eq!(result.confidence.as_str(), "unknown");
    assert_eq!(result.reason, "mode_changed");
    assert_eq!(result.evidence.requests_sent, 1);
    assert_eq!(server.connections(), 1);
}

#[test]
fn redirects_are_not_followed() {
    let pack = synthetic();
    let fixture = Fixture {
        description: "A redirect on the probe path.".to_string(),
        routes: vec![
            Route {
                path: "/baseline".to_string(),
                status: 200,
                headers: HashMap::new(),
                body: "fixture".to_string(),
            },
            Route {
                path: "/probe".to_string(),
                status: 302,
                headers: HashMap::from([("location".to_string(), "/redirected".to_string())]),
                body: String::new(),
            },
        ],
        default: None,
    };
    let server = FixtureServer::start(fixture);
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.evidence.requests_sent, 2);
    assert_eq!(server.connections(), 2);
}

#[test]
fn a_timeout_is_unknown_never_safe() {
    let pack = CvePack::parse(&synthetic_pack(&mode_variants(), 500)).expect("pack");
    let server = SilentServer::start();
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.confidence.as_str(), "unknown");
    assert_eq!(result.reason, "baseline_timeout");
    assert_eq!(result.evidence.requests_sent, 0);
    assert_eq!(server.connections(), 1);
}

#[test]
fn an_oversized_response_is_unknown() {
    let pack = synthetic();
    let fixture = Fixture {
        description: "An oversized baseline response.".to_string(),
        routes: vec![Route {
            path: "/baseline".to_string(),
            status: 200,
            headers: HashMap::new(),
            body: "x".repeat(300 * 1024),
        }],
        default: None,
    };
    let server = FixtureServer::start(fixture);
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "baseline_too_large");
    assert_eq!(result.evidence.requests_sent, 0);
    assert_eq!(server.connections(), 1);
}

#[test]
fn a_baseline_mismatch_stops_before_the_probe() {
    let pack = synthetic();
    let fixture = Fixture {
        description: "A baseline that is not the expected product.".to_string(),
        routes: vec![Route {
            path: "/baseline".to_string(),
            status: 500,
            headers: HashMap::new(),
            body: "not the fixture".to_string(),
        }],
        default: None,
    };
    let server = FixtureServer::start(fixture);
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "baseline_mismatch");
    assert_eq!(result.evidence.requests_sent, 1);
    assert_eq!(result.evidence.baseline_status, Some(500));
    assert_eq!(result.evidence.probe_status, None);
    assert_eq!(server.connections(), 1);
}

#[test]
fn a_baseline_that_already_matches_the_vulnerable_probe_is_unknown() {
    let pack = synthetic();
    let fixture = Fixture {
        description: "The baseline already exposes the vulnerable marker.".to_string(),
        routes: vec![Route {
            path: "/baseline".to_string(),
            status: 200,
            headers: HashMap::new(),
            body: "fixture vulnerable".to_string(),
        }],
        default: None,
    };
    let server = FixtureServer::start(fixture);
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "baseline_already_exposed");
    assert_eq!(result.evidence.requests_sent, 1);
    assert_eq!(server.connections(), 1);
}

#[test]
fn a_truncated_content_length_response_is_unknown() {
    let pack = synthetic();
    let server = RawServer::start("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfixture");
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "baseline_invalid_response");
    assert_eq!(result.evidence.requests_sent, 0);
}

#[test]
fn a_truncated_chunked_response_is_unknown() {
    let pack = synthetic();
    let server = RawServer::start("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfixt");
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "baseline_invalid_response");
}

#[test]
fn a_complete_chunked_baseline_is_decoded() {
    let pack = synthetic();
    let server = RawServer::start(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfixture\r\n0\r\n\r\n",
    );
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.evidence.baseline_status, Some(200));
    assert_eq!(result.evidence.probe_status, Some(200));
    assert_eq!(result.evidence.requests_sent, 2);
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "probe_no_match");
}

#[test]
fn a_malformed_http_response_is_unknown() {
    let pack = synthetic();
    let server = RawServer::start("definitely not HTTP\r\n\r\n");
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "baseline_invalid_response");
}

#[test]
fn a_forbidden_probe_is_unknown_not_safe() {
    let pack = synthetic();
    let fixture = Fixture {
        description: "A WAF or patched front end blocks the probe with 403.".to_string(),
        routes: vec![
            Route {
                path: "/baseline".to_string(),
                status: 200,
                headers: HashMap::new(),
                body: "fixture".to_string(),
            },
            Route {
                path: "/probe".to_string(),
                status: 403,
                headers: HashMap::new(),
                body: "blocked".to_string(),
            },
        ],
        default: None,
    };
    let server = FixtureServer::start(fixture);
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Unknown);
    assert_eq!(result.reason, "probe_no_match");
}

#[test]
fn a_fixed_negative_response_is_safe_with_confirmed_confidence() {
    let pack = synthetic();
    let fixture = Fixture {
        description: "A fixed target rejects the probe.".to_string(),
        routes: vec![
            Route {
                path: "/baseline".to_string(),
                status: 200,
                headers: HashMap::new(),
                body: "fixture".to_string(),
            },
            Route {
                path: "/probe".to_string(),
                status: 404,
                headers: HashMap::new(),
                body: "not found".to_string(),
            },
        ],
        default: None,
    };
    let server = FixtureServer::start(fixture);
    let result = run_variant(
        &pack,
        "TEST-2026-0001",
        "safe",
        &server.target(),
        SafetyMode::Safe,
    )
    .expect("run");
    assert_eq!(result.status, CveStatus::Safe);
    assert_eq!(result.confidence.as_str(), "confirmed");
    assert_eq!(result.reason, "fixed_behavior");
    assert_eq!(result.evidence.requests_sent, 2);
}

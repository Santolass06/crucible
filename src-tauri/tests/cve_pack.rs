mod common;

use std::collections::HashSet;

use crucible_lib::SafetyMode;
use crucible_lib::cve::{CveGate, CvePack, embedded_pack, probe::parse_target};
use serde_json::{Value, json};

use common::synthetic_pack;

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

fn parse_value(pack: &str) -> Value {
    serde_json::from_str(pack).expect("parse synthetic pack as JSON")
}

fn parse_mutated(mutator: impl FnOnce(&mut Value)) -> Result<CvePack, String> {
    let mut value = parse_value(&synthetic_pack(&mode_variants(), 5000));
    mutator(&mut value);
    CvePack::parse(&value.to_string()).map_err(|error| error.message)
}

#[test]
fn embedded_pack_has_the_first_curated_entries() {
    let pack = embedded_pack().expect("embedded pack");
    assert_eq!(pack.schema, "crucible.cve-pack/v1");
    assert_eq!(pack.entries.len(), 12);
    assert!(pack.entries_sha256.len() == 64);
    let ids: HashSet<&str> = pack.entries.iter().map(|entry| entry.id.as_str()).collect();
    for expected in [
        "CVE-2017-7921",
        "CVE-2024-27198",
        "CVE-2023-51467",
        "CVE-2024-1709",
        "CVE-2021-41773",
        "CVE-2025-34065",
        "CVE-2018-10561",
        "CVE-2024-3080",
        "CVE-2020-25078",
        "CVE-2024-35341",
        "CVE-2020-36963",
        "CVE-2020-35391",
    ] {
        assert!(ids.contains(expected), "missing {expected}");
    }
    for entry in &pack.entries {
        assert!(
            entry
                .variants
                .iter()
                .any(|variant| variant.mode == SafetyMode::Safe),
            "{} has no safe variant",
            entry.id
        );
        for fixture in [
            &entry.fixtures.vulnerable,
            &entry.fixtures.patched,
            &entry.fixtures.ambiguous,
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("content")
                .join("cve-pack")
                .join(fixture);
            assert!(path.is_file(), "missing fixture {}", path.display());
        }
    }
}

#[test]
fn filtered_keeps_only_variants_the_current_mode_allows() {
    let pack = CvePack::parse(&synthetic_pack(&mode_variants(), 5000)).expect("pack");
    let safe = pack.filtered(SafetyMode::Safe);
    assert_eq!(safe.entries.len(), 1);
    assert_eq!(safe.entries[0].variants.len(), 1);
    assert_eq!(safe.entries[0].variants[0].mode, SafetyMode::Safe);

    let intrusive = pack.filtered(SafetyMode::Intrusive);
    assert_eq!(intrusive.entries[0].variants.len(), 2);
    assert_eq!(
        intrusive.entries[0]
            .variants
            .iter()
            .map(|variant| variant.mode)
            .collect::<Vec<_>>(),
        vec![SafetyMode::Safe, SafetyMode::Intrusive]
    );

    let destructive = pack.filtered(SafetyMode::Destructive);
    assert_eq!(destructive.entries[0].variants.len(), 3);
}

#[test]
fn an_entry_without_a_visible_variant_is_hidden() {
    let mut value = parse_value(&synthetic_pack(&mode_variants(), 5000));
    let mut second = value["entries"][0].clone();
    second["id"] = json!("TEST-2026-0002");
    second["title"] = json!("Destructive-only synthetic entry");
    let destructive = value["entries"][0]["variants"][2].clone();
    second["variants"] = json!([destructive]);
    value["entries"]
        .as_array_mut()
        .expect("entries array")
        .push(second);
    let pack = CvePack::parse(&value.to_string()).expect("pack");

    assert_eq!(pack.filtered(SafetyMode::Safe).entries.len(), 1);
    assert_eq!(pack.filtered(SafetyMode::Intrusive).entries.len(), 1);
    assert_eq!(pack.filtered(SafetyMode::Destructive).entries.len(), 2);
}

#[test]
fn destructive_without_a_warning_is_rejected() {
    let pack = synthetic_pack(
        &[("safe", "safe", None), ("destructive", "destructive", None)],
        5000,
    );
    let error = CvePack::parse(&pack).expect_err("destructive without warning");
    assert!(
        error.message.contains("needs a warning"),
        "{}",
        error.message
    );
}

#[test]
fn a_warning_on_a_non_destructive_variant_is_rejected() {
    let pack = synthetic_pack(
        &[("intrusive", "intrusive", Some("Misplaced warning."))],
        5000,
    );
    let error = CvePack::parse(&pack).expect_err("intrusive warning");
    assert!(
        error.message.contains("only destructive variants"),
        "{}",
        error.message
    );
}

#[test]
fn request_methods_paths_and_headers_are_restricted() {
    let post = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["baseline"]["method"] = json!("POST");
    });
    assert!(post.is_err());

    let crlf = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["baseline"]["path"] =
            json!("/system%0d%0aHost:%20evil");
    });
    let error = crlf.expect_err("CRLF path");
    assert!(error.contains("rejected sequence"), "{error}");

    let header = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["baseline"]["headers"] =
            json!([{"name": "Host", "value": "evil.example"}]);
    });
    let error = header.expect_err("engine header");
    assert!(error.contains("engine-owned"), "{error}");

    let user_agent = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["baseline"]["headers"] =
            json!([{"name": "User-Agent", "value": "custom"}]);
    });
    let error = user_agent.expect_err("engine header");
    assert!(error.contains("engine-owned"), "{error}");

    let task = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["baseline"]["path"] =
            json!("/webtools/control/ProgramExport");
    });
    let error = task.expect_err("banned path");
    assert!(error.contains("does not probe"), "{error}");

    let encoded_task = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["baseline"]["path"] =
            json!("/webtools/control/%50rogramExport");
    });
    let error = encoded_task.expect_err("encoded banned path");
    assert!(error.contains("decodes to an endpoint"), "{error}");

    let encoded_space = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["baseline"]["path"] =
            json!("/path%20with%20space");
    });
    let error = encoded_space.expect_err("encoded space");
    assert!(error.contains("decodes to a rejected character"), "{error}");
}

#[test]
fn matchers_need_a_condition_and_valid_statuses() {
    let empty = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["expect"] = json!({});
    });
    let error = empty.expect_err("empty matcher");
    assert!(error.contains("at least one condition"), "{error}");

    let status = parse_mutated(|value| {
        value["entries"][0]["variants"][0]["probe"]["expect"]["status"] = json!([99]);
    });
    let error = status.expect_err("bad status");
    assert!(error.contains("status list is invalid"), "{error}");
}

#[test]
fn ranks_urls_fixtures_and_versions_are_validated() {
    let rank = parse_mutated(|value| {
        value["entries"][0]["market"]["rankScore"] = json!(99);
    });
    assert!(rank.is_err());

    let userinfo = parse_mutated(|value| {
        value["entries"][0]["references"][0]["url"] = json!("https://user:pass@example.com/x");
    });
    let error = userinfo.expect_err("userinfo URL");
    assert!(error.contains("userinfo"), "{error}");

    let scheme = parse_mutated(|value| {
        value["entries"][0]["references"][0]["url"] = json!("file:///etc/passwd");
    });
    assert!(scheme.is_err());

    let fixture = parse_mutated(|value| {
        value["entries"][0]["fixtures"]["vulnerable"] = json!("../escape.json");
    });
    let error = fixture.expect_err("fixture traversal");
    assert!(error.contains("fixture path is invalid"), "{error}");

    let newer = parse_mutated(|value| {
        value["minAppVersion"] = json!("9.9.9");
    });
    let error = newer.expect_err("future pack");
    assert!(error.contains("requires app"), "{error}");

    let huge = parse_mutated(|value| {
        value["minAppVersion"] = json!("999999999999999999999.0.0");
    });
    let error = huge.expect_err("oversized version part");
    assert!(error.contains("minimum app version is invalid"), "{error}");
}

#[test]
fn duplicate_entry_ids_are_rejected() {
    let mut value = parse_value(&synthetic_pack(&mode_variants(), 5000));
    let duplicate = value["entries"][0].clone();
    value["entries"]
        .as_array_mut()
        .expect("entries array")
        .push(duplicate);
    let error = CvePack::parse(&value.to_string()).expect_err("duplicate id");
    assert!(
        error.message.contains("duplicate entry id"),
        "{}",
        error.message
    );
}

#[test]
fn target_parser_accepts_only_ipv4_with_an_optional_port() {
    for target in ["192.168.1.10", "192.168.1.10:8080", "127.0.0.1:1"] {
        assert!(parse_target(target).is_ok(), "{target} should parse");
    }
    for target in [
        "",
        "http://192.168.1.10",
        "192.168.1.10/path",
        "user@192.168.1.10",
        "[::1]:80",
        "192.168.1.10:0",
        "192.168.1.10:65536",
        "host.local",
        "192.168.1.10:80:90",
        "192.168.1.10 80",
    ] {
        assert!(parse_target(target).is_err(), "{target} should fail");
    }
    let default = parse_target("192.168.1.10").expect("default port");
    assert_eq!(default.display, "192.168.1.10");
    let explicit = parse_target("192.168.1.10:8080").expect("explicit port");
    assert_eq!(explicit.display, "192.168.1.10:8080");
}

#[test]
fn the_gate_allows_one_check_at_a_time() {
    let gate = CveGate::default();
    let first = gate.try_start().expect("first check");
    assert!(gate.try_start().is_none());
    drop(first);
    assert!(gate.try_start().is_some());
}

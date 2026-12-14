use crucible_lib::nuclei::{NucleiPlan, parse_jsonl, plan, validate_job_args};

const NEWEST_LINE: &str = r#"{"template-id":"cve-2026-0002","info":{"name":"Newest finding","severity":"HIGH","description":"newest description","reference":"https://ref.example/2"},"host":"https://target.example","matched_at":"https://target.example/b","timestamp":"2026-12-14T09:00:00Z"}"#;
const OLDEST_LINE: &str = r#"{"template-id":"cve-2026-0001","info":{"name":"Oldest finding","severity":"medium","description":"oldest description","reference":["https://ref.example/1"]},"host":"https://target.example","matched-at":"https://target.example/a","timestamp":"2026-12-01T09:00:00Z"}"#;
const OLDEST_DUPLICATE_LINE: &str = r#"{"template-id":"cve-2026-0001","info":{"name":"Oldest finding","severity":"medium"},"host":"https://target.example","matched-at":"https://target.example/a","timestamp":"2026-12-01T09:00:00Z"}"#;

fn severity_csv(plan: &NucleiPlan) -> &str {
    plan.args
        .windows(2)
        .find(|pair| pair[0] == "-severity")
        .map(|pair| pair[1].as_str())
        .expect("severity argument")
}

fn default_args(target: &str) -> Vec<String> {
    vec![
        "-jsonl".to_string(),
        "-silent".to_string(),
        "-no-interactsh".to_string(),
        "-disable-update-check".to_string(),
        "-severity".to_string(),
        "info,low,medium,high,critical".to_string(),
        "-u".to_string(),
        target.to_string(),
    ]
}

#[test]
fn plan_accepts_urls_hosts_and_ip_addresses() {
    let targets = [
        "https://example.com",
        "http://example.com/path?query=1#fragment",
        "http://93.184.216.34",
        "example.com",
        "example.com:8080",
        "example.com.",
        "localhost",
        "127.0.0.1",
        "[::1]:443",
        "::1",
        "fe80::1%eth0",
        "https://[2001:db8::1]/path",
    ];

    for target in targets {
        let planned = plan(target, &[]).expect(target);
        assert_eq!(planned.target, target);
        assert_eq!(planned.args, default_args(target));
    }
}

#[test]
fn plan_rejects_malformed_targets() {
    let targets = [
        "",
        " ",
        "http://",
        "https://",
        "http:///path",
        "http://exa mple.com",
        "http://example.com\npath",
        "http://example.com\0",
        "http://example.com\u{7f}",
        "ftp://example.com",
        "example.com/path",
        "999.1.1.1",
        "1.2.3",
        "http://example.com:0",
        "http://example.com:70000",
        "http://example.com:abc",
        "http://example.com:",
        "http://-example.com",
        "http://example..com",
        "http://[::1",
        "-u",
        "café.example",
        "javascript:alert(1)",
    ];

    for target in targets {
        assert!(plan(target, &[]).is_err(), "accepted target {target:?}");
    }
}

#[test]
fn plan_accepts_the_maximum_target_length_and_rejects_longer() {
    let prefix = "https://example.com/";
    let maximum = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
    let too_long = format!("{prefix}{}", "a".repeat(2049 - prefix.len()));

    assert_eq!(maximum.chars().count(), 2048);
    plan(&maximum, &[]).expect("maximum target length");
    assert!(plan(&too_long, &[]).is_err());
}

#[test]
fn plan_defaults_to_every_severity_in_canonical_order() {
    let planned = plan("https://example.com", &[]).expect("plan");
    assert_eq!(severity_csv(&planned), "info,low,medium,high,critical");
}

#[test]
fn plan_filters_and_dedupes_severities_in_canonical_order() {
    let severities = vec![
        "high".to_string(),
        "info".to_string(),
        "HIGH".to_string(),
        "high".to_string(),
    ];
    let planned = plan("https://example.com", &severities).expect("plan");
    assert_eq!(severity_csv(&planned), "info,high");

    let all_out_of_order = vec![
        "critical".to_string(),
        "low".to_string(),
        "medium".to_string(),
        "info".to_string(),
        "high".to_string(),
    ];
    let planned = plan("https://example.com", &all_out_of_order).expect("plan");
    assert_eq!(severity_csv(&planned), "info,low,medium,high,critical");
}

#[test]
fn plan_rejects_unknown_or_empty_severities() {
    for severities in [
        vec!["bogus".to_string()],
        vec![String::new()],
        vec!["medium".to_string(), "unknown".to_string()],
    ] {
        assert!(
            plan("https://example.com", &severities).is_err(),
            "accepted severities {severities:?}"
        );
    }
}

#[test]
fn plan_keeps_the_target_as_one_argv_element() {
    let target = "https://example.com/a;rm-rf-/";
    let planned = plan(target, &[]).expect("plan");
    assert_eq!(planned.args.last().map(String::as_str), Some(target));
    assert_eq!(
        planned
            .args
            .iter()
            .filter(|argument| *argument == target)
            .count(),
        1
    );
    assert!(planned.args.iter().all(|argument| argument != "-o"));
}

#[test]
fn parser_keeps_distinct_findings_and_skips_malformed_and_duplicate_lines() {
    let fixture = [
        OLDEST_LINE,
        "not json at all",
        NEWEST_LINE,
        OLDEST_DUPLICATE_LINE,
        "[]",
        "null",
        r#"{"info":{"name":"missing id"},"host":"h","matched-at":"m"}"#,
        r#"{"template-id":"missing-host","info":{"name":"x"},"matched-at":"m"}"#,
        r#"{"template-id":"missing-match","info":{"name":"x"},"host":"h"}"#,
    ]
    .join("\n");

    let findings = parse_jsonl(&fixture);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].template_id, "cve-2026-0002");
    assert_eq!(findings[0].name, "Newest finding");
    assert_eq!(findings[0].severity, "high");
    assert_eq!(findings[0].host, "https://target.example");
    assert_eq!(findings[0].matched_at, "https://target.example/b");
    assert_eq!(findings[0].description, "newest description");
    assert_eq!(findings[0].references, vec!["https://ref.example/2"]);
    assert_eq!(findings[0].timestamp, "2026-12-14T09:00:00Z");

    assert_eq!(findings[1].template_id, "cve-2026-0001");
    assert_eq!(findings[1].severity, "medium");
    assert_eq!(findings[1].references, vec!["https://ref.example/1"]);
}

#[test]
fn parser_defaults_missing_metadata_and_normalizes_severity() {
    let findings = parse_jsonl(r#"{"template-id":"no-info","host":"h","matched-at":"/no-info"}"#);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].name, "no-info");
    assert_eq!(findings[0].severity, "unknown");
    assert_eq!(findings[0].description, "");
    assert!(findings[0].references.is_empty());
    assert_eq!(findings[0].timestamp, "");

    let findings = parse_jsonl(
        r#"{"template-id":"odd","info":{"severity":"WeIrD","name":42,"reference":42},"host":"h","matched-at":"/odd"}"#,
    );
    assert_eq!(findings[0].severity, "unknown");
    assert_eq!(findings[0].name, "odd");
    assert!(findings[0].references.is_empty());
}

#[test]
fn parser_dedupes_by_template_host_and_matched_at_triple() {
    let text = [
        r#"{"template-id":"t","host":"h","matched-at":"/a","info":{"name":"first"}}"#,
        r#"{"template-id":"t","host":"h","matched-at":"/a","info":{"name":"duplicate"}}"#,
        r#"{"template-id":"t","host":"h","matched-at":"/b","info":{"name":"different match"}}"#,
        r#"{"template-id":"t","host":"other","matched-at":"/a","info":{"name":"different host"}}"#,
        r#"{"template-id":"other","host":"h","matched-at":"/a","info":{"name":"different template"}}"#,
    ]
    .join("\n");

    let findings = parse_jsonl(&text);
    let names: Vec<&str> = findings
        .iter()
        .map(|finding| finding.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "first",
            "different match",
            "different host",
            "different template"
        ]
    );
}

#[test]
fn parser_orders_newest_first_and_keeps_input_order_on_timestamp_ties() {
    let text = [
        r#"{"template-id":"older","host":"h","matched-at":"/older","timestamp":"2026-12-01T00:00:00Z"}"#,
        r#"{"template-id":"newer","host":"h","matched-at":"/newer","timestamp":"2026-12-14T00:00:00Z"}"#,
        r#"{"template-id":"tie-a","host":"h","matched-at":"/tie-a","timestamp":"2026-12-10T00:00:00Z"}"#,
        r#"{"template-id":"tie-b","host":"h","matched-at":"/tie-b","timestamp":"2026-12-10T00:00:00Z"}"#,
        r#"{"template-id":"undated","host":"h","matched-at":"/undated"}"#,
    ]
    .join("\n");

    let findings = parse_jsonl(&text);
    let ids: Vec<&str> = findings
        .iter()
        .map(|finding| finding.template_id.as_str())
        .collect();
    assert_eq!(ids, ["newer", "tie-a", "tie-b", "older", "undated"]);
}

#[test]
fn parser_caps_lines_fields_references_and_input() {
    let lines: Vec<String> = (0..10_050)
        .map(|index| {
            format!(
                r#"{{"template-id":"t-{index}","info":{{"name":"name","severity":"low"}},"host":"h","matched-at":"/m-{index}","timestamp":"2026-12-14T00:00:00Z"}}"#
            )
        })
        .collect();
    assert_eq!(parse_jsonl(&lines.join("\n")).len(), 10_000);

    let long_field = "a".repeat(5_000);
    let references: Vec<String> = (0..20)
        .map(|index| format!(r#""https://ref.example/{index}""#))
        .collect();
    let line = format!(
        r#"{{"template-id":"capped","info":{{"name":"{long_field}","description":"{long_field}","reference":[{}]}},"host":"h","matched-at":"/capped"}}"#,
        references.join(",")
    );
    let findings = parse_jsonl(&line);
    assert_eq!(findings[0].name.len(), 4_096);
    assert_eq!(findings[0].description.len(), 4_096);
    assert_eq!(findings[0].references.len(), 16);
    assert_eq!(findings[0].references[15], "https://ref.example/15");

    let valid_line = r#"{"template-id":"after-cap","host":"h","matched-at":"/after-cap"}"#;
    let mut after_cap = " ".repeat(4 * 1024 * 1024);
    after_cap.push('\n');
    after_cap.push_str(valid_line);
    assert!(parse_jsonl(&after_cap).is_empty());

    let mut before_cap = valid_line.to_string();
    before_cap.push('\n');
    before_cap.push_str(&" ".repeat(4 * 1024 * 1024));
    assert_eq!(parse_jsonl(&before_cap).len(), 1);
}

#[test]
fn parser_never_panics_on_malformed_json() {
    let inputs = [
        "",
        "\n\n",
        "{",
        "[]",
        "\"text\"",
        "42",
        "null",
        r#"{"template-id":42}"#,
        r#"{"template-id":"t","info":[]}"#,
        r#"{"template-id":"t","info":{"name":42,"severity":42,"reference":42},"host":"h","matched-at":"m"}"#,
        r#"{"template-id":"t","info":{"reference":[42,null,{}]},"host":"h","matched-at":"m"}"#,
        r#"{"template-id":"t","host":"h","matched-at":"m","timestamp":null}"#,
    ];

    for input in inputs {
        let findings = parse_jsonl(input);
        assert!(findings.len() <= 1);
    }
}

#[test]
fn findings_and_plans_serialize_camel_case_for_the_frontend() {
    let finding = parse_jsonl(NEWEST_LINE)
        .into_iter()
        .next()
        .expect("finding");
    let value = serde_json::to_value(&finding).expect("serialize finding");
    for key in [
        "templateId",
        "name",
        "severity",
        "host",
        "matchedAt",
        "description",
        "references",
        "timestamp",
    ] {
        assert!(value.get(key).is_some(), "missing {key}");
    }
    assert!(value.get("template_id").is_none());
    assert!(value.get("matched_at").is_none());
    assert!(value["references"].is_array());

    let planned = plan("https://example.com", &[]).expect("plan");
    let value = serde_json::to_value(&planned).expect("serialize plan");
    assert_eq!(value["target"], "https://example.com");
    assert!(value["args"].is_array());
    assert_eq!(value["args"].as_array().map(Vec::len), Some(8));
}

#[test]
fn plan_rejects_userinfo_and_enforces_job_argv() {
    assert!(plan("https://user:pass@example.com:8443/app", &[]).is_err());
    let planned = plan("https://example.com", &[]).expect("plan");
    validate_job_args(&planned.args).expect("planned args");
    assert!(
        validate_job_args(&[
            "-t".to_string(),
            "template.yaml".to_string(),
            "-u".to_string(),
            "https://example.com".to_string(),
        ])
        .is_err()
    );
    assert!(validate_job_args(&["-jsonl".to_string(), "-silent".to_string()]).is_err());
}

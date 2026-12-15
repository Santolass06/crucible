use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crucible_lib::SafetyMode;
use crucible_lib::arsenal_templates::{
    ArsenalTemplate, authorize_run, embedded_templates, find_template, prepare_run, resolve,
    templates,
};
use crucible_lib::nmap::validate_job_args;
use crucible_lib::storage::{ArsenalRunRecord, Store};
use serde_json::{Value, json};

fn values(ip: &str, port: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("IP".to_string(), ip.to_string()),
        ("PORT".to_string(), port.to_string()),
    ])
}

fn template_json() -> Value {
    json!({
        "schema": "crucible.arsenal/v1",
        "id": "fixture-check",
        "name": "Fixture check",
        "description": "Fixture template used by tests.",
        "mode": "safe",
        "command": "nmap",
        "args": ["-sT", "-Pn", "-p", "{PORT}", "{IP}"],
        "variables": ["IP", "PORT"],
        "requires": ["nmap"],
        "risk": "read-only",
        "timeoutMs": 60000,
        "references": ["https://example.invalid/reference"]
    })
}

#[test]
fn embedded_templates_are_valid_and_cover_ip_and_port() {
    let embedded = embedded_templates().expect("embedded templates");
    let loaded = templates().expect("templates");
    assert_eq!(embedded.len(), 2);
    assert_eq!(loaded, embedded);

    let template = find_template("tcp-port-check").expect("tcp template");
    assert_eq!(template.mode, SafetyMode::Safe);
    assert_eq!(template.command, "nmap");
    assert_eq!(template.variables, vec!["IP", "PORT"]);
    assert!(template.args.iter().any(|argument| argument == "{IP}"));
    assert!(template.args.iter().any(|argument| argument == "{PORT}"));

    let plan = resolve(template, &values("127.0.0.1", "18080")).expect("resolved plan");
    assert_eq!(plan.template_id, "tcp-port-check");
    assert_eq!(plan.tool, "nmap");
    assert!(plan.args.contains(&"127.0.0.1".to_string()));
    assert!(plan.args.contains(&"18080".to_string()));
    assert!(plan.args.iter().all(|argument| !argument.contains('{')));
    validate_job_args(&plan.args).expect("plan passes job validation");

    let value = serde_json::to_value(template).expect("template json");
    for key in [
        "timeoutMs",
        "command",
        "args",
        "variables",
        "requires",
        "references",
        "risk",
        "mode",
    ] {
        assert!(value.get(key).is_some(), "missing {key}");
    }
    assert!(value.get("timeout_ms").is_none());
    let plan_value = serde_json::to_value(&plan).expect("plan json");
    assert!(plan_value.get("templateId").is_some());
    assert!(plan_value.get("requiredMode").is_none());
}

#[test]
fn malformed_templates_are_rejected() {
    let base = template_json();
    ArsenalTemplate::parse(&base.to_string()).expect("valid fixture template");

    let cases: Vec<(&str, Value)> = vec![
        ("wrong schema", {
            let mut value = base.clone();
            value["schema"] = json!("crucible.arsenal/v2");
            value
        }),
        ("unknown command", {
            let mut value = base.clone();
            value["command"] = json!("sh");
            value["requires"] = json!(["sh"]);
            value
        }),
        ("unsupported placeholder", {
            let mut value = base.clone();
            value["args"] = json!(["-p", "{SHELL}", "{IP}"]);
            value
        }),
        ("unclosed placeholder", {
            let mut value = base.clone();
            value["args"] = json!(["-p", "{PORT", "{IP}"]);
            value
        }),
        ("unmatched brace", {
            let mut value = base.clone();
            value["args"] = json!(["-p", "{PORT}}", "{IP}"]);
            value
        }),
        ("variable list mismatch", {
            let mut value = base.clone();
            value["variables"] = json!(["IP"]);
            value
        }),
        ("duplicate variable", {
            let mut value = base.clone();
            value["variables"] = json!(["IP", "PORT", "PORT"]);
            value
        }),
        ("missing requires command", {
            let mut value = base.clone();
            value["requires"] = json!(["nuclei"]);
            value
        }),
        ("destructive without warning", {
            let mut value = base.clone();
            value["mode"] = json!("destructive");
            value
        }),
        ("empty references", {
            let mut value = base.clone();
            value["references"] = json!([]);
            value
        }),
        ("non-http reference", {
            let mut value = base.clone();
            value["references"] = json!(["file:///etc/passwd"]);
            value
        }),
        ("zero timeout", {
            let mut value = base.clone();
            value["timeoutMs"] = json!(0);
            value
        }),
        ("unknown field", {
            let mut value = base.clone();
            value["shell"] = json!(true);
            value
        }),
    ];
    for (label, value) in cases {
        assert!(
            ArsenalTemplate::parse(&value.to_string()).is_err(),
            "accepted malformed template: {label}"
        );
    }

    let mut destructive = base.clone();
    destructive["mode"] = json!("destructive");
    destructive["warning"] = json!("May disrupt the target.");
    let parsed =
        ArsenalTemplate::parse(&destructive.to_string()).expect("destructive with warning");
    assert_eq!(parsed.mode, SafetyMode::Destructive);
    assert!(parsed.warning.is_some());
}

#[test]
fn variable_values_are_validated_and_never_split_arguments() {
    let template = find_template("tcp-port-check").expect("template");
    for (ip, port) in [
        ("127.0.0.1;rm -rf /", "80"),
        ("localhost", "80"),
        ("999.1.1.1", "80"),
        ("127.0.0.1", "0"),
        ("127.0.0.1", "65536"),
        ("127.0.0.1", "abc"),
        ("127.0.0.1", "80\n"),
    ] {
        assert!(
            resolve(template, &values(ip, port)).is_err(),
            "accepted IP={ip:?} PORT={port:?}"
        );
    }
    assert!(resolve(template, &values("::1", "443")).is_ok());
    assert!(resolve(template, &values("127.0.0.1", " 443 ")).is_ok());

    let mut missing = values("127.0.0.1", "80");
    missing.remove("PORT");
    assert!(resolve(template, &missing).is_err());
    let mut extra = values("127.0.0.1", "80");
    extra.insert("USER".to_string(), "admin".to_string());
    assert!(resolve(template, &extra).is_err());

    let base = template_json();
    let generic = |args: Value, variables: Value| {
        let mut value = base.clone();
        value["args"] = args;
        value["variables"] = variables;
        ArsenalTemplate::parse(&value.to_string())
    };
    let mac_template =
        generic(json!(["-m", "{MAC}", "{MASK}"]), json!(["MAC", "MASK"])).expect("mac template");
    let plan = resolve(
        &mac_template,
        &BTreeMap::from([
            ("MAC".to_string(), "AA-BB-CC-DD-EE-FF".to_string()),
            ("MASK".to_string(), "24".to_string()),
        ]),
    )
    .expect("mac plan");
    assert_eq!(plan.args, vec!["-m", "aa:bb:cc:dd:ee:ff", "24"]);
    assert!(
        resolve(
            &mac_template,
            &BTreeMap::from([
                ("MAC".to_string(), "aa:bb:cc:dd:ee".to_string()),
                ("MASK".to_string(), "24".to_string()),
            ])
        )
        .is_err()
    );
    assert!(
        resolve(
            &mac_template,
            &BTreeMap::from([
                ("MAC".to_string(), "aa:bb:cc:dd:ee:ff".to_string()),
                ("MASK".to_string(), "33".to_string()),
            ])
        )
        .is_err()
    );

    let user_template = generic(json!(["-l", "{USER}"]), json!(["USER"])).expect("user template");
    let plan = resolve(
        &user_template,
        &BTreeMap::from([("USER".to_string(), "bob;id".to_string())]),
    )
    .expect("user plan");
    assert_eq!(plan.args, vec!["-l", "bob;id"]);
    let long_user = "a".repeat(65);
    for bad in ["", "bob smith", "-root", long_user.as_str()] {
        assert!(
            resolve(
                &user_template,
                &BTreeMap::from([("USER".to_string(), bad.to_string())])
            )
            .is_err(),
            "accepted USER={bad:?}"
        );
    }
}

#[test]
fn prepare_run_requires_confirmation_and_the_matching_safety_mode() {
    let intrinsive = {
        let mut value = template_json();
        value["mode"] = json!("intrusive");
        ArsenalTemplate::parse(&value.to_string()).expect("intrusive fixture")
    };
    let destructive = {
        let mut value = template_json();
        value["mode"] = json!("destructive");
        value["warning"] = json!("May disrupt the target.");
        ArsenalTemplate::parse(&value.to_string()).expect("destructive fixture")
    };
    assert!(authorize_run(&intrinsive, true, SafetyMode::Safe).is_err());
    assert!(authorize_run(&intrinsive, true, SafetyMode::Intrusive).is_ok());
    assert!(authorize_run(&intrinsive, true, SafetyMode::Destructive).is_ok());
    assert!(authorize_run(&destructive, true, SafetyMode::Intrusive).is_err());
    assert!(authorize_run(&destructive, true, SafetyMode::Destructive).is_ok());
    assert!(authorize_run(&destructive, false, SafetyMode::Destructive).is_err());

    let safe_values = values("127.0.0.1", "18080");
    assert!(prepare_run("tcp-port-check", &safe_values, false, SafetyMode::Safe).is_err());
    assert!(prepare_run("tcp-port-check", &safe_values, true, SafetyMode::Safe).is_ok());
    assert!(prepare_run("missing-template", &safe_values, true, SafetyMode::Safe).is_err());
}

#[test]
fn arsenal_runs_round_trip_and_validate() {
    let store = Store::open_in_memory().expect("store");
    let record = ArsenalRunRecord {
        id: "arsenal-1".to_string(),
        project_id: "scratch".to_string(),
        template_id: "tcp-port-check".to_string(),
        name: "TCP port check".to_string(),
        mode: SafetyMode::Safe,
        tool: "nmap".to_string(),
        args: vec!["-sT".to_string(), "127.0.0.1".to_string()],
        job_id: "job-1".to_string(),
        started_at: 100,
    };
    store.insert_arsenal_run(&record).expect("insert run");
    assert_eq!(
        store.list_arsenal_runs(Some("scratch"), 20).expect("runs"),
        vec![record.clone()]
    );
    let mut bad = record;
    bad.mode = SafetyMode::Intrusive;
    bad.args = vec!["bad\narg".to_string()];
    assert!(store.insert_arsenal_run(&bad).is_err());
    let mut bad_id = ArsenalRunRecord {
        id: "bad id".to_string(),
        project_id: "scratch".to_string(),
        template_id: "tcp-port-check".to_string(),
        name: "TCP port check".to_string(),
        mode: SafetyMode::Safe,
        tool: "nmap".to_string(),
        args: vec![],
        job_id: "job-1".to_string(),
        started_at: 100,
    };
    assert!(store.insert_arsenal_run(&bad_id).is_err());
    bad_id.id = "arsenal-2".to_string();
    bad_id.project_id = "missing".to_string();
    assert!(store.insert_arsenal_run(&bad_id).is_err());
}

#[tokio::test]
async fn template_with_ip_and_port_runs_against_a_local_fixture() {
    let Ok(nmap) = which::which("nmap") else {
        println!("nmap unavailable; skipping local fixture template run");
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture listener");
    let address: SocketAddr = listener.local_addr().expect("listener address");
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::clone(&stop);
    let server = thread::spawn(move || {
        for stream in listener.incoming() {
            if server_stop.load(Ordering::Acquire) {
                break;
            }
            drop(stream);
        }
    });

    let template = find_template("tcp-port-check").expect("template");
    let plan = resolve(template, &values("127.0.0.1", &address.port().to_string()))
        .expect("resolved plan");
    validate_job_args(&plan.args).expect("job validation");
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new(&nmap)
            .args(&plan.args)
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("LC_ALL", "C.UTF-8")
            .env("TERM", "dumb")
            .output(),
    )
    .await
    .expect("nmap finished before timeout")
    .expect("run nmap template against fixture");
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(address);
    server.join().expect("fixture server joined");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let port_line = format!("{}/tcp", address.port());
    assert!(
        stdout.contains(&port_line) && stdout.contains("open"),
        "nmap output did not report the fixture port open: {stdout}"
    );
}

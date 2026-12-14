use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};

use crucible_lib::nmap::{NmapPlan, NmapProfile, plan, profiles, validate_job_args};

fn profile_from<'a>(profiles: &'a [NmapProfile], id: &str) -> &'a NmapProfile {
    profiles
        .iter()
        .find(|profile| profile.id == id)
        .expect("profile")
}

fn profile_args(profile: &NmapProfile) -> Vec<&str> {
    profile.args.iter().map(String::as_str).collect()
}

fn output_path_argument(plan: &NmapPlan) -> Option<&str> {
    plan.args
        .windows(2)
        .find(|pair| pair[0] == "-oX")
        .map(|pair| pair[1].as_str())
}

fn expected_reports_directory() -> PathBuf {
    let xdg_data_home = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    if let Some(xdg_data_home) = xdg_data_home {
        return xdg_data_home.join("crucible").join("reports");
    }
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .expect("HOME or an absolute XDG_DATA_HOME is required for the Nmap plan tests");
    home.join(".local")
        .join("share")
        .join("crucible")
        .join("reports")
}

#[test]
fn profiles_include_every_contract_profile_with_unique_ids() {
    let profiles = profiles();
    let ids: HashSet<&str> = profiles.iter().map(|profile| profile.id.as_str()).collect();

    assert_eq!(profiles.len(), 7);
    assert_eq!(ids.len(), profiles.len());
    for id in [
        "discovery",
        "quick",
        "service",
        "default",
        "syn",
        "os",
        "udp",
    ] {
        assert!(ids.contains(id), "missing profile {id}");
    }
    for profile in &profiles {
        let id = profile.id.as_str();
        assert!(!profile.name.is_empty(), "profile {id} has no name");
        assert!(
            !profile.description.is_empty(),
            "profile {id} has no description"
        );
        assert!(!profile.args.is_empty(), "profile {id} has no arguments");
    }
}

#[test]
fn profiles_declare_the_contract_arguments_and_root_requirements() {
    let profiles = profiles();
    for (id, args, root_required) in [
        ("discovery", vec!["-sn"], false),
        ("quick", vec!["-T4", "-F"], false),
        ("service", vec!["-sT", "-sV", "--version-light"], false),
        ("default", vec!["-sT", "-sV", "-T4"], false),
        ("syn", vec!["-sS", "-T4"], true),
        ("os", vec!["-O", "-T4"], true),
        ("udp", vec!["-sU", "--top-ports", "50"], true),
    ] {
        let profile = profile_from(&profiles, id);
        assert_eq!(profile_args(profile), args, "arguments for {id}");
        assert_eq!(profile.root_required, root_required, "root flag for {id}");
    }
}

#[test]
fn plan_accepts_localhost_addresses_cidrs_and_hostnames() {
    let longest = "a".repeat(255);
    let targets = [
        "localhost",
        "127.0.0.1",
        "::1",
        "2001:db8::/32",
        "10.0.0.0/8",
        "example.com",
        "host_under.example",
        "fe80::1%eth0",
        longest.as_str(),
    ];

    for target in targets {
        let plan = plan("quick", target, Vec::new()).expect(target);
        assert_eq!(plan.profile_id, "quick");
        assert_eq!(plan.args.last().map(String::as_str), Some(target));
        assert_eq!(output_path_argument(&plan), Some(plan.output_path.as_str()));
    }
}

#[test]
fn plan_rejects_targets_that_are_not_one_safe_token() {
    let too_long = "a".repeat(256);
    let targets = [
        "",
        "-",
        "-sS",
        "127.0.0.1,127.0.0.2",
        "127.0.0.1 -sS",
        " localhost",
        "localhost ",
        "local\thost",
        "localhost\n",
        "localhost\r",
        "localhost\u{7}",
        "localhost;reboot",
        "localhost&whoami",
        "localhost|cat",
        "localhost\0",
        "café.example",
        too_long.as_str(),
    ];

    for target in targets {
        assert!(
            plan("quick", target, Vec::new()).is_err(),
            "accepted target {target:?}"
        );
    }
}

#[test]
fn root_profiles_are_marked_and_warned_but_not_rejected() {
    for id in ["syn", "os", "udp"] {
        let plan = plan(id, "127.0.0.1", Vec::new()).expect("root plan");
        assert!(plan.root_required, "{id} must require root");
        assert!(
            plan.args
                .iter()
                .any(|argument| matches!(argument.as_str(), "-sS" | "-O" | "-sU")),
            "{id} must keep its root-only flag"
        );
        let warning = plan.warning.expect("root warning");
        assert!(
            warning.to_ascii_lowercase().contains("root"),
            "unexpected warning: {warning}"
        );
    }

    for id in ["discovery", "quick", "service", "default"] {
        let plan = plan(id, "127.0.0.1", Vec::new()).expect("user plan");
        assert!(!plan.root_required, "{id} must not require root");
        assert!(plan.warning.is_none(), "{id} must have no warning");
    }
}

#[test]
fn plan_returns_an_absolute_xml_path_under_the_reports_directory() {
    let plan = plan("quick", "localhost", Vec::new()).expect("plan");
    let path = Path::new(&plan.output_path);

    assert!(path.is_absolute());
    assert_eq!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("xml")
    );
    assert_eq!(path.parent(), Some(expected_reports_directory().as_path()));
    assert!(path.parent().expect("reports directory").is_dir());

    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("file name");
    let parts: Vec<&str> = name.split('-').collect();
    assert_eq!(parts.len(), 3, "unexpected file name {name}");
    assert_eq!(parts[0], "nmap");
    assert!(parts[1].chars().all(|character| character.is_ascii_digit()));
    let counter = parts[2].strip_suffix(".xml").expect("xml suffix");
    assert!(!counter.is_empty());
    assert!(counter.chars().all(|character| character.is_ascii_digit()));
}

#[test]
fn plan_rejects_empty_oversized_and_output_overriding_extra_args() {
    assert!(plan("quick", "127.0.0.1", vec![String::new()]).is_err());
    assert!(plan("quick", "127.0.0.1", vec!["a\0b".to_string()]).is_err());
    assert!(plan("quick", "127.0.0.1", vec!["a".repeat(4097)]).is_err());
    plan("quick", "127.0.0.1", vec!["a".repeat(4096)]).expect("maximum argument size");

    assert!(plan("quick", "127.0.0.1", vec!["-Pn".to_string(); 65]).is_err());
    plan("quick", "127.0.0.1", vec!["-Pn".to_string(); 64]).expect("maximum argument count");

    for flag in ["-oN", "-oX", "-oG", "-oA", "-oS", "--output"] {
        assert!(
            plan(
                "quick",
                "127.0.0.1",
                vec![flag.to_string(), "out.xml".to_string()]
            )
            .is_err(),
            "accepted output flag {flag}"
        );
    }
    for flag in ["-oXout.xml", "--output=out.xml"] {
        assert!(
            plan("quick", "127.0.0.1", vec![flag.to_string()]).is_err(),
            "accepted output flag {flag}"
        );
    }
}

#[test]
fn script_and_root_arguments_are_rejected_in_jobs() {
    for extra_args in [
        vec!["--script".to_string(), "vuln".to_string()],
        vec!["--script=vuln".to_string()],
        vec!["--datadir=/tmp/scripts".to_string()],
        vec!["-sS".to_string()],
        vec!["-O".to_string()],
        vec!["--".to_string()],
        vec!["--resume".to_string(), "old.log".to_string()],
        vec!["-iL".to_string(), "/tmp/targets".to_string()],
    ] {
        assert!(
            plan("quick", "127.0.0.1", extra_args.clone()).is_err(),
            "accepted unsafe args {extra_args:?}"
        );
    }

    validate_job_args(&[
        "-sn".to_string(),
        "-sT".to_string(),
        "-sV".to_string(),
        "-T4".to_string(),
        "-Pn".to_string(),
        "127.0.0.1".to_string(),
    ])
    .expect("safe args");
    assert!(validate_job_args(&["-sS".to_string()]).is_err());
    assert!(validate_job_args(&["--".to_string()]).is_err());
}

#[test]
fn plans_get_distinct_output_paths() {
    let first = plan("quick", "localhost", Vec::new()).expect("first plan");
    let second = plan("quick", "localhost", Vec::new()).expect("second plan");
    assert_ne!(first.output_path, second.output_path);
}

#[test]
fn plan_rejects_unknown_profiles() {
    for profile_id in ["", "stealth", "QUICK"] {
        assert!(
            plan(profile_id, "127.0.0.1", Vec::new()).is_err(),
            "accepted profile {profile_id:?}"
        );
    }
}

#[test]
fn plan_and_profiles_serialize_camel_case_for_the_frontend() {
    let plan = plan("quick", "127.0.0.1", Vec::new()).expect("plan");
    let value = serde_json::to_value(&plan).expect("serialize plan");
    for key in ["profileId", "outputPath", "rootRequired", "warning", "args"] {
        assert!(value.get(key).is_some(), "missing {key}");
    }
    assert!(value.get("profile_id").is_none());
    assert!(value["warning"].is_null());

    let profiles = profiles();
    let value = serde_json::to_value(&profiles).expect("serialize profiles");
    assert!(value[0].get("rootRequired").is_some());
    assert!(value[0].get("root_required").is_none());
    assert!(value[0].get("id").is_some());
}

#[test]
fn planner_output_path_passes_job_validation() {
    let plan = plan("quick", "127.0.0.1", Vec::new()).expect("plan");
    validate_job_args(&plan.args).expect("planned job args");
    let outside = vec![
        "-sn".to_string(),
        "-oX".to_string(),
        "/tmp/../outside.xml".to_string(),
        "127.0.0.1".to_string(),
    ];
    assert!(validate_job_args(&outside).is_err());
}

#[test]
fn non_root_profiles_pass_job_validation() {
    for profile in profiles() {
        if !profile.root_required {
            validate_job_args(&profile.args).expect("safe profile");
        }
    }
    validate_job_args(&["-sn".to_string(), "127.0.0.1".to_string()]).expect("discovery");
}

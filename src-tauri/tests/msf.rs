use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_lib::msf::{
    MODULE_WARNING, MsfvenomRequest, install_modules, modules_with_binary,
    open_console_with_binary, parse_exercises, parse_module_table, parse_presets, parse_sessions,
    plan_with_store, presets, sessions_with_binary, validate_msfvenom_job_args, validate_profile,
    verify_payload,
};
use crucible_lib::report::sha256_hex;
use crucible_lib::storage::{JobRecord, JobStatus, MsfPayloadRecord, Store};
use crucible_lib::terminal::{TerminalEvent, TerminalEventSink, TerminalManager};
use tempfile::tempdir;

struct RecordingSink {
    sender: mpsc::Sender<TerminalEvent>,
    events: Mutex<Vec<TerminalEvent>>,
}

impl RecordingSink {
    fn new() -> (Arc<Self>, Receiver<TerminalEvent>) {
        let (sender, receiver) = mpsc::channel();
        (
            Arc::new(Self {
                sender,
                events: Mutex::new(Vec::new()),
            }),
            receiver,
        )
    }

    fn _events(&self) -> Vec<TerminalEvent> {
        self.events.lock().expect("events").clone()
    }
}

impl TerminalEventSink for RecordingSink {
    fn emit(&self, event: TerminalEvent) {
        self.events.lock().expect("events").push(event.clone());
        let _ = self.sender.send(event);
    }
}

fn script(path: &Path, body: &str) {
    fs::write(path, body).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("script mode");
}

fn wait_for_output(receiver: &Receiver<TerminalEvent>, marker: &[u8]) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut output = Vec::new();
    while std::time::Instant::now() < deadline {
        let event = receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("event");
        if let Some(data) = event.data {
            output.extend_from_slice(&STANDARD.decode(data).expect("base64"));
            if output.windows(marker.len()).any(|window| window == marker) {
                return;
            }
        }
    }
    panic!(
        "marker {:?} did not arrive: {:?}",
        String::from_utf8_lossy(marker),
        String::from_utf8_lossy(&output)
    );
}

#[test]
fn embedded_presets_and_exercises_are_valid() {
    let loaded = presets().expect("presets");
    assert!(loaded.len() >= 4);
    assert!(loaded.iter().any(|preset| preset.id == "service-recon"));
    assert!(loaded.iter().all(|preset| !preset.commands.is_empty()));
    let exercises = crucible_lib::msf::exercises().expect("exercises");
    assert!(exercises.len() >= 2);
    let recon = exercises
        .iter()
        .find(|exercise| exercise.id == "http-version-scan")
        .expect("http recon exercise");
    assert_eq!(recon.difficulty, "T0");
    assert!(recon.steps.len() >= 3);
    assert!(
        recon
            .steps
            .iter()
            .any(|step| step.commands.iter().any(|command| command == "run"))
    );
    assert!(recon.reset_note.contains("transcript"));

    let bad_presets = [
        r#"{"schema":"wrong","presets":[]}"#,
        r#"{"schema":"crucible.msf-presets/v1","presets":[]}"#,
        r#"{"schema":"crucible.msf-presets/v1","presets":[{"id":"a","name":"A","category":"C","description":"D","commands":[],"references":["https://example.invalid"]}]}"#,
        r#"{"schema":"crucible.msf-presets/v1","presets":[{"id":"a","name":"A","category":"C","description":"D","commands":["show options"],"references":["file:///etc/passwd"]}]}"#,
        r#"{"schema":"crucible.msf-presets/v1","presets":[{"id":"a","name":"A","category":"C","description":"D","commands":["show options"],"references":["https://example.invalid"],"extra":1}]}"#,
    ];
    for candidate in bad_presets {
        assert!(parse_presets(candidate).is_err(), "accepted {candidate}");
    }
    let duplicate = r#"{"schema":"crucible.msf-presets/v1","presets":[{"id":"a","name":"A","category":"C","description":"D","commands":["x"],"references":["https://example.invalid"]},{"id":"a","name":"B","category":"C","description":"D","commands":["y"],"references":["https://example.invalid"]}]}"#;
    assert!(parse_presets(duplicate).is_err());

    let bad_exercise = r#"{"schema":"crucible.msf-lab/v1","exercises":[{"id":"x","title":"X","difficulty":"T9","objective":"O","targetLabel":"L","steps":[],"resetNote":"R","references":["https://example.invalid"]}]}"#;
    assert!(parse_exercises(bad_exercise).is_err());
    let missing_steps = r#"{"schema":"crucible.msf-lab/v1","exercises":[{"id":"x","title":"X","difficulty":"T0","objective":"O","targetLabel":"L","steps":[],"resetNote":"R","references":["https://example.invalid"]}]}"#;
    assert!(parse_exercises(missing_steps).is_err());
}

#[test]
fn module_table_parser_handles_numbered_and_unnumbered_rows() {
    let output = "\
#  Name                                         Disclosure Date  Rank       Check  Description
-- ----                                         ---------------  ----       -----  -----------
0  exploit/windows/smb/ms17_010_eternalblue     2017-03-14       average    Yes    MS17-010 EternalBlue SMB Remote Windows Kernel Pool Corruption
1  exploit/multi/http/example                   2019-01-02       excellent  No     Example multi HTTP module
auxiliary/scanner/http/http_version                              normal     Yes    HTTP Version Detection
exploit/duplicate/path                         2019-01-02       good       No     Duplicate
exploit/duplicate/path                         2019-01-02       good       No     Duplicate again
garbage line with no path
exploit/bad/path                               not-a-date       normal     No
";
    let modules = parse_module_table(output);
    assert_eq!(modules.len(), 4);
    assert_eq!(modules[0].path, "exploit/windows/smb/ms17_010_eternalblue");
    assert_eq!(modules[0].disclosure, "2017-03-14");
    assert_eq!(modules[0].rank, "average");
    assert_eq!(
        modules[0].name,
        "MS17-010 EternalBlue SMB Remote Windows Kernel Pool Corruption"
    );
    assert_eq!(modules[1].name, "Example multi HTTP module");
    assert_eq!(modules[2].path, "auxiliary/scanner/http/http_version");
    assert_eq!(modules[2].disclosure, "");
    assert_eq!(modules[2].rank, "normal");
    assert_eq!(modules[2].name, "HTTP Version Detection");
    assert_eq!(modules[3].path, "exploit/duplicate/path");
    assert_eq!(modules[3].name, "Duplicate");
}

#[test]
fn sessions_parser_reads_aligned_table() {
    let output = "\
Active sessions
===============

 Id  Name  Type                     Information                     Connection
 --  ----  ----                     -----------                     ----------
 1         meterpreter x64/linux    user @ host (10.0.0.1)          10.0.0.2:4444 -> 10.0.0.1:49152
 2   work  shell x64/linux          root @ target (10.0.0.2)        10.0.0.2:4444 -> 10.0.0.2:55555
 1         meterpreter duplicate    duplicate row                   duplicate connection
 3

No active sessions
";
    let sessions = parse_sessions(output);
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].id, 1);
    assert_eq!(sessions[0].name, "");
    assert_eq!(sessions[0].kind, "meterpreter x64/linux");
    assert_eq!(sessions[0].information, "user @ host (10.0.0.1)");
    assert_eq!(sessions[0].connection, "10.0.0.2:4444 -> 10.0.0.1:49152");
    assert_eq!(sessions[1].id, 2);
    assert_eq!(sessions[1].name, "work");
    assert_eq!(sessions[1].kind, "shell x64/linux");
    assert_eq!(sessions[1].connection, "10.0.0.2:4444 -> 10.0.0.2:55555");

    assert!(parse_sessions("msf6 > sessions -l\nNo active sessions\n").is_empty());
    assert!(parse_sessions("").is_empty());
}

#[test]
fn msf_console_profile_validation_and_fake_binary_pty() {
    assert_eq!(validate_profile("normal").expect("normal"), "normal");
    assert_eq!(validate_profile("lab").expect("lab"), "lab");
    assert!(validate_profile("other").is_err());

    let directory = tempdir().expect("temp dir");
    let binary = directory.path().join("fake-msfconsole");
    script(
        &binary,
        "#!/bin/sh\necho fake-msfconsole-ready\nread line\necho \"bye:$line\"\nread line\nexit 0\n",
    );
    let manager = TerminalManager::default();
    let (recorder, receiver) = RecordingSink::new();
    assert!(
        open_console_with_binary(
            &manager,
            &binary,
            "invalid",
            80,
            24,
            Arc::clone(&recorder) as Arc<dyn TerminalEventSink>
        )
        .is_err()
    );
    let session = open_console_with_binary(
        &manager,
        &binary,
        "normal",
        80,
        24,
        Arc::clone(&recorder) as Arc<dyn TerminalEventSink>,
    )
    .expect("open console");
    wait_for_output(&receiver, b"fake-msfconsole-ready");
    let transcript = manager.transcript(&session).expect("transcript");
    assert!(transcript.contains("fake-msfconsole-ready"));
    manager.write(&session, "hello\n").expect("write");
    wait_for_output(&receiver, b"bye:hello");
    let transcript = manager.transcript(&session).expect("transcript");
    assert!(transcript.contains("bye:hello"));
    manager.close(&session).expect("close");
    assert!(manager.transcript(&session).is_err());
    assert!(
        manager
            .open_program(Path::new("relative/program"), &[], 80, 24, recorder)
            .is_err()
    );
}

#[tokio::test]
async fn modules_and_sessions_run_fixed_argv_and_parse_output() {
    let directory = tempdir().expect("temp dir");
    let binary = directory.path().join("fake-msfconsole");
    script(
        &binary,
        r#"#!/bin/sh
if [ "$1" = "-q" ] && [ "$2" = "-x" ]; then
  case "$3" in
    "show exploits; exit")
      printf '%s\n' "0  exploit/linux/http/fixture  2024-01-02  excellent  Yes  Fixture exploit module"
      exit 0
      ;;
    "sessions -l; exit")
      printf '%s\n' "Active sessions" "===============" "" " Id  Name  Type              Information             Connection" " --  ----  ----              -----------             ----------" " 7   lab   shell x64/linux   user @ lab (127.0.0.1)  127.0.0.1:4444 -> 127.0.0.1:50000"
      exit 0
      ;;
    *) exit 3 ;;
  esac
fi
exit 2
"#,
    );
    assert!(modules_with_binary(&binary, "shells").await.is_err());
    let exploits = modules_with_binary(&binary, "exploits")
        .await
        .expect("exploits");
    assert_eq!(exploits.category, "exploits");
    assert_eq!(exploits.modules.len(), 1);
    assert_eq!(exploits.modules[0].path, "exploit/linux/http/fixture");
    assert_eq!(exploits.modules[0].rank, "excellent");
    assert_eq!(exploits.modules[0].name, "Fixture exploit module");

    let auxiliary = modules_with_binary(&binary, "auxiliary").await;
    assert!(auxiliary.is_err());

    let sessions = sessions_with_binary(&binary).await.expect("sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, 7);
    assert_eq!(sessions[0].name, "lab");
    assert_eq!(sessions[0].kind, "shell x64/linux");
    assert_eq!(sessions[0].information, "user @ lab (127.0.0.1)");
    assert_eq!(sessions[0].connection, "127.0.0.1:4444 -> 127.0.0.1:50000");
}

#[test]
fn module_install_requires_explicit_path_copies_privately_and_never_runs() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let source = directory.path().join("modules-source");
    fs::create_dir_all(source.join("exploits/linux/http")).expect("source dirs");
    fs::write(
        source.join("custom.rb"),
        "class Custom < Msf::Exploit::Remote\nend\n",
    )
    .expect("write");
    fs::write(
        source.join("exploits/linux/http/nested.rb"),
        "class Nested < Msf::Auxiliary\nend\n",
    )
    .expect("write nested");

    let result = install_modules(&store, source.to_str().expect("path"), Some("auxiliary"))
        .expect("install");
    assert_eq!(result.modules.len(), 2);
    assert_eq!(result.warning, MODULE_WARNING);
    assert!(result.warning.contains("does not filter"));
    assert!(result.warning.contains("never runs"));
    let custom = result
        .modules
        .iter()
        .find(|module| module.relative_path == "auxiliary/custom/custom.rb")
        .expect("custom module");
    let nested = result
        .modules
        .iter()
        .find(|module| module.relative_path == "exploits/linux/http/nested.rb")
        .expect("nested module");
    assert_eq!(custom.kind, "auxiliary");
    assert_eq!(nested.kind, "exploits");
    for module in &result.modules {
        let path = PathBuf::from(&module.path);
        assert!(path.starts_with(store.msf_modules_dir()));
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(module.sha256.len(), 64);
        assert!(module.installed_at > 0);
    }
    assert!(store.list_jobs(None, 20).expect("jobs").is_empty());
    assert_eq!(store.list_msf_modules(20).expect("installed").len(), 2);

    assert!(install_modules(&store, source.to_str().expect("path"), None).is_err());

    let single = directory.path().join("single.rb");
    fs::write(&single, "class Single < Msf::Post\nend\n").expect("write single");
    let installed = install_modules(&store, single.to_str().expect("path"), Some("post"))
        .expect("install single");
    assert_eq!(installed.modules[0].relative_path, "post/custom/single.rb");

    let rejected = directory.path().join("no-modules");
    fs::create_dir(&rejected).expect("rejected dir");
    fs::write(rejected.join("readme.txt"), "not ruby").expect("write readme");
    assert!(install_modules(&store, rejected.to_str().expect("path"), None).is_err());

    let symlinked = directory.path().join("symlink-source");
    fs::create_dir(&symlinked).expect("symlink source");
    std::os::unix::fs::symlink(&single, symlinked.join("link.rb")).expect("symlink");
    assert!(install_modules(&store, symlinked.to_str().expect("path"), None).is_err());

    assert!(install_modules(&store, "relative/path.rb", None).is_err());
    assert!(
        install_modules(
            &store,
            directory.path().join("missing.rb").to_str().expect("path"),
            None
        )
        .is_err()
    );
    assert!(install_modules(&store, single.to_str().expect("path"), Some("shell")).is_err());

    let zip_path = directory.path().join("modules.zip");
    let zip_file = fs::File::create(&zip_path).expect("create zip");
    let mut zip_writer = zip::ZipWriter::new(zip_file);
    let zip_options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    zip_writer
        .start_file("exploits/linux/http/zipped.rb", zip_options)
        .expect("zip entry");
    zip_writer
        .write_all(b"class Zipped < Msf::Exploit::Remote\nend\n")
        .expect("zip write");
    zip_writer.finish().expect("finish zip");
    let zipped =
        install_modules(&store, zip_path.to_str().expect("path"), None).expect("zip install");
    assert_eq!(zipped.modules.len(), 1);
    assert_eq!(
        zipped.modules[0].relative_path,
        "exploits/linux/http/zipped.rb"
    );
    assert!(Path::new(&zipped.modules[0].path).starts_with(store.msf_modules_dir()));

    let bad_zip_path = directory.path().join("bad.zip");
    let bad_zip_file = fs::File::create(&bad_zip_path).expect("create bad zip");
    let mut bad_zip = zip::ZipWriter::new(bad_zip_file);
    bad_zip
        .start_file("../escaped.rb", zip_options)
        .expect("bad entry");
    bad_zip.write_all(b"class Bad\nend\n").expect("bad write");
    bad_zip.finish().expect("finish bad zip");
    assert!(install_modules(&store, bad_zip_path.to_str().expect("path"), None).is_err());
    assert!(!store.msf_dir().join("escaped.rb").exists());
    assert!(!store.data_dir().join("escaped.rb").exists());
}

#[test]
fn msfvenom_plan_builds_exact_args_and_rejects_bad_requests() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let request = MsfvenomRequest {
        payload: "linux/x64/meterpreter/reverse_tcp".to_string(),
        format: "elf".to_string(),
        lhost: Some("127.0.0.1".to_string()),
        lport: 4444,
    };
    let plan = plan_with_store(&store, &request).expect("plan");
    assert_eq!(plan.payload, "linux/x64/meterpreter/reverse_tcp");
    assert_eq!(plan.format, "elf");
    assert_eq!(plan.lhost.as_deref(), Some("127.0.0.1"));
    assert_eq!(plan.lport, 4444);
    assert!(
        plan.output_path
            .starts_with(&store.payloads_dir().display().to_string())
    );
    assert!(plan.output_path.ends_with(".elf"));
    assert_eq!(
        plan.args,
        vec![
            "-p",
            "linux/x64/meterpreter/reverse_tcp",
            "LHOST=127.0.0.1",
            "LPORT=4444",
            "-f",
            "elf",
            "-o",
            plan.output_path.as_str()
        ]
    );
    validate_msfvenom_job_args(&plan.args).expect("planned args validate");

    let bind = MsfvenomRequest {
        payload: "linux/x64/meterpreter/bind_tcp".to_string(),
        format: "raw".to_string(),
        lhost: None,
        lport: 5555,
    };
    let bind_plan = plan_with_store(&store, &bind).expect("bind plan");
    assert!(bind_plan.output_path.ends_with(".bin"));
    assert_eq!(
        bind_plan.args,
        vec![
            "-p",
            "linux/x64/meterpreter/bind_tcp",
            "LPORT=5555",
            "-f",
            "raw",
            "-o",
            bind_plan.output_path.as_str()
        ]
    );
    validate_msfvenom_job_args(&bind_plan.args).expect("bind validates");

    for candidate in [
        MsfvenomRequest {
            payload: "linux/x64/unknown".to_string(),
            ..request.clone()
        },
        MsfvenomRequest {
            format: "powershell".to_string(),
            ..request.clone()
        },
        MsfvenomRequest {
            lport: 0,
            ..request.clone()
        },
        MsfvenomRequest {
            lhost: None,
            ..request.clone()
        },
        MsfvenomRequest {
            lhost: Some("127.0.0.1=bad".to_string()),
            ..request.clone()
        },
        MsfvenomRequest {
            lhost: Some("127.0.0.1;id".to_string()),
            ..request.clone()
        },
        MsfvenomRequest {
            lhost: Some("http://127.0.0.1".to_string()),
            ..request.clone()
        },
        MsfvenomRequest {
            lhost: Some("127.0.0.1".to_string()),
            ..bind.clone()
        },
    ] {
        assert!(
            plan_with_store(&store, &candidate).is_err(),
            "accepted {candidate:?}"
        );
    }

    let valid = plan.args.clone();
    let mut bad_flags = valid.clone();
    bad_flags.push("-e".to_string());
    bad_flags.push("x86/shikata_ga_nai".to_string());
    assert!(validate_msfvenom_job_args(&bad_flags).is_err());
    for bad_output in [
        "/tmp/evil.elf".to_string(),
        format!("{}/../evil.elf", store.payloads_dir().display()),
        format!("{}/payload.exe", store.payloads_dir().display()),
        "relative/payloads/a.elf".to_string(),
    ] {
        let mut args = valid.clone();
        let index = args
            .iter()
            .position(|argument| argument == "-o")
            .expect("-o");
        args[index + 1] = bad_output;
        assert!(validate_msfvenom_job_args(&args).is_err());
    }
    let mut missing_lhost = valid.clone();
    missing_lhost.retain(|argument| !argument.starts_with("LHOST="));
    assert!(validate_msfvenom_job_args(&missing_lhost).is_err());
    let mut duplicate_lport = valid.clone();
    duplicate_lport.push("LPORT=4444".to_string());
    assert!(validate_msfvenom_job_args(&duplicate_lport).is_err());
}

#[test]
fn msfvenom_verify_hashes_and_locks_the_generated_payload() {
    let directory = tempdir().expect("temp dir");
    let store = Store::open(directory.path().join("crucible.sqlite3")).expect("store");
    let plan = plan_with_store(
        &store,
        &MsfvenomRequest {
            payload: "linux/x64/meterpreter/reverse_tcp".to_string(),
            format: "elf".to_string(),
            lhost: Some("127.0.0.1".to_string()),
            lport: 4444,
        },
    )
    .expect("plan");
    let record = MsfPayloadRecord {
        id: "msf-payload-test".to_string(),
        project_id: "scratch".to_string(),
        job_id: "job-msfvenom".to_string(),
        payload: plan.payload.clone(),
        format: plan.format.clone(),
        lhost: plan.lhost.clone(),
        lport: plan.lport,
        path: plan.output_path.clone(),
        sha256: None,
        size_bytes: None,
        status: "running".to_string(),
        created_at: 100,
        verified_at: None,
    };
    store.insert_msf_payload(&record).expect("insert payload");

    let mut job = JobRecord::with_id(
        "job-msfvenom",
        "scratch",
        "msfvenom",
        plan.args.clone(),
        None,
    );
    store.insert_job(&job).expect("insert job");
    assert!(verify_payload(&store, &record.id).is_err());

    fs::create_dir_all(store.payloads_dir()).expect("payload dir");
    fs::write(&plan.output_path, b"CRUCIBLE-ELF-PAYLOAD\n").expect("write payload");
    job.status = JobStatus::Exited;
    job.exit_code = Some(0);
    store
        .finish_job(&job.id, JobStatus::Exited, Some(0))
        .expect("finish job");
    let verified = verify_payload(&store, &record.id).expect("verify payload");
    assert_eq!(verified.status, "verified");
    assert_eq!(verified.size_bytes, Some(21));
    assert_eq!(
        verified.sha256.as_deref(),
        Some(sha256_hex(b"CRUCIBLE-ELF-PAYLOAD\n").as_str())
    );
    assert!(verified.verified_at.is_some());
    let mode = fs::metadata(&plan.output_path)
        .expect("payload metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        store.list_msf_payloads(Some("scratch"), 20).expect("list"),
        vec![verified]
    );

    let missing_dir = tempdir().expect("missing dir");
    let missing_store = Store::open(missing_dir.path().join("db.sqlite3")).expect("store");
    let missing_plan = plan_with_store(
        &missing_store,
        &MsfvenomRequest {
            payload: "linux/x64/meterpreter/reverse_tcp".to_string(),
            format: "elf".to_string(),
            lhost: Some("127.0.0.1".to_string()),
            lport: 4444,
        },
    )
    .expect("missing plan");
    let missing_record = MsfPayloadRecord {
        id: "msf-payload-missing".to_string(),
        project_id: "scratch".to_string(),
        job_id: "job-missing".to_string(),
        payload: missing_plan.payload.clone(),
        format: missing_plan.format.clone(),
        lhost: missing_plan.lhost.clone(),
        lport: missing_plan.lport,
        path: missing_plan.output_path.clone(),
        sha256: None,
        size_bytes: None,
        status: "running".to_string(),
        created_at: 100,
        verified_at: None,
    };
    missing_store
        .insert_msf_payload(&missing_record)
        .expect("insert");
    let job = JobRecord::with_id(
        "job-missing",
        "scratch",
        "msfvenom",
        missing_plan.args,
        None,
    );
    missing_store.insert_job(&job).expect("insert job");
    missing_store
        .finish_job("job-missing", JobStatus::Exited, Some(0))
        .expect("finish");
    let failed = verify_payload(&missing_store, &missing_record.id).expect("verify missing");
    assert_eq!(failed.status, "failed");
    assert_eq!(failed.sha256, None);
}

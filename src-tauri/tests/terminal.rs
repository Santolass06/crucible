use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use crucible_lib::terminal::{
    TerminalEvent, TerminalEventKind, TerminalEventSink, TerminalManager, shell_path,
};

const EVENT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SESSIONS: usize = 4;
const MAX_WRITE_BYTES: usize = 64 * 1024;

struct RecordingSink {
    events: Mutex<Vec<TerminalEvent>>,
    sender: mpsc::Sender<TerminalEvent>,
}

impl RecordingSink {
    fn new() -> (Arc<Self>, Receiver<TerminalEvent>) {
        let (sender, receiver) = mpsc::channel();
        (
            Arc::new(Self {
                events: Mutex::new(Vec::new()),
                sender,
            }),
            receiver,
        )
    }

    fn events(&self) -> Vec<TerminalEvent> {
        self.events.lock().expect("recorded events").clone()
    }
}

impl TerminalEventSink for RecordingSink {
    fn emit(&self, event: TerminalEvent) {
        self.events
            .lock()
            .expect("recorded events")
            .push(event.clone());
        let _ = self.sender.send(event);
    }
}

fn sink(recorder: &Arc<RecordingSink>) -> Arc<dyn TerminalEventSink> {
    Arc::clone(recorder) as Arc<dyn TerminalEventSink>
}

fn wait_for_marker(receiver: &Receiver<TerminalEvent>, marker: &[u8]) -> TerminalEvent {
    let mut output = Vec::new();
    loop {
        let event = receiver
            .recv_timeout(EVENT_TIMEOUT)
            .expect("terminal data event");
        match event.kind {
            TerminalEventKind::Data => {
                let data = event.data.as_deref().expect("data event carries data");
                let decoded = STANDARD.decode(data).expect("base64 terminal data");
                output.extend_from_slice(&decoded);
                if output.windows(marker.len()).any(|window| window == marker) {
                    return event;
                }
            }
            TerminalEventKind::Exit => panic!("terminal exited before the marker arrived"),
            TerminalEventKind::Error => panic!("terminal error: {:?}", event.message),
        }
    }
}

fn wait_for_kind(receiver: &Receiver<TerminalEvent>, kind: TerminalEventKind) -> TerminalEvent {
    loop {
        let event = receiver
            .recv_timeout(EVENT_TIMEOUT)
            .expect("terminal event");
        if event.kind == kind {
            return event;
        }
    }
}

#[test]
fn terminal_manager_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TerminalManager>();
}

#[test]
fn shell_path_accepts_only_absolute_paths_and_falls_back_to_bash() {
    assert_eq!(
        shell_path(Some(OsStr::new("/bin/sh"))),
        PathBuf::from("/bin/sh")
    );
    assert_eq!(
        shell_path(Some(OsStr::new("/usr/bin/fish"))),
        PathBuf::from("/usr/bin/fish")
    );
    assert_eq!(shell_path(None), PathBuf::from("/bin/bash"));
    assert_eq!(
        shell_path(Some(OsStr::new("bin/zsh"))),
        PathBuf::from("/bin/bash")
    );
    assert_eq!(
        shell_path(Some(OsStr::new("zsh"))),
        PathBuf::from("/bin/bash")
    );
    assert_eq!(shell_path(Some(OsStr::new(""))), PathBuf::from("/bin/bash"));
}

#[test]
fn terminal_events_serialize_for_the_frontend() {
    let data = TerminalEvent {
        session_id: "terminal-1".into(),
        kind: TerminalEventKind::Data,
        data: Some("aGk=".into()),
        code: None,
        message: None,
    };
    let value = serde_json::to_value(&data).expect("serialize data event");
    assert_eq!(value["sessionId"], "terminal-1");
    assert_eq!(value["kind"], "data");
    assert_eq!(value["data"], "aGk=");
    assert!(value.get("code").is_none());

    let exit = TerminalEvent {
        session_id: "terminal-1".into(),
        kind: TerminalEventKind::Exit,
        data: None,
        code: Some(0),
        message: None,
    };
    let value = serde_json::to_value(&exit).expect("serialize exit event");
    assert_eq!(value["kind"], "exit");
    assert_eq!(value["code"], 0);
    assert!(value.get("data").is_none());
}

#[test]
fn terminal_round_trips_data_resize_and_exit() {
    let manager = TerminalManager::default();
    let (recorder, receiver) = RecordingSink::new();
    let session = manager
        .open_with_shell(Path::new("/bin/sh"), 80, 24, sink(&recorder))
        .expect("open terminal");
    assert_eq!(manager.session_count(), 1);

    manager
        .write(&session, "printf 'crucible-%s-ok\\n' terminal\n")
        .expect("write command");
    wait_for_marker(&receiver, b"crucible-terminal-ok");

    manager.resize(&session, 100, 40).expect("resize terminal");
    manager.close(&session).expect("close terminal");

    let exit = wait_for_kind(&receiver, TerminalEventKind::Exit);
    assert_eq!(exit.session_id, session);
    assert!(exit.code.is_some());
    assert_eq!(manager.session_count(), 0);
    assert!(
        recorder
            .events()
            .iter()
            .any(|event| event.kind == TerminalEventKind::Data)
    );
}

#[test]
fn natural_exit_emits_the_code_and_removes_the_session() {
    let manager = TerminalManager::default();
    let (recorder, receiver) = RecordingSink::new();
    let session = manager
        .open_with_shell(Path::new("/bin/sh"), 80, 24, sink(&recorder))
        .expect("open terminal");

    manager.write(&session, "exit 7\n").expect("write exit");
    let exit = wait_for_kind(&receiver, TerminalEventKind::Exit);
    assert_eq!(exit.code, Some(7));
    assert_eq!(manager.session_count(), 0);
    assert!(manager.close(&session).is_err());
}

#[test]
fn at_most_four_sessions_can_be_open() {
    let manager = TerminalManager::default();
    let (recorder, _receiver) = RecordingSink::new();
    for _ in 0..MAX_SESSIONS {
        manager
            .open_with_shell(Path::new("/bin/sh"), 80, 24, sink(&recorder))
            .expect("open terminal");
    }
    assert_eq!(manager.session_count(), MAX_SESSIONS);

    let error = manager
        .open_with_shell(Path::new("/bin/sh"), 80, 24, sink(&recorder))
        .expect_err("fifth session");
    assert!(error.to_string().contains("at most 4"));

    manager.close_all();
    assert_eq!(manager.session_count(), 0);
}

#[test]
fn unknown_session_ids_are_rejected() {
    let manager = TerminalManager::default();
    for result in [
        manager.write("missing-session", "data"),
        manager.resize("missing-session", 80, 24),
        manager.close("missing-session"),
    ] {
        let error = result.expect_err("unknown session");
        assert!(error.to_string().contains("unknown terminal session"));
    }
}

#[test]
fn invalid_dimensions_are_rejected() {
    let manager = TerminalManager::default();
    let (recorder, _receiver) = RecordingSink::new();
    for (cols, rows) in [(0_u16, 24_u16), (80, 0), (1001, 24), (80, 1001)] {
        let error = manager
            .open_with_shell(Path::new("/bin/sh"), cols, rows, sink(&recorder))
            .expect_err("invalid dimensions");
        assert!(error.to_string().contains("between 1 and 1000"));
    }
    assert_eq!(manager.session_count(), 0);
}

#[test]
fn oversized_input_is_rejected() {
    let manager = TerminalManager::default();
    let (recorder, _receiver) = RecordingSink::new();
    let session = manager
        .open_with_shell(Path::new("/bin/sh"), 80, 24, sink(&recorder))
        .expect("open terminal");

    let error = manager
        .write(&session, &"a".repeat(MAX_WRITE_BYTES + 1))
        .expect_err("oversized input");
    assert!(error.to_string().contains("65536"));
    manager.close(&session).expect("close terminal");
}

#[test]
#[ignore = "manual benchmark"]
fn bench_terminal_open_close() {
    let manager = TerminalManager::new();
    let start = std::time::Instant::now();
    for _ in 0..20 {
        let (recorder, _receiver) = RecordingSink::new();
        let id = manager
            .open_with_shell(Path::new("/bin/sh"), 80, 24, sink(&recorder))
            .expect("open terminal");
        manager.close(&id).expect("close terminal");
    }
    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
    println!("terminal_open_close_avg {:.3} ms", elapsed / 20.0);
}

#[test]
fn closing_a_terminal_kills_background_children() {
    use std::time::Instant;

    let manager = TerminalManager::new();
    let (recorder, receiver) = RecordingSink::new();
    let session = manager
        .open_with_shell(Path::new("/bin/sh"), 80, 24, sink(&recorder))
        .expect("open terminal");
    manager
        .write(&session, "sleep 30 & printf 'CRUCIBLE_PID=%s\\n' $!\n")
        .expect("write terminal");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut text = String::new();
    let mut pid: Option<i32> = None;
    while Instant::now() < deadline && pid.is_none() {
        let event = receiver
            .recv_timeout(EVENT_TIMEOUT)
            .expect("terminal event");
        if let Some(data) = event.data {
            text.push_str(&String::from_utf8_lossy(
                &STANDARD.decode(data).expect("data"),
            ));
        }
        pid = text.split("CRUCIBLE_PID=").skip(1).find_map(|rest| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        });
    }
    let pid = pid.expect("background child pid");

    manager.close(&session).expect("close terminal");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut gone = false;
    while Instant::now() < deadline {
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| stat.rsplit(')').next().map(str::to_string))
            .and_then(|rest| rest.split_whitespace().next().map(str::to_string));
        if state
            .as_deref()
            .is_none_or(|state| state == "Z" || state == "X")
        {
            gone = true;
            break;
        }
        std::thread::yield_now();
    }
    assert!(gone, "background child {pid} survived terminal close");
}

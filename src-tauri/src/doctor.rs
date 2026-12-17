use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nix::sys::statvfs::statvfs;
use serde::Serialize;

use crate::adapters::{Adapter, collect_adapters};
use crate::error::AppError;
use crate::tools::{ToolReport, detect_all};

const HELPER_PATH: &str = "/usr/lib/crucible/crucible-helper";
const POLKIT_POLICY_PATH: &str = "/usr/share/polkit-1/actions/com.santolass.crucible.helper.policy";
const SUDOERS_HELPER_PATH: &str = "/etc/sudoers.d/crucible-helper";
const POLKIT_AGENT_NAMES: [&str; 6] = [
    "hyprpolkitagent",
    "polkit-gnome-authentication-agent",
    "polkit-kde-authentication-agent",
    "lxpolkit",
    "mate-polkit",
    "xfce-polkit",
];
const LOW_DISK_THRESHOLD_GB: f64 = 5.0;
const GIB_BYTES: f64 = 1024.0 * 1024.0 * 1024.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupStatus {
    pub polkit_policy: bool,
    pub polkit_agent: bool,
    pub sudo_rule: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub tools: Vec<ToolReport>,
    pub adapters: Vec<Adapter>,
    pub helper: bool,
    pub disk_free_gb: f64,
    pub stale_netns: bool,
    pub setup: SetupStatus,
    pub notes: Vec<String>,
}

#[tauri::command]
pub async fn doctor() -> Result<DoctorReport, AppError> {
    build_report().await
}

pub async fn build_report() -> Result<DoctorReport, AppError> {
    let (tools, adapters_result) = tokio::join!(detect_all(), collect_adapters());
    let mut notes = Vec::new();
    let adapters = match adapters_result {
        Ok(adapters) => adapters,
        Err(error) => {
            notes.push(error.message);
            Vec::new()
        }
    };
    let helper = helper_present();
    let (disk_free_gb, disk_error) = match disk_free_gb() {
        Ok(free) => (free, None),
        Err(error) => (0.0, Some(error.message)),
    };
    let stale_netns = stale_netns();
    let setup = setup_status();
    notes.extend(notes_for(
        &tools,
        &adapters,
        helper,
        disk_free_gb,
        disk_error,
        stale_netns,
        &setup,
    ));
    Ok(DoctorReport {
        tools,
        adapters,
        helper,
        disk_free_gb,
        stale_netns,
        setup,
        notes,
    })
}

fn notes_for(
    tools: &[ToolReport],
    adapters: &[Adapter],
    helper: bool,
    disk_free_gb: f64,
    disk_error: Option<String>,
    stale_netns: bool,
    setup: &SetupStatus,
) -> Vec<String> {
    let mut notes = Vec::new();
    let missing_required: Vec<&str> = tools
        .iter()
        .filter(|tool| tool.required && !tool.installed)
        .map(|tool| tool.id.as_str())
        .collect();
    if !missing_required.is_empty() {
        notes.push(format!(
            "Missing required tools: {}.",
            missing_required.join(", ")
        ));
    }
    let missing_optional = tools
        .iter()
        .filter(|tool| !tool.required && !tool.installed)
        .count();
    if missing_optional > 0 {
        notes.push(format!(
            "{missing_optional} optional tools are not installed."
        ));
    }
    if !helper {
        notes.push(format!(
            "crucible-helper is not installed at {HELPER_PATH}."
        ));
    }
    if !setup.polkit_policy {
        notes.push(format!(
            "Crucible polkit policy is not installed at {POLKIT_POLICY_PATH}; install the Arch package."
        ));
    }
    if !setup.polkit_agent {
        notes.push(
            "No polkit authentication agent is running; install hyprpolkitagent or configure the optional helper sudoers rule."
                .to_string(),
        );
    }
    if !setup.polkit_agent && setup.sudo_rule != Some(true) {
        notes.push(format!(
            "The optional helper sudoers rule is not active at {SUDOERS_HELPER_PATH}."
        ));
    }
    if stale_netns {
        notes.push(
            "A stale crucible-attack network namespace exists; run recovery before WiFi operations."
                .to_string(),
        );
    }
    if let Some(error) = disk_error {
        notes.push(format!("Could not read disk space: {error}"));
    } else if disk_free_gb < LOW_DISK_THRESHOLD_GB {
        notes.push(format!("Low disk space: {disk_free_gb:.1} GiB free."));
    }
    if adapters.is_empty() {
        notes.push("No network adapters were detected.".to_string());
    } else if !adapters
        .iter()
        .any(|adapter| adapter.modes.iter().any(|mode| mode == "monitor"))
    {
        notes.push("No adapter reports monitor mode; WiFi capture is unavailable.".to_string());
    }
    notes
}

fn helper_present() -> bool {
    fs::symlink_metadata(HELPER_PATH)
        .map(|metadata| trusted_helper(&metadata))
        .unwrap_or(false)
}

fn setup_status() -> SetupStatus {
    SetupStatus {
        polkit_policy: polkit_policy_present(Path::new(POLKIT_POLICY_PATH)),
        polkit_agent: polkit_agent_running(),
        sudo_rule: sudoers_rule_status(Path::new(SUDOERS_HELPER_PATH)),
    }
}

fn polkit_policy_present(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| {
            metadata.is_file() && metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0
        })
        .unwrap_or(false)
}

fn polkit_agent_running() -> bool {
    let entries = match fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return false,
    };
    let commands = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.chars().all(|character| character.is_ascii_digit()))
        })
        .filter_map(|entry| fs::read(entry.path().join("cmdline")).ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).to_ascii_lowercase());
    polkit_agent_in_commands(commands)
}

fn polkit_agent_in_commands<I>(commands: I) -> bool
where
    I: IntoIterator<Item = String>,
{
    commands.into_iter().any(|command| {
        POLKIT_AGENT_NAMES
            .iter()
            .any(|agent| command.contains(agent))
    })
}

fn sudoers_rule_status(path: &Path) -> Option<bool> {
    match fs::read_to_string(path) {
        Ok(text) => Some(
            text.lines()
                .any(|line| sudoers_line_allows_helper(line, HELPER_PATH)),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn sudoers_line_allows_helper(line: &str, helper: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let Some((_, command)) = trimmed.split_once("NOPASSWD:") else {
        return false;
    };
    command.trim() == helper
}

fn trusted_helper(metadata: &fs::Metadata) -> bool {
    metadata.is_file()
        && metadata.permissions().mode() & 0o111 != 0
        && metadata.permissions().mode() & 0o022 == 0
        && metadata.uid() == 0
}

fn stale_netns() -> bool {
    [
        "/run/netns/crucible-attack",
        "/var/run/netns/crucible-attack",
    ]
    .iter()
    .any(|path| Path::new(path).exists())
}

fn disk_free_gb() -> Result<f64, AppError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let path = home.as_deref().unwrap_or_else(|| Path::new("/"));
    let stats = statvfs(path)
        .map_err(|error| AppError::new(format!("failed to read free disk space: {error}")))?;
    let bytes = u128::from(stats.blocks_available()) * u128::from(stats.fragment_size());
    Ok(bytes as f64 / GIB_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::Bus;

    fn tool(id: &str, installed: bool, required: bool) -> ToolReport {
        ToolReport {
            id: id.to_string(),
            binary: id.to_string(),
            installed,
            version: None,
            required,
        }
    }

    fn adapter(name: &str, modes: &[&str]) -> Adapter {
        Adapter {
            name: name.to_string(),
            driver: "test".to_string(),
            bus: Bus::Usb,
            mac: "00:00:00:00:00:00".to_string(),
            modes: modes.iter().map(|mode| (*mode).to_string()).collect(),
            internal: false,
        }
    }

    fn setup(polkit_policy: bool, polkit_agent: bool, sudo_rule: Option<bool>) -> SetupStatus {
        SetupStatus {
            polkit_policy,
            polkit_agent,
            sudo_rule,
        }
    }

    #[test]
    fn notes_name_missing_required_tools_and_stale_namespace() {
        let tools = [tool("nmap", false, true), tool("hydra", false, false)];
        let adapters = [adapter("wlan0", &["managed", "monitor"])];

        let setup = setup(true, true, Some(true));
        let notes = notes_for(&tools, &adapters, false, 20.0, None, true, &setup);

        assert!(
            notes
                .iter()
                .any(|note| note.contains("Missing required tools: nmap"))
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("crucible-helper is not installed"))
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("stale crucible-attack"))
        );
        assert!(!notes.iter().any(|note| note.contains("Low disk space")));
    }

    #[test]
    fn notes_report_low_disk_and_missing_monitor_mode() {
        let tools = [tool("nmap", true, true), tool("iw", true, true)];
        let adapters = [adapter("wlan0", &["managed"])];

        let setup = setup(true, true, Some(true));
        let notes = notes_for(&tools, &adapters, true, 2.5, None, false, &setup);

        assert!(
            notes
                .iter()
                .any(|note| note.contains("Low disk space: 2.5 GiB"))
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("No adapter reports monitor mode"))
        );
        assert!(notes.iter().all(|note| !note.contains("required tools")));
    }

    #[test]
    fn notes_explain_missing_polkit_agent_policy_and_optional_sudoers_rule() {
        let tools = [tool("nmap", true, true)];
        let adapters = [adapter("wlan0", &["managed", "monitor"])];
        let missing = setup(false, false, Some(false));
        let notes = notes_for(&tools, &adapters, true, 20.0, None, false, &missing);
        assert!(
            notes
                .iter()
                .any(|note| note.contains("polkit policy is not installed"))
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("No polkit authentication agent"))
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("sudoers rule is not active"))
        );

        let sudo_ready = setup(false, false, Some(true));
        let notes = notes_for(&tools, &adapters, true, 20.0, None, false, &sudo_ready);
        assert!(
            notes
                .iter()
                .any(|note| note.contains("No polkit authentication agent"))
        );
        assert!(
            !notes
                .iter()
                .any(|note| note.contains("sudoers rule is not active"))
        );

        let unknown_rule = setup(true, true, None);
        let notes = notes_for(&tools, &adapters, true, 20.0, None, false, &unknown_rule);
        assert!(notes.is_empty(), "unexpected notes: {notes:?}");
    }

    #[test]
    fn sudoers_rule_requires_nopasswd_on_the_exact_helper_path() {
        assert!(sudoers_line_allows_helper(
            "%wheel ALL=(root) NOPASSWD: /usr/lib/crucible/crucible-helper",
            HELPER_PATH
        ));
        assert!(sudoers_line_allows_helper(
            "alice ALL=(root) NOPASSWD:/usr/lib/crucible/crucible-helper",
            HELPER_PATH
        ));
        assert!(!sudoers_line_allows_helper(
            "%wheel ALL=(root) NOPASSWD: ALL",
            HELPER_PATH
        ));
        assert!(!sudoers_line_allows_helper(
            "%wheel ALL=(root) PASSWD: /usr/lib/crucible/crucible-helper",
            HELPER_PATH
        ));
        assert!(!sudoers_line_allows_helper(
            "# %wheel ALL=(root) NOPASSWD: /usr/lib/crucible/crucible-helper",
            HELPER_PATH
        ));
        assert!(!sudoers_line_allows_helper(
            "%wheel ALL=(root) NOPASSWD: /usr/lib/crucible/crucible-helper-extra",
            HELPER_PATH
        ));
        let directory = tempfile::tempdir().expect("temp dir");
        let missing = directory.path().join("missing");
        assert_eq!(sudoers_rule_status(&missing), Some(false));
        let allowed = directory.path().join("allowed");
        std::fs::write(
            &allowed,
            "%wheel ALL=(root) NOPASSWD: /usr/lib/crucible/crucible-helper\n",
        )
        .expect("write sudoers fixture");
        assert_eq!(sudoers_rule_status(&allowed), Some(true));
    }

    #[test]
    fn polkit_agent_detection_matches_known_agent_processes() {
        let commands = vec![
            "/usr/bin/brave --type=renderer".to_string(),
            "/usr/lib/polkit-1/polkitd --no-debug".to_string(),
        ];
        assert!(!polkit_agent_in_commands(commands));
        let commands = vec![
            "/usr/lib/polkit-1/polkitd --no-debug".to_string(),
            "/usr/lib/hyprpolkitagent/hyprpolkitagent".to_string(),
        ];
        assert!(polkit_agent_in_commands(commands));
        let commands =
            vec!["/usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1".to_string()];
        assert!(polkit_agent_in_commands(commands));
    }

    #[test]
    fn helper_trust_rejects_group_or_world_writable_files() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("crucible-helper");
        std::fs::write(&path, b"helper").expect("write helper");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).expect("set mode");
        let metadata = std::fs::symlink_metadata(&path).expect("helper metadata");
        assert!(!trusted_helper(&metadata));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("set mode");
        let metadata = std::fs::symlink_metadata(&path).expect("helper metadata");
        assert_eq!(trusted_helper(&metadata), metadata.uid() == 0);
    }
}

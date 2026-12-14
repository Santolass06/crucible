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
const LOW_DISK_THRESHOLD_GB: f64 = 5.0;
const GIB_BYTES: f64 = 1024.0 * 1024.0 * 1024.0;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub tools: Vec<ToolReport>,
    pub adapters: Vec<Adapter>,
    pub helper: bool,
    pub disk_free_gb: f64,
    pub stale_netns: bool,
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
    notes.extend(notes_for(
        &tools,
        &adapters,
        helper,
        disk_free_gb,
        disk_error,
        stale_netns,
    ));
    Ok(DoctorReport {
        tools,
        adapters,
        helper,
        disk_free_gb,
        stale_netns,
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

    #[test]
    fn notes_name_missing_required_tools_and_stale_namespace() {
        let tools = [tool("nmap", false, true), tool("hydra", false, false)];
        let adapters = [adapter("wlan0", &["managed", "monitor"])];

        let notes = notes_for(&tools, &adapters, false, 20.0, None, true);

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

        let notes = notes_for(&tools, &adapters, true, 2.5, None, false);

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

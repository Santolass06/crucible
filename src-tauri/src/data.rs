use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use serde::Serialize;
use tauri::State;

use crate::audit::AuditGate;
use crate::cve::CveGate;
use crate::error::AppError;
use crate::runner::JobRunner;
use crate::settings::{self, Settings, SettingsStore};
use crate::storage::{DataCounts, Store, create_private_dir, now_millis};

const DELETE_CONFIRMATION: &str = "DELETE";
const DATABASE_FILES: [&str; 3] = [
    "crucible.sqlite3",
    "crucible.sqlite3-wal",
    "crucible.sqlite3-shm",
];
const CATEGORY_ORDER: [&str; 12] = [
    "settings", "database", "reports", "wifi", "msf", "labs", "ble", "geomac", "arsenal", "cve",
    "jobs", "other",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataCategory {
    pub id: String,
    pub bytes: u64,
    pub files: u64,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataInventory {
    pub config_dir: String,
    pub data_dir: String,
    pub state_dir: String,
    pub total_bytes: u64,
    pub total_files: u64,
    pub categories: Vec<DataCategory>,
    pub counts: DataCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataCleanupReport {
    pub removed_files: u64,
    pub removed_bytes: u64,
    pub rows_cleared: i64,
    pub settings_reset: bool,
    pub completed_at: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ScanTotals {
    files: u64,
    bytes: u64,
}

fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(home) = std::env::var_os("HOME") {
        let home = Path::new(&home);
        if home.is_absolute()
            && let Ok(relative) = path.strip_prefix(home)
        {
            if relative.as_os_str().is_empty() {
                return "~".to_string();
            }
            return format!("~/{}", relative.display());
        }
    }
    text
}

fn measure_path(path: &Path) -> Result<ScanTotals, AppError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ScanTotals::default());
        }
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        return Ok(ScanTotals { files: 1, bytes: 0 });
    }
    if metadata.is_file() {
        return Ok(ScanTotals {
            files: 1,
            bytes: metadata.len(),
        });
    }
    if !metadata.is_dir() {
        return Ok(ScanTotals { files: 1, bytes: 0 });
    }
    let mut totals = ScanTotals::default();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = measure_path(&entry.path())?;
        totals.bytes = totals.bytes.saturating_add(child.bytes);
        totals.files = totals.files.saturating_add(child.files);
    }
    Ok(totals)
}

fn data_category(name: &str) -> &'static str {
    if name.starts_with("crucible.sqlite3") {
        return "database";
    }
    match name {
        "reports" => "reports",
        "handshakes" | "wordlists" | "captures" | "wifi.json" => "wifi",
        "msf" | "payloads" => "msf",
        "lab" => "labs",
        "ble" => "ble",
        "geomac" => "geomac",
        "arsenal.json" => "arsenal",
        "cve-pack" => "cve",
        "jobs" | "state" => "jobs",
        _ => "other",
    }
}

fn add_scan(
    totals: &mut BTreeMap<&'static str, ScanTotals>,
    category: &'static str,
    path: &Path,
) -> Result<(), AppError> {
    let scan = measure_path(path)?;
    let entry = totals.entry(category).or_default();
    entry.bytes = entry.bytes.saturating_add(scan.bytes);
    entry.files = entry.files.saturating_add(scan.files);
    Ok(())
}

pub fn inventory_for(
    store: &Store,
    config_dir: &Path,
    state_dir: &Path,
) -> Result<DataInventory, AppError> {
    let mut totals: BTreeMap<&'static str, ScanTotals> = BTreeMap::new();
    add_scan(&mut totals, "settings", config_dir)?;
    for entry in fs::read_dir(store.data_dir())? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let category = data_category(&name);
        add_scan(&mut totals, category, &entry.path())?;
    }
    if state_dir != store.data_dir() {
        add_scan(&mut totals, "jobs", state_dir)?;
    }
    let mut categories = Vec::new();
    for id in CATEGORY_ORDER {
        let scan = totals.get(id).copied().unwrap_or_default();
        let path = match id {
            "settings" => display_path(config_dir),
            "jobs" => display_path(state_dir),
            _ => display_path(store.data_dir()),
        };
        categories.push(DataCategory {
            id: id.to_string(),
            bytes: scan.bytes,
            files: scan.files,
            path,
        });
    }
    let total_bytes = categories.iter().map(|item| item.bytes).sum();
    let total_files = categories.iter().map(|item| item.files).sum();
    Ok(DataInventory {
        config_dir: display_path(config_dir),
        data_dir: display_path(store.data_dir()),
        state_dir: display_path(state_dir),
        total_bytes,
        total_files,
        categories,
        counts: store.data_counts()?,
    })
}

fn remove_entries(root: &Path, keep_database: bool) -> Result<ScanTotals, AppError> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ScanTotals::default());
        }
        Err(error) => return Err(error.into()),
    };
    let mut totals = ScanTotals::default();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if keep_database
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| DATABASE_FILES.contains(&name))
        {
            continue;
        }
        let scan = measure_path(&path)?;
        remove_path(&path)?;
        totals.bytes = totals.bytes.saturating_add(scan.bytes);
        totals.files = totals.files.saturating_add(scan.files);
    }
    Ok(totals)
}

fn remove_path(path: &Path) -> Result<(), AppError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        fs::remove_file(path)?;
        return Ok(());
    }
    remove_entries(path, false)?;
    fs::remove_dir(path)?;
    Ok(())
}

fn total_rows(counts: &DataCounts) -> i64 {
    counts.projects
        + counts.jobs
        + counts.audits
        + counts.cve_runs
        + counts.arsenal_runs
        + counts.wifi_handshakes
        + counts.wordlists
        + counts.crack_runs
        + counts.msf_modules
        + counts.msf_payloads
        + counts.msf_lab_sessions
        + counts.lab_sessions
        + counts.lab_packages
        + counts.ble_devices
        + counts.ble_hfp_recordings
        + counts.geomac_pins
        + counts.cve_pack_updates
}

fn ensure_idle(active_jobs: usize, audit_running: bool, cve_running: bool) -> Result<(), AppError> {
    if active_jobs > 0 {
        return Err(AppError::invalid(
            "stop active jobs before deleting local data",
        ));
    }
    if audit_running {
        return Err(AppError::invalid(
            "wait for the running home audit before deleting local data",
        ));
    }
    if cve_running {
        return Err(AppError::invalid(
            "wait for the running CVE check before deleting local data",
        ));
    }
    Ok(())
}

pub fn delete_all_for(
    store: &Store,
    settings_store: &SettingsStore,
    config_dir: &Path,
    state_dir: &Path,
    confirm: &str,
) -> Result<DataCleanupReport, AppError> {
    if confirm.trim() != DELETE_CONFIRMATION {
        return Err(AppError::invalid(
            "type DELETE exactly to confirm deleting all local Crucible data",
        ));
    }
    let before = store.data_counts()?;
    let rows_cleared = total_rows(&before).saturating_sub(1);
    store.wipe_all()?;
    let mut removed = remove_entries(store.data_dir(), true)?;
    if state_dir != store.data_dir() {
        let state_removed = remove_entries(state_dir, false)?;
        removed.files = removed.files.saturating_add(state_removed.files);
        removed.bytes = removed.bytes.saturating_add(state_removed.bytes);
    }
    let config_removed = remove_entries(config_dir, false)?;
    removed.files = removed.files.saturating_add(config_removed.files);
    removed.bytes = removed.bytes.saturating_add(config_removed.bytes);
    let _ = settings_store.reset_to_defaults()?;
    let reset = settings_store.get()?;
    if reset != Settings::default() {
        return Err(AppError::new("settings did not reset to defaults"));
    }
    create_private_dir(store.data_dir())?;
    create_private_dir(store.reports_dir())?;
    create_private_dir(store.jobs_dir())?;
    if state_dir != store.data_dir() {
        create_private_dir(state_dir)?;
    }
    let metadata = fs::metadata(store.data_dir())?;
    if metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError::new("data directory is not private after cleanup"));
    }
    Ok(DataCleanupReport {
        removed_files: removed.files,
        removed_bytes: removed.bytes,
        rows_cleared,
        settings_reset: true,
        completed_at: now_millis(),
    })
}

#[tauri::command]
pub fn data_inventory(store: State<'_, Store>) -> Result<DataInventory, AppError> {
    let config_dir = settings::config_dir()?;
    inventory_for(store.inner(), &config_dir, store.state_dir())
}

#[tauri::command]
pub fn data_delete_all(
    store: State<'_, Store>,
    settings_store: State<'_, SettingsStore>,
    runner: State<'_, JobRunner>,
    audit_gate: State<'_, AuditGate>,
    cve_gate: State<'_, CveGate>,
    confirm: String,
) -> Result<DataCleanupReport, AppError> {
    ensure_idle(
        runner.active_count(),
        audit_gate.is_running(),
        cve_gate.is_running(),
    )?;
    let config_dir = settings::config_dir()?;
    let state_dir = store.state_dir().to_path_buf();
    delete_all_for(
        store.inner(),
        settings_store.inner(),
        &config_dir,
        &state_dir,
        &confirm,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::JobRecord;
    use crate::storage::JobStatus;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::tempdir;

    fn add_job(store: &Store, id: &str) {
        let now = now_millis();
        store
            .insert_job(&JobRecord {
                id: id.to_string(),
                project_id: "scratch".to_string(),
                tool: "nmap".to_string(),
                args: vec!["-sn".to_string(), "127.0.0.1".to_string()],
                cwd: None,
                status: JobStatus::Exited,
                exit_code: Some(0),
                started_at: now,
                finished_at: Some(now),
                output_path: None,
                audit_id: None,
                audit_stage: None,
            })
            .expect("insert job");
    }

    fn prepare_fixture() -> (
        tempfile::TempDir,
        Store,
        SettingsStore,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let temp = tempdir().expect("tempdir");
        let data_dir = temp.path().join("data");
        let state_dir = temp.path().join("state");
        let config_dir = temp.path().join("config");
        let store = Store::open(data_dir.join("crucible.sqlite3")).expect("store");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&config_dir).expect("config dir");
        let settings_path = config_dir.join("settings.json");
        let settings = Settings {
            safety_mode: crate::settings::SafetyMode::Destructive,
            terms_accepted_version: Some(settings::TERMS_VERSION.to_string()),
            theme: crate::settings::Theme::Light,
            active_project_id: Some("scratch".to_string()),
            ble_privacy_level: crate::settings::BlePrivacyLevel::C,
            allow_unsigned_lab_packages: true,
            language: crate::settings::Language::PtPt,
        };
        settings::write_settings_atomic(&settings_path, &settings).expect("settings");
        let settings_store = SettingsStore::for_test_path(settings_path, settings);
        add_job(&store, "job-cleanup-1");
        store
            .create_project("Test project", "127.0.0.1")
            .expect("project");
        fs::create_dir_all(data_dir.join("reports")).expect("reports dir");
        fs::write(data_dir.join("reports").join("report.md"), "evidence bytes")
            .expect("report file");
        fs::create_dir_all(data_dir.join("ble").join("hfp").join("captures")).expect("ble dir");
        fs::write(
            data_dir
                .join("ble")
                .join("hfp")
                .join("captures")
                .join("a.cruhfp"),
            "encrypted",
        )
        .expect("recording");
        fs::create_dir_all(data_dir.join("lab")).expect("lab dir");
        fs::write(data_dir.join("lab").join("signing.key"), "key").expect("key");
        fs::create_dir_all(data_dir.join("cve-pack")).expect("cve dir");
        fs::write(data_dir.join("cve-pack").join("pack.json"), "pack").expect("pack file");
        fs::create_dir_all(state_dir.join("jobs")).expect("jobs dir");
        fs::write(state_dir.join("jobs").join("job.jsonl"), "job bytes").expect("job log");
        (temp, store, settings_store, config_dir, state_dir, data_dir)
    }

    #[test]
    fn inventory_reports_categories_counts_and_totals_without_home_paths() {
        let (_temp, store, _settings, config_dir, state_dir, data_dir) = prepare_fixture();
        let inventory = inventory_for(&store, &config_dir, &state_dir).expect("inventory");
        assert_eq!(inventory.counts.projects, 2);
        assert_eq!(inventory.counts.jobs, 1);
        assert!(inventory.total_bytes > 0);
        assert!(inventory.total_files >= 6);
        let category = |id: &str| {
            inventory
                .categories
                .iter()
                .find(|item| item.id == id)
                .expect("category")
        };
        assert_eq!(category("settings").files, 1);
        assert_eq!(category("reports").files, 1);
        assert_eq!(category("ble").files, 1);
        assert_eq!(category("labs").files, 1);
        assert_eq!(category("cve").files, 1);
        assert!(category("database").files >= 1);
        assert_eq!(inventory.data_dir, display_path(&data_dir));
        assert_eq!(
            display_path(&Path::new(&std::env::var_os("HOME").expect("home")).join("x")),
            "~/x"
        );
        assert!(inventory.data_dir.starts_with("~/") || inventory.data_dir.starts_with("/tmp/"));
        for id in CATEGORY_ORDER {
            assert!(category(id).id == id);
        }
    }

    #[test]
    fn delete_all_requires_literal_confirmation_and_clears_rows_files_and_settings() {
        let (temp, store, settings_store, config_dir, state_dir, data_dir) = prepare_fixture();
        let outside = temp.path().join("outside");
        fs::write(&outside, "keep").expect("outside sentinel");
        symlink(&outside, data_dir.join("reports").join("link-out")).expect("symlink");

        let error = delete_all_for(&store, &settings_store, &config_dir, &state_dir, "delete")
            .expect_err("lowercase must fail");
        assert!(error.message.contains("DELETE"));
        assert_eq!(store.data_counts().expect("counts").jobs, 1);
        assert!(data_dir.join("reports").join("report.md").exists());

        let report = delete_all_for(&store, &settings_store, &config_dir, &state_dir, "DELETE")
            .expect("delete");
        assert!(report.rows_cleared >= 2);
        assert_eq!(report.removed_files, 7);
        assert!(report.removed_bytes > 100);
        assert!(report.settings_reset);
        assert_eq!(
            store.data_counts().expect("counts after"),
            DataCounts {
                projects: 1,
                jobs: 0,
                audits: 0,
                cve_runs: 0,
                arsenal_runs: 0,
                wifi_handshakes: 0,
                wordlists: 0,
                crack_runs: 0,
                msf_modules: 0,
                msf_payloads: 0,
                msf_lab_sessions: 0,
                lab_sessions: 0,
                lab_packages: 0,
                ble_devices: 0,
                ble_hfp_recordings: 0,
                geomac_pins: 0,
                cve_pack_updates: 0,
            }
        );
        assert_eq!(
            store.list_projects().expect("projects"),
            vec![crate::storage::Project {
                id: "scratch".to_string(),
                name: "Scratch".to_string(),
                scope: String::new(),
                created_at: store.list_projects().expect("projects")[0].created_at,
                updated_at: store.list_projects().expect("projects")[0].updated_at,
            }]
        );
        assert_eq!(settings_store.get().expect("settings"), Settings::default());
        assert!(!config_dir.join("settings.json").exists());
        assert!(!data_dir.join("reports").join("report.md").exists());
        assert!(!data_dir.join("ble").exists());
        assert!(!data_dir.join("lab").exists());
        assert!(!data_dir.join("cve-pack").exists());
        assert!(!state_dir.join("jobs").join("job.jsonl").exists());
        assert_eq!(fs::read_to_string(&outside).expect("outside kept"), "keep");
        assert!(data_dir.is_dir());
        assert!(data_dir.join("reports").is_dir());
        assert_eq!(
            fs::metadata(&data_dir).expect("meta").permissions().mode() & 0o077,
            0
        );
        let after = inventory_for(&store, &config_dir, &state_dir).expect("inventory after");
        assert_eq!(after.counts.jobs, 0);
        let category = |id: &str| {
            after
                .categories
                .iter()
                .find(|item| item.id == id)
                .expect("category")
        };
        for id in [
            "settings", "reports", "ble", "labs", "cve", "jobs", "wifi", "msf", "geomac",
        ] {
            assert_eq!(category(id).files, 0, "{id} should be empty");
        }
        for name in DATABASE_FILES {
            let path = data_dir.join(name);
            if let Ok(bytes) = fs::read(&path) {
                assert!(
                    !bytes
                        .windows(b"Test project".len())
                        .any(|window| window == b"Test project"),
                    "{name} still contains deleted row data"
                );
            }
        }
    }

    #[test]
    fn delete_all_refuses_while_jobs_audits_or_cve_checks_run() {
        assert!(ensure_idle(0, false, false).is_ok());
        assert!(ensure_idle(1, false, false).is_err());
        assert!(ensure_idle(0, true, false).is_err());
        assert!(ensure_idle(0, false, true).is_err());
    }
}

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::error::AppError;

pub const TERMS_VERSION: &str = "2026-12-14";

const MAX_TERMS_VERSION_LENGTH: usize = 64;
const TEMP_FILE_ATTEMPTS: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SafetyMode {
    #[default]
    Safe,
    Intrusive,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Settings {
    pub safety_mode: SafetyMode,
    pub terms_accepted_version: Option<String>,
    pub theme: Theme,
}

pub struct SettingsStore {
    path: Option<PathBuf>,
    settings: Mutex<Settings>,
}

impl SettingsStore {
    pub fn open_default() -> Self {
        match settings_path() {
            Ok(path) => {
                let settings = read_settings(&path).ok().flatten().unwrap_or_default();
                Self::new(Some(path), settings)
            }
            Err(_) => Self::new(None, Settings::default()),
        }
    }

    fn new(path: Option<PathBuf>, settings: Settings) -> Self {
        Self {
            path,
            settings: Mutex::new(settings),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Settings>, AppError> {
        self.settings
            .lock()
            .map_err(|_| AppError::new("settings state is unavailable"))
    }

    pub fn get(&self) -> Result<Settings, AppError> {
        self.lock().map(|settings| settings.clone())
    }

    fn update<F>(&self, change: F) -> Result<Settings, AppError>
    where
        F: FnOnce(Settings) -> Settings,
    {
        let path = self
            .path
            .as_deref()
            .ok_or_else(|| AppError::new("the configuration directory could not be determined"))?;
        let mut guard = self.lock()?;
        let next = change(guard.clone());
        write_settings_atomic(path, &next)?;
        *guard = next.clone();
        Ok(next)
    }
}

#[tauri::command]
pub fn get_settings(state: State<'_, SettingsStore>) -> Result<Settings, AppError> {
    state.get()
}

#[tauri::command]
pub fn set_safety_mode(
    state: State<'_, SettingsStore>,
    mode: SafetyMode,
) -> Result<Settings, AppError> {
    state.update(|mut settings| {
        settings.safety_mode = mode;
        settings
    })
}

#[tauri::command]
pub fn accept_terms(
    state: State<'_, SettingsStore>,
    version: Option<String>,
) -> Result<Settings, AppError> {
    let version = version.unwrap_or_else(|| TERMS_VERSION.to_string());
    let version = version.trim().to_string();
    validate_terms_version(&version)?;
    state.update(|mut settings| {
        settings.terms_accepted_version = Some(version);
        settings
    })
}

fn validate_terms_version(version: &str) -> Result<(), AppError> {
    if version.is_empty()
        || version.chars().count() > MAX_TERMS_VERSION_LENGTH
        || version.chars().any(char::is_control)
    {
        return Err(AppError::invalid(
            "terms version must be 1 to 64 printable characters",
        ));
    }
    Ok(())
}

pub fn settings_path() -> Result<PathBuf, AppError> {
    Ok(config_dir()?.join("settings.json"))
}

fn config_dir() -> Result<PathBuf, AppError> {
    let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME");
    let home = std::env::var_os("HOME");
    resolve_config_dir(xdg_config_home.as_deref(), home.as_deref())
}

fn resolve_config_dir(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    if let Some(xdg_config_home) = xdg_config_home {
        let candidate = Path::new(xdg_config_home);
        if candidate.is_absolute() {
            return Ok(candidate.join("crucible"));
        }
    }
    let home =
        home.ok_or_else(|| AppError::new("HOME is not set and XDG_CONFIG_HOME is not absolute"))?;
    let home = Path::new(home);
    if !home.is_absolute() {
        return Err(AppError::new("HOME must be an absolute path"));
    }
    Ok(home.join(".config").join("crucible"))
}

pub fn read_settings(path: &Path) -> Result<Option<Settings>, AppError> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| AppError::new(format!("failed to parse {}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub fn write_settings_atomic(path: &Path, settings: &Settings) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut data = serde_json::to_vec_pretty(settings)?;
    data.push(b'\n');
    let temporary = write_temporary(parent, &data)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn write_temporary(parent: &Path, data: &[u8]) -> Result<PathBuf, AppError> {
    for attempt in 0..TEMP_FILE_ATTEMPTS {
        let temporary = parent.join(format!(
            ".settings.json.tmp-{}-{attempt}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(mut file) => {
                let written = file.write_all(data).and_then(|()| file.sync_all());
                if let Err(error) = written {
                    let _ = fs::remove_file(&temporary);
                    return Err(error.into());
                }
                return Ok(temporary);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(AppError::new("failed to create a temporary settings file"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn settings_round_trip_and_atomic_write() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("crucible/settings.json");
        let settings = Settings {
            safety_mode: SafetyMode::Intrusive,
            terms_accepted_version: Some(TERMS_VERSION.to_string()),
            theme: Theme::Light,
        };

        write_settings_atomic(&path, &settings).expect("atomic write");

        assert_eq!(read_settings(&path).expect("read settings"), Some(settings));

        let replacement = Settings {
            safety_mode: SafetyMode::Destructive,
            terms_accepted_version: None,
            theme: Theme::Dark,
        };
        write_settings_atomic(&path, &replacement).expect("atomic replace");
        assert_eq!(
            read_settings(&path).expect("read replacement"),
            Some(replacement)
        );

        let raw = fs::read_to_string(&path).expect("read raw settings");
        assert!(raw.ends_with('\n'));

        let entries: Vec<_> = fs::read_dir(path.parent().expect("parent"))
            .expect("list settings directory")
            .map(|entry| entry.expect("directory entry").file_name())
            .filter(|name| name.to_string_lossy().starts_with(".settings.json.tmp"))
            .collect();
        assert!(entries.is_empty(), "temporary files remained: {entries:?}");
    }

    #[test]
    fn settings_missing_file_reads_as_none() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("settings.json");
        assert_eq!(read_settings(&path).expect("missing file"), None);
    }

    #[test]
    fn settings_store_persists_changes() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("settings.json");
        let store = SettingsStore::new(Some(path.clone()), Settings::default());

        let updated = store
            .update(|mut settings| {
                settings.safety_mode = SafetyMode::Destructive;
                settings
            })
            .expect("persist settings");

        assert_eq!(updated.safety_mode, SafetyMode::Destructive);
        assert_eq!(read_settings(&path).expect("read settings"), Some(updated));
    }

    #[test]
    fn safety_mode_parses_contract_values() {
        for (raw, expected) in [
            ("\"safe\"", SafetyMode::Safe),
            ("\"intrusive\"", SafetyMode::Intrusive),
            ("\"destructive\"", SafetyMode::Destructive),
        ] {
            assert_eq!(
                serde_json::from_str::<SafetyMode>(raw).expect("parse mode"),
                expected
            );
        }
        assert!(serde_json::from_str::<SafetyMode>("\"lab\"").is_err());
        assert_eq!(
            serde_json::to_string(&SafetyMode::Destructive).expect("serialize mode"),
            "\"destructive\""
        );
        assert_eq!(
            serde_json::from_str::<Theme>("\"light\"").expect("parse theme"),
            Theme::Light
        );
        assert!(serde_json::from_str::<Theme>("\"auto\"").is_err());
    }

    #[test]
    fn settings_defaults_are_safe() {
        let settings: Settings = serde_json::from_str("{}").expect("default settings");
        assert_eq!(settings.safety_mode, SafetyMode::Safe);
        assert_eq!(settings.terms_accepted_version, None);
        assert_eq!(settings.theme, Theme::Dark);
    }

    #[test]
    fn settings_reject_unknown_safety_mode() {
        let raw = r#"{"safety_mode":"lab","theme":"dark"}"#;
        assert!(serde_json::from_str::<Settings>(raw).is_err());
    }

    #[test]
    fn config_dir_prefers_absolute_xdg_config_home() {
        let resolved = resolve_config_dir(Some(OsStr::new("/custom/config")), None)
            .expect("resolve xdg config");
        assert_eq!(resolved, PathBuf::from("/custom/config/crucible"));
    }

    #[test]
    fn config_dir_falls_back_to_home_for_relative_xdg_config_home() {
        let resolved = resolve_config_dir(
            Some(OsStr::new("relative/config")),
            Some(OsStr::new("/home/tester")),
        )
        .expect("resolve home config");
        assert_eq!(resolved, PathBuf::from("/home/tester/.config/crucible"));
    }

    #[test]
    fn config_dir_requires_a_home_when_xdg_is_unusable() {
        assert!(resolve_config_dir(Some(OsStr::new("relative")), None).is_err());
    }

    #[test]
    fn terms_version_validation_rejects_empty_and_control_characters() {
        assert!(validate_terms_version("").is_err());
        assert!(validate_terms_version("line\nbreak").is_err());
        assert!(validate_terms_version(&"1".repeat(65)).is_err());
        assert!(validate_terms_version(TERMS_VERSION).is_ok());
    }
}

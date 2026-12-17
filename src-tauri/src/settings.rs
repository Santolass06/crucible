use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::error::AppError;

pub const TERMS_VERSION: &str = "2026-12-14";

const MAX_TERMS_VERSION_LENGTH: usize = 64;
const MAX_PROJECT_ID_LENGTH: usize = 64;
const MAX_SETTINGS_BYTES: u64 = 64 * 1024;
const TEMP_FILE_ATTEMPTS: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SafetyMode {
    #[default]
    Safe,
    Intrusive,
    Destructive,
}

impl SafetyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SafetyMode::Safe => "safe",
            SafetyMode::Intrusive => "intrusive",
            SafetyMode::Destructive => "destructive",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "safe" => Some(SafetyMode::Safe),
            "intrusive" => Some(SafetyMode::Intrusive),
            "destructive" => Some(SafetyMode::Destructive),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            SafetyMode::Safe => 0,
            SafetyMode::Intrusive => 1,
            SafetyMode::Destructive => 2,
        }
    }

    pub fn allows(self, variant: Self) -> bool {
        variant.rank() <= self.rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    #[serde(rename = "en")]
    En,
    #[serde(rename = "pt-PT")]
    PtPt,
}

impl Language {
    pub fn as_str(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::PtPt => "pt-PT",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "en" => Some(Language::En),
            "pt-PT" => Some(Language::PtPt),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BlePrivacyLevel {
    #[default]
    A,
    B,
    C,
}

impl BlePrivacyLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            BlePrivacyLevel::A => "a",
            BlePrivacyLevel::B => "b",
            BlePrivacyLevel::C => "c",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "a" => Some(BlePrivacyLevel::A),
            "b" => Some(BlePrivacyLevel::B),
            "c" => Some(BlePrivacyLevel::C),
            _ => None,
        }
    }

    pub fn permits_normal_capture(self) -> bool {
        matches!(self, BlePrivacyLevel::C)
    }

    pub fn encrypts_recordings(self) -> bool {
        !matches!(self, BlePrivacyLevel::A)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Settings {
    pub safety_mode: SafetyMode,
    pub terms_accepted_version: Option<String>,
    pub theme: Theme,
    pub active_project_id: Option<String>,
    pub ble_privacy_level: BlePrivacyLevel,
    pub allow_unsigned_lab_packages: bool,
    pub language: Language,
}

#[derive(Clone)]
pub struct SettingsStore {
    path: Option<PathBuf>,
    settings: Arc<Mutex<Settings>>,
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
            settings: Arc::new(Mutex::new(settings)),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(mode: SafetyMode) -> Self {
        Self::new(
            None,
            Settings {
                safety_mode: mode,
                ..Settings::default()
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_path(path: PathBuf, settings: Settings) -> Self {
        Self::new(Some(path), settings)
    }

    pub fn reset_to_defaults(&self) -> Result<bool, AppError> {
        let mut guard = self.lock()?;
        let mut removed = false;
        if let Some(path) = self.path.as_deref() {
            match fs::remove_file(path) {
                Ok(()) => removed = true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        *guard = Settings::default();
        Ok(removed)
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
pub async fn set_safety_mode(
    state: State<'_, SettingsStore>,
    wifi: State<'_, crate::wifi::WifiState>,
    ble: State<'_, crate::ble::BleState>,
    mode: SafetyMode,
) -> Result<Settings, AppError> {
    let previous = state.get()?.safety_mode;
    let updated = state.update(|mut settings| {
        settings.safety_mode = mode;
        settings
    })?;
    if mode.rank() < previous.rank() {
        crate::wifi::stop_for_safety_drop(wifi.inner()).await;
        crate::ble::drop_for_safety(ble.inner());
    }
    Ok(updated)
}

#[tauri::command]
pub fn set_ble_privacy_level(
    state: State<'_, SettingsStore>,
    ble: State<'_, crate::ble::BleState>,
    level: BlePrivacyLevel,
) -> Result<Settings, AppError> {
    let previous = state.get()?.ble_privacy_level;
    let updated = state.update(|mut settings| {
        settings.ble_privacy_level = level;
        settings
    })?;
    if previous != level {
        crate::ble::on_privacy_level_change(ble.inner());
    }
    Ok(updated)
}

#[tauri::command]
pub fn set_lab_package_policy(
    state: State<'_, SettingsStore>,
    allow_unsigned: bool,
) -> Result<Settings, AppError> {
    state.update(|mut settings| {
        settings.allow_unsigned_lab_packages = allow_unsigned;
        settings
    })
}

#[tauri::command]
pub fn set_language(
    state: State<'_, SettingsStore>,
    language: Language,
) -> Result<Settings, AppError> {
    state.update(|mut settings| {
        settings.language = language;
        settings
    })
}

#[tauri::command]
pub fn accept_terms(
    state: State<'_, SettingsStore>,
    version: Option<String>,
) -> Result<Settings, AppError> {
    let version = accepted_version(version)?;
    state.update(|mut settings| {
        settings.terms_accepted_version = Some(version);
        settings
    })
}

pub fn set_active_project(
    state: State<'_, SettingsStore>,
    project_id: String,
) -> Result<Settings, AppError> {
    let project_id = project_id.trim().to_string();
    validate_project_id(&project_id)?;
    state.update(|mut settings| {
        settings.active_project_id = Some(project_id);
        settings
    })
}

fn validate_project_id(project_id: &str) -> Result<(), AppError> {
    if project_id.is_empty()
        || project_id.chars().count() > MAX_PROJECT_ID_LENGTH
        || !project_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(AppError::invalid(
            "project id must be 1 to 64 ASCII alphanumeric, dash or underscore characters",
        ));
    }
    Ok(())
}

fn accepted_version(version: Option<String>) -> Result<String, AppError> {
    if let Some(version) = version {
        let version = version.trim();
        validate_terms_version(version)?;
        if version != TERMS_VERSION {
            return Err(AppError::invalid(
                "terms version does not match the bundled terms",
            ));
        }
    }
    Ok(TERMS_VERSION.to_string())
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

pub(crate) fn config_dir() -> Result<PathBuf, AppError> {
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
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        ensure_private_directory(parent)?;
    }
    let metadata = file.metadata()?;
    if metadata.len() > MAX_SETTINGS_BYTES {
        return Err(AppError::new(format!(
            "settings file exceeds {MAX_SETTINGS_BYTES} bytes"
        )));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SETTINGS_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SETTINGS_BYTES {
        return Err(AppError::new(format!(
            "settings file exceeds {MAX_SETTINGS_BYTES} bytes"
        )));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| AppError::new(format!("failed to parse {}: {error}", path.display())))
}

pub fn write_settings_atomic(path: &Path, settings: &Settings) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(parent)?;
    ensure_private_directory(parent)?;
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

fn ensure_private_directory(path: &Path) -> Result<(), AppError> {
    let metadata = fs::metadata(path)?;
    let effective = nix::unistd::geteuid().as_raw();
    if metadata.uid() != effective {
        return Err(AppError::new(
            "settings directory is not owned by the current user",
        ));
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(AppError::new(
            "settings directory is writable by group or others",
        ));
    }
    Ok(())
}

fn write_temporary(parent: &Path, data: &[u8]) -> Result<PathBuf, AppError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or_default();
    for attempt in 0..TEMP_FILE_ATTEMPTS {
        let temporary = parent.join(format!(
            ".settings.json.tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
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
            active_project_id: Some("scratch".to_string()),
            ble_privacy_level: BlePrivacyLevel::B,
            allow_unsigned_lab_packages: true,
            language: Language::PtPt,
        };

        write_settings_atomic(&path, &settings).expect("atomic write");

        assert_eq!(read_settings(&path).expect("read settings"), Some(settings));

        let replacement = Settings {
            safety_mode: SafetyMode::Destructive,
            terms_accepted_version: None,
            theme: Theme::Dark,
            active_project_id: None,
            ble_privacy_level: BlePrivacyLevel::A,
            allow_unsigned_lab_packages: false,
            language: Language::En,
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
    fn safety_mode_allows_only_at_or_below_the_current_rank() {
        use SafetyMode::{Destructive, Intrusive, Safe};
        assert!(Safe.allows(Safe));
        assert!(!Safe.allows(Intrusive));
        assert!(!Safe.allows(Destructive));
        assert!(Intrusive.allows(Safe));
        assert!(Intrusive.allows(Intrusive));
        assert!(!Intrusive.allows(Destructive));
        assert!(Destructive.allows(Safe));
        assert!(Destructive.allows(Intrusive));
        assert!(Destructive.allows(Destructive));
        for mode in [Safe, Intrusive, Destructive] {
            assert_eq!(SafetyMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(SafetyMode::parse("lab"), None);
    }

    #[test]
    fn settings_defaults_are_safe() {
        let settings: Settings = serde_json::from_str("{}").expect("default settings");
        assert_eq!(settings.safety_mode, SafetyMode::Safe);
        assert_eq!(settings.terms_accepted_version, None);
        assert_eq!(settings.theme, Theme::Dark);
        assert_eq!(settings.active_project_id, None);
        assert_eq!(settings.ble_privacy_level, BlePrivacyLevel::A);
        assert!(!settings.allow_unsigned_lab_packages);
        assert_eq!(settings.language, Language::En);
    }

    #[test]
    fn language_parses_contract_values_and_old_settings_default_to_english() {
        for (raw, expected) in [("\"en\"", Language::En), ("\"pt-PT\"", Language::PtPt)] {
            assert_eq!(
                serde_json::from_str::<Language>(raw).expect("parse language"),
                expected
            );
            assert_eq!(Language::parse(expected.as_str()), Some(expected));
        }
        assert!(serde_json::from_str::<Language>("\"pt\"").is_err());
        assert_eq!(Language::parse("fr"), None);
        assert_eq!(
            serde_json::to_string(&Language::PtPt).expect("serialize language"),
            "\"pt-PT\""
        );
        let old: Settings =
            serde_json::from_str("{\"safety_mode\":\"safe\"}").expect("old settings");
        assert_eq!(old.language, Language::En);
        let stored = Settings {
            language: Language::PtPt,
            ..Settings::default()
        };
        let raw = serde_json::to_string(&stored).expect("serialize settings");
        assert!(raw.contains("\"language\":\"pt-PT\""));
    }

    #[test]
    fn ble_privacy_level_parses_contract_values_and_never_persists_keys() {
        assert_eq!(BlePrivacyLevel::default(), BlePrivacyLevel::A);
        for (raw, expected) in [
            ("\"a\"", BlePrivacyLevel::A),
            ("\"b\"", BlePrivacyLevel::B),
            ("\"c\"", BlePrivacyLevel::C),
        ] {
            assert_eq!(
                serde_json::from_str::<BlePrivacyLevel>(raw).expect("parse level"),
                expected
            );
        }
        assert!(serde_json::from_str::<BlePrivacyLevel>("\"d\"").is_err());
        for level in [BlePrivacyLevel::A, BlePrivacyLevel::B, BlePrivacyLevel::C] {
            assert_eq!(BlePrivacyLevel::parse(level.as_str()), Some(level));
            assert!(!level.permits_normal_capture() || level == BlePrivacyLevel::C);
            assert_eq!(level.encrypts_recordings(), level != BlePrivacyLevel::A);
        }
        let store_level = Settings {
            ble_privacy_level: BlePrivacyLevel::C,
            ..Settings::default()
        };
        let serialized = serde_json::to_string(&store_level).expect("serialize settings");
        assert!(serialized.contains("\"ble_privacy_level\":\"c\""));
        assert!(!serialized.contains("account_key"));
    }

    #[test]
    fn project_id_validation_rejects_unsafe_values() {
        assert!(validate_project_id("scratch").is_ok());
        assert!(validate_project_id("project-2026_01").is_ok());
        assert!(validate_project_id("").is_err());
        assert!(validate_project_id("../escape").is_err());
        assert!(validate_project_id("with space").is_err());
        assert!(validate_project_id(&"a".repeat(65)).is_err());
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

    #[test]
    fn accepted_terms_version_must_match_the_bundle() {
        assert_eq!(
            accepted_version(None).expect("current version"),
            TERMS_VERSION
        );
        assert_eq!(
            accepted_version(Some(TERMS_VERSION.to_string())).expect("matching version"),
            TERMS_VERSION
        );
        assert!(accepted_version(Some("2099-01-01".to_string())).is_err());
    }

    #[test]
    fn settings_reject_oversized_files() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("settings.json");
        fs::write(&path, vec![b'a'; MAX_SETTINGS_BYTES as usize + 1]).expect("write settings");
        assert!(read_settings(&path).is_err());
    }

    #[test]
    fn settings_write_uses_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("crucible/settings.json");
        write_settings_atomic(&path, &Settings::default()).expect("atomic write");

        let file_mode = fs::metadata(&path)
            .expect("settings metadata")
            .permissions()
            .mode();
        assert_eq!(file_mode & 0o077, 0);
        let parent_mode = fs::metadata(path.parent().expect("parent"))
            .expect("parent metadata")
            .permissions()
            .mode();
        assert_eq!(parent_mode & 0o077, 0);
    }

    #[test]
    fn settings_reject_group_or_world_writable_directories() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempdir().expect("temp dir");
        let shared = directory.path().join("shared");
        fs::create_dir(&shared).expect("create shared");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).expect("set shared mode");
        let path = shared.join("settings.json");
        assert!(write_settings_atomic(&path, &Settings::default()).is_err());
    }
}

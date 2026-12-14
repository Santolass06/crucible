use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::command::capture_argv;
use crate::error::AppError;
use crate::tools::resolve_binary;

const APP_DIRECTORY: &str = "crucible";
const STORE_FILE: &str = "arsenal.json";
const MAX_IMPORTED_AT_MS: i64 = 253_402_300_799_000;
const SOURCE_SEARCHSPLOIT: &str = "searchsploit";
const STORE_VERSION: u32 = 1;
const MAX_STORE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 500;
const MAX_TITLE_CHARS: usize = 500;
const MAX_PATH_CHARS: usize = 1024;
const MAX_METADATA_CHARS: usize = 64;
const MAX_DATE_CHARS: usize = 32;
const MAX_ID_CHARS: usize = 64;
const MAX_SOURCE_CHARS: usize = 64;
const MAX_NOTES_CHARS: usize = 2000;
const MAX_CVE_ENTRIES: usize = 64;
const MAX_CVE_CHARS: usize = 64;
const MAX_SEARCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_SEARCH_RESULTS: usize = 500;
const MAX_QUERY_CHARS: usize = 256;
const SEARCH_PATIENCE: Duration = Duration::from_secs(20);
const TEMP_FILE_ATTEMPTS: u32 = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExploitSearchHit {
    pub id: String,
    pub title: String,
    pub path: String,
    pub kind: String,
    pub platform: String,
    pub date: String,
    pub cve: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArsenalEntry {
    pub id: String,
    pub title: String,
    pub path: String,
    pub source: String,
    pub cve: Vec<String>,
    pub imported_at: i64,
    pub notes: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArsenalDocument {
    version: u32,
    entries: Vec<ArsenalEntry>,
}

#[derive(Debug)]
pub struct ArsenalStore {
    path: PathBuf,
    entries: Mutex<Vec<ArsenalEntry>>,
}

impl ArsenalStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let path = path.as_ref().to_path_buf();
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        if parent != Path::new(".") {
            crate::storage::create_private_dir(&parent)?;
        }
        let entries = read_entries(&path)?;
        Ok(Self {
            path,
            entries: Mutex::new(entries),
        })
    }

    pub fn open_default() -> Result<Self, AppError> {
        Self::open(default_path()?)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<ArsenalEntry>, AppError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| AppError::new("arsenal store is unavailable"))?;
        Ok(entries.clone())
    }

    pub fn import(&self, hit: &ExploitSearchHit) -> Result<ArsenalEntry, AppError> {
        let entry = entry_from_hit(hit)?;
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| AppError::new("arsenal store is unavailable"))?;
        if let Some(existing) = entries.iter().find(|existing| existing.path == entry.path) {
            return Ok(existing.clone());
        }
        if entries.len() >= MAX_ENTRIES {
            return Err(AppError::invalid(format!(
                "arsenal holds at most {MAX_ENTRIES} entries"
            )));
        }
        let mut next = entries.clone();
        next.push(entry.clone());
        write_document(&self.path, &next)?;
        *entries = next;
        Ok(entry)
    }
}

pub fn parse_searchsploit_json(text: &str) -> Result<Vec<ExploitSearchHit>, AppError> {
    if text.len() > MAX_SEARCH_BYTES {
        return Err(AppError::invalid(format!(
            "searchsploit output exceeds {MAX_SEARCH_BYTES} bytes"
        )));
    }
    let document: Value = serde_json::from_str(text).map_err(|error| {
        AppError::invalid(format!("searchsploit returned invalid JSON: {error}"))
    })?;
    let results = document
        .get("RESULTS_EXPLOIT")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AppError::invalid("searchsploit JSON is missing the RESULTS_EXPLOIT array")
        })?;
    let mut hits = Vec::new();
    let mut paths = HashSet::new();
    for value in results {
        if hits.len() >= MAX_SEARCH_RESULTS {
            break;
        }
        let Some(hit) = hit_from_value(value) else {
            continue;
        };
        if !paths.insert(hit.path.clone()) {
            continue;
        }
        hits.push(hit);
    }
    Ok(hits)
}

pub async fn search(query: &str) -> Result<Vec<ExploitSearchHit>, AppError> {
    let query = valid_query(query)?;
    let binary = resolve_binary("searchsploit")?;
    let captured = capture_argv(
        &binary,
        &["--json", query],
        SEARCH_PATIENCE,
        MAX_SEARCH_BYTES,
    )
    .await?;
    let text = String::from_utf8_lossy(&captured.stdout);
    parse_searchsploit_json(&text)
}

#[tauri::command]
pub async fn arsenal_search(query: String) -> Result<Vec<ExploitSearchHit>, AppError> {
    search(&query).await
}

#[tauri::command]
pub fn arsenal_list() -> Result<Vec<ArsenalEntry>, AppError> {
    with_default_store(|store| store.list())
}

#[tauri::command]
pub fn arsenal_import(hit: ExploitSearchHit) -> Result<ArsenalEntry, AppError> {
    with_default_store(|store| store.import(&hit))
}

fn with_default_store<T>(
    action: impl FnOnce(&ArsenalStore) -> Result<T, AppError>,
) -> Result<T, AppError> {
    static DEFAULT_STORE_LOCK: Mutex<()> = Mutex::new(());
    let _guard = DEFAULT_STORE_LOCK
        .lock()
        .map_err(|_| AppError::new("arsenal store is unavailable"))?;
    let store = ArsenalStore::open_default()?;
    action(&store)
}

fn hit_from_value(value: &Value) -> Option<ExploitSearchHit> {
    let object = value.as_object()?;
    let title = required_field(object.get("Title"), MAX_TITLE_CHARS)?;
    let path = required_field(object.get("Path"), MAX_PATH_CHARS)?;
    let kind = optional_field(object.get("Type"), MAX_METADATA_CHARS)?;
    let platform = optional_field(object.get("Platform"), MAX_METADATA_CHARS)?;
    let date = optional_field(object.get("Date"), MAX_DATE_CHARS)?;
    let cve = cve_field(object.get("CVE"))?;
    Some(ExploitSearchHit {
        id: derive_id(&path),
        title,
        path,
        kind,
        platform,
        date,
        cve,
    })
}

fn required_field(value: Option<&Value>, max: usize) -> Option<String> {
    let trimmed = value?.as_str()?.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn optional_field(value: Option<&Value>, max: usize) -> Option<String> {
    let Some(value) = value else {
        return Some(String::new());
    };
    if value.is_null() {
        return Some(String::new());
    }
    let trimmed = value.as_str()?.trim();
    if trimmed.chars().count() > max || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_string())
}

fn cve_field(value: Option<&Value>) -> Option<Vec<String>> {
    match value {
        None => Some(Vec::new()),
        Some(Value::Null) => Some(Vec::new()),
        Some(Value::String(text)) => {
            let mut output = Vec::new();
            append_cve_tokens(text, &mut output)?;
            Some(output)
        }
        Some(Value::Array(items)) => {
            let mut output = Vec::new();
            for item in items {
                append_cve_tokens(item.as_str()?, &mut output)?;
            }
            Some(output)
        }
        Some(_) => None,
    }
}

fn append_cve_tokens(text: &str, output: &mut Vec<String>) -> Option<()> {
    for token in text.split([';', ',']) {
        let cve = token.trim().to_ascii_uppercase();
        if cve.chars().count() < 5 || !cve.starts_with("CVE-") {
            continue;
        }
        if cve.chars().count() > MAX_CVE_CHARS
            || !cve
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return None;
        }
        if output.len() >= MAX_CVE_ENTRIES {
            break;
        }
        if !output.contains(&cve) {
            output.push(cve);
        }
    }
    Some(())
}

fn valid_query(query: &str) -> Result<&str, AppError> {
    let query = query.trim();
    let characters = query.chars().count();
    if characters == 0 || characters > MAX_QUERY_CHARS {
        return Err(AppError::invalid(format!(
            "query must be 1 to {MAX_QUERY_CHARS} characters"
        )));
    }
    if query.chars().any(char::is_control) {
        return Err(AppError::invalid(
            "query must not contain control characters",
        ));
    }
    if query.starts_with('-') {
        return Err(AppError::invalid("query must not start with a dash"));
    }
    Ok(query)
}

fn entry_from_hit(hit: &ExploitSearchHit) -> Result<ArsenalEntry, AppError> {
    let title = required_text("title", &hit.title, MAX_TITLE_CHARS)?;
    let path = required_path(&hit.path)?;
    let id = hit_id(&hit.id, &path)?;
    let cve = normalize_cves(&hit.cve)?;
    validate_optional_text("kind", &hit.kind, MAX_METADATA_CHARS)?;
    validate_optional_text("platform", &hit.platform, MAX_METADATA_CHARS)?;
    validate_optional_text("date", &hit.date, MAX_DATE_CHARS)?;
    Ok(ArsenalEntry {
        id,
        title,
        path,
        source: SOURCE_SEARCHSPLOIT.to_string(),
        cve,
        imported_at: crate::storage::now_millis(),
        notes: String::new(),
    })
}

fn normalize_entry(mut entry: ArsenalEntry) -> Result<ArsenalEntry, AppError> {
    entry.title = required_text("title", &entry.title, MAX_TITLE_CHARS)?;
    entry.path = required_path(&entry.path)?;
    entry.id = hit_id(&entry.id, &entry.path)?;
    entry.source = normalize_source(&entry.source)?;
    entry.cve = normalize_cves(&entry.cve)?;
    if entry.imported_at <= 0 || entry.imported_at > MAX_IMPORTED_AT_MS {
        return Err(AppError::invalid(
            "imported_at is outside the supported range",
        ));
    }
    if entry.notes.chars().count() > MAX_NOTES_CHARS || entry.notes.contains('\0') {
        return Err(AppError::invalid(format!(
            "notes must be at most {MAX_NOTES_CHARS} characters"
        )));
    }
    Ok(entry)
}

fn required_text(field: &str, value: &str, max: usize) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::invalid(format!(
            "{field} must be 1 to {max} printable characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_text(field: &str, value: &str, max: usize) -> Result<(), AppError> {
    if value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(AppError::invalid(format!(
            "{field} must be at most {max} printable characters"
        )));
    }
    Ok(())
}

fn required_path(value: &str) -> Result<String, AppError> {
    let path = required_text("path", value, MAX_PATH_CHARS)?;
    if Path::new(&path)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AppError::invalid(
            "path must not contain parent-directory segments",
        ));
    }
    Ok(path)
}

fn hit_id(value: &str, path: &str) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(derive_id(path));
    }
    if trimmed.chars().count() > MAX_ID_CHARS
        || !trimmed.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(AppError::invalid(format!(
            "id must be 1 to {MAX_ID_CHARS} ASCII alphanumeric, dash, underscore or dot characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn normalize_source(value: &str) -> Result<String, AppError> {
    let source = value.trim();
    if source.is_empty()
        || source.chars().count() > MAX_SOURCE_CHARS
        || !source.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(AppError::invalid(format!(
            "source must be 1 to {MAX_SOURCE_CHARS} ASCII alphanumeric, dash, underscore or dot characters"
        )));
    }
    Ok(source.to_string())
}

fn normalize_cves(values: &[String]) -> Result<Vec<String>, AppError> {
    if values.len() > MAX_CVE_ENTRIES {
        return Err(AppError::invalid(format!(
            "at most {MAX_CVE_ENTRIES} CVE identifiers are allowed"
        )));
    }
    let mut output = Vec::new();
    for value in values {
        let cve = value.trim().to_ascii_uppercase();
        validate_cve(&cve)?;
        if !output.contains(&cve) {
            output.push(cve);
        }
    }
    Ok(output)
}

fn validate_cve(cve: &str) -> Result<(), AppError> {
    let characters = cve.chars().count();
    if !(5..=MAX_CVE_CHARS).contains(&characters)
        || !cve.starts_with("CVE-")
        || !cve
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return Err(AppError::invalid(
            "CVE identifiers must look like CVE-YYYY-NNNN",
        ));
    }
    Ok(())
}

fn derive_id(path: &str) -> String {
    let stem = Path::new(path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(str::trim)
        .unwrap_or_default();
    if !stem.is_empty()
        && stem.chars().count() <= MAX_ID_CHARS
        && stem.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return stem.to_string();
    }
    format!("exploit-{:016x}", fnv1a(path.as_bytes()))
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn read_entries(path: &Path) -> Result<Vec<ArsenalEntry>, AppError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AppError::new(format!(
            "arsenal path is not a regular file: {}",
            path.display()
        )));
    }
    if metadata.uid() != nix::unistd::geteuid().as_raw() {
        return Err(AppError::new(
            "arsenal file is not owned by the current user",
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    if metadata.len() > MAX_STORE_BYTES {
        return Err(AppError::new(format!(
            "arsenal file exceeds {MAX_STORE_BYTES} bytes"
        )));
    }
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    Read::take(file, MAX_STORE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        return Err(AppError::new(format!(
            "arsenal file exceeds {MAX_STORE_BYTES} bytes"
        )));
    }
    if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Vec::new());
    }
    let document: ArsenalDocument = serde_json::from_slice(&bytes)
        .map_err(|error| AppError::new(format!("failed to parse {}: {error}", path.display())))?;
    if document.version != STORE_VERSION {
        return Err(AppError::new(format!(
            "arsenal file version {} is not supported",
            document.version
        )));
    }
    if document.entries.len() > MAX_ENTRIES {
        return Err(AppError::new(format!(
            "arsenal file holds more than {MAX_ENTRIES} entries"
        )));
    }
    let mut paths = HashSet::new();
    let mut entries = Vec::with_capacity(document.entries.len());
    for entry in document.entries {
        let entry = normalize_entry(entry)?;
        if !paths.insert(entry.path.clone()) {
            return Err(AppError::new("arsenal file contains duplicate paths"));
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn write_document(path: &Path, entries: &[ArsenalEntry]) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let document = ArsenalDocument {
        version: STORE_VERSION,
        entries: entries.to_vec(),
    };
    let mut data = serde_json::to_vec(&document)?;
    data.push(b'\n');
    if data.len() as u64 > MAX_STORE_BYTES {
        return Err(AppError::new(format!(
            "arsenal file exceeds {MAX_STORE_BYTES} bytes"
        )));
    }
    let temporary = write_temporary(&parent, &data)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    File::open(&parent)?.sync_all()?;
    Ok(())
}

fn write_temporary(parent: &Path, data: &[u8]) -> Result<PathBuf, AppError> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or_default();
    for _ in 0..TEMP_FILE_ATTEMPTS {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".arsenal.json.tmp-{}-{nanos}-{counter}",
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
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(AppError::new("failed to create a temporary arsenal file"))
}

fn default_path() -> Result<PathBuf, AppError> {
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME");
    let home = std::env::var_os("HOME");
    resolve_default_path(xdg_data_home.as_deref(), home.as_deref())
}

fn resolve_default_path(
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, AppError> {
    if let Some(xdg_data_home) = xdg_data_home {
        let candidate = Path::new(xdg_data_home);
        if candidate.is_absolute() {
            return Ok(candidate.join(APP_DIRECTORY).join(STORE_FILE));
        }
    }
    let home =
        home.ok_or_else(|| AppError::new("HOME is not set and XDG_DATA_HOME is not absolute"))?;
    let home = Path::new(home);
    if !home.is_absolute() {
        return Err(AppError::new("HOME must be an absolute path"));
    }
    Ok(home
        .join(".local")
        .join("share")
        .join(APP_DIRECTORY)
        .join(STORE_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_path_prefers_an_absolute_xdg_data_home() {
        assert_eq!(
            resolve_default_path(Some(OsStr::new("/custom/data")), None).expect("xdg path"),
            PathBuf::from("/custom/data/crucible/arsenal.json")
        );
    }

    #[test]
    fn default_path_falls_back_to_home_for_a_relative_xdg_data_home() {
        assert_eq!(
            resolve_default_path(
                Some(OsStr::new("relative/data")),
                Some(OsStr::new("/home/tester"))
            )
            .expect("home path"),
            PathBuf::from("/home/tester/.local/share/crucible/arsenal.json")
        );
        assert!(resolve_default_path(Some(OsStr::new("relative")), None).is_err());
        assert!(resolve_default_path(None, Some(OsStr::new("relative/home"))).is_err());
    }
}

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::State;

use crate::ble::crypto::{bytes_to_mac, mac_to_bytes};
use crate::ble::engine::mask_mac;
use crate::command::capture_argv;
use crate::error::AppError;
use crate::storage::{GeomacPinRecord, SCRATCH_PROJECT_ID, Store, create_private_dir, now_millis};

const MAX_IMPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_IMPORT_PINS: usize = 5_000;
const MAX_EXPORT_PINS: usize = 5_000;
const MAX_LABEL_CHARS: usize = 120;
const MAX_NOTES_CHARS: usize = 500;
const WLOC_TIMEOUT: Duration = Duration::from_secs(25);
const WLOC_OUTPUT_LIMIT: usize = 256 * 1024;
const WLOC_REQUEST_LIMIT: usize = 1024;
const WLOC_MARKER: [u8; 6] = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
const EXPORT_PREVIEW_CHARS: usize = 4_000;
const EXPORT_FILE_ATTEMPTS: u32 = 8;

static GEOMAC_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinInput {
    pub label: String,
    #[serde(default)]
    pub bssid: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub accuracy_m: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeomacPinView {
    pub id: String,
    pub project_id: String,
    pub label: String,
    pub bssid_masked: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub source: String,
    pub category: String,
    pub accuracy_m: Option<i64>,
    pub notes: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeomacImportView {
    pub imported: usize,
    pub skipped_duplicates: usize,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeomacExportView {
    pub format: String,
    pub path: String,
    pub redacted: bool,
    pub pin_count: usize,
    pub sha256: String,
    pub bytes: usize,
    pub preview: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WlocLocation {
    pub bssid: String,
    pub latitude: f64,
    pub longitude: f64,
    pub provider: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeomacWlocView {
    pub found: bool,
    pub provider: String,
    pub message: String,
    pub pin: Option<GeomacPinView>,
}

#[async_trait]
pub trait WlocTransport: Send + Sync {
    async fn lookup(&self, request: &[u8]) -> Result<Vec<u8>, AppError>;
}

pub struct CurlWlocTransport {
    request_dir: PathBuf,
}

impl CurlWlocTransport {
    pub fn new(data_dir: &std::path::Path) -> Self {
        Self {
            request_dir: data_dir.join("geomac").join("requests"),
        }
    }
}

pub fn curl_args(request_path: &std::path::Path) -> Vec<String> {
    vec![
        "--silent".to_string(),
        "--show-error".to_string(),
        "--fail".to_string(),
        "--max-time".to_string(),
        "20".to_string(),
        "--proto".to_string(),
        "=https".to_string(),
        "--tlsv1.2".to_string(),
        "--header".to_string(),
        "Content-Type: application/x-www-form-urlencoded".to_string(),
        "--user-agent".to_string(),
        "locationd/1753.17 CFNetwork/711.1.12 Darwin/14.0.0".to_string(),
        "--data-binary".to_string(),
        format!("@{}", request_path.display()),
        "https://gs-loc.apple.com/clls/wloc".to_string(),
    ]
}

#[async_trait]
impl WlocTransport for CurlWlocTransport {
    async fn lookup(&self, request: &[u8]) -> Result<Vec<u8>, AppError> {
        if request.len() > WLOC_REQUEST_LIMIT {
            return Err(AppError::invalid("WLoc request is too large"));
        }
        let curl = crate::tools::locate_binary("curl").ok_or_else(|| {
            AppError::new("curl is not installed; Apple WLoc lookup is unavailable")
        })?;
        create_private_dir(&self.request_dir)?;
        let sequence = GEOMAC_SEQUENCE.fetch_add(1, Ordering::SeqCst) + 1;
        let mut request_path = None;
        for attempt in 0..EXPORT_FILE_ATTEMPTS {
            let candidate = self
                .request_dir
                .join(format!("wloc-{}-{sequence}-{attempt}.bin", now_millis()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(mut file) => {
                    file.write_all(request)?;
                    file.flush()?;
                    request_path = Some(candidate);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        let request_path = request_path
            .ok_or_else(|| AppError::new("could not create a private WLoc request file"))?;
        let args = curl_args(&request_path);
        let captured = capture_argv(&curl, &args, WLOC_TIMEOUT, WLOC_OUTPUT_LIMIT).await;
        let _ = std::fs::remove_file(&request_path);
        let captured = captured?;
        if captured.timed_out {
            return Err(AppError::new("Apple WLoc lookup timed out"));
        }
        if captured.exit_code != Some(0) {
            let stderr = String::from_utf8_lossy(&captured.stderr);
            let detail: String = stderr.trim().chars().take(200).collect();
            return Err(AppError::new(format!(
                "Apple WLoc lookup failed (curl exit {:?}): {detail}",
                captured.exit_code
            )));
        }
        if captured.stdout.len() > WLOC_OUTPUT_LIMIT {
            return Err(AppError::new("Apple WLoc response is too large"));
        }
        Ok(captured.stdout)
    }
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_tag(out: &mut Vec<u8>, field: u64, wire: u8) {
    push_varint(out, (field << 3) | u64::from(wire));
}

fn push_length_delimited(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    push_tag(out, field, 2);
    push_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub fn normalize_mac_address(value: &str) -> Result<String, AppError> {
    let hex: String = value
        .chars()
        .filter(|character| *character != ':' && *character != '-' && !character.is_whitespace())
        .collect();
    if hex.len() != 12 || !hex.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(AppError::invalid(
            "address must contain exactly 12 hex digits",
        ));
    }
    let grouped = hex
        .as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap_or("00"))
        .collect::<Vec<_>>()
        .join(":");
    let bytes = mac_to_bytes(&grouped).map_err(|error| AppError::invalid(error.to_string()))?;
    Ok(bytes_to_mac(&bytes))
}

pub fn normalize_wloc_bssid(value: &str) -> Result<String, AppError> {
    normalize_mac_address(value)
}

pub fn build_wloc_request(bssid: &str) -> Result<Vec<u8>, AppError> {
    let normalized = normalize_wloc_bssid(bssid)?;
    let mut wifi = Vec::new();
    push_length_delimited(&mut wifi, 1, normalized.as_bytes());
    let mut body = Vec::new();
    push_length_delimited(&mut body, 2, &wifi);
    push_tag(&mut body, 3, 0);
    push_varint(&mut body, 0);
    push_tag(&mut body, 4, 0);
    push_varint(&mut body, 100);
    let mut out = Vec::new();
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x05]);
    out.extend_from_slice(b"en_US");
    out.extend_from_slice(&[0x00, 0x13]);
    out.extend_from_slice(b"com.apple.locationd");
    out.extend_from_slice(&[0x00, 0x0c]);
    out.extend_from_slice(b"8.4.1.12H321");
    out.extend_from_slice(&WLOC_MARKER);
    out.push(((body.len() >> 8) & 0xff) as u8);
    out.push((body.len() & 0xff) as u8);
    out.extend_from_slice(&body);
    Ok(out)
}

fn read_varint(data: &[u8], position: &mut usize) -> Option<u64> {
    let mut result = 0_u64;
    let mut shift = 0_u32;
    while *position < data.len() && shift < 64 {
        let byte = data[*position];
        *position += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn find_marker(data: &[u8]) -> Option<usize> {
    data.windows(WLOC_MARKER.len())
        .position(|window| window == WLOC_MARKER)
}

struct WlocEntry {
    mac: String,
    latitude: Option<i64>,
    longitude: Option<i64>,
}

fn parse_location(data: &[u8], entry: &mut WlocEntry) {
    let mut position = 0;
    while position < data.len() {
        let Some(tag) = read_varint(data, &mut position) else {
            return;
        };
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        if wire != 0 {
            return;
        }
        let Some(value) = read_varint(data, &mut position) else {
            return;
        };
        let signed = value as i64;
        if field == 1 {
            entry.latitude = Some(signed);
        } else if field == 2 {
            entry.longitude = Some(signed);
        }
    }
}

fn parse_wifi_entry(data: &[u8]) -> Option<WlocEntry> {
    let mut entry = WlocEntry {
        mac: String::new(),
        latitude: None,
        longitude: None,
    };
    let mut position = 0;
    while position < data.len() {
        let tag = read_varint(data, &mut position)?;
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        if wire == 2 {
            let length = read_varint(data, &mut position)? as usize;
            if position.checked_add(length)? > data.len() {
                return None;
            }
            let value = &data[position..position + length];
            position += length;
            if field == 1 {
                entry.mac = String::from_utf8_lossy(value).trim().to_string();
            } else if field == 2 {
                parse_location(value, &mut entry);
            }
        } else if wire == 0 {
            read_varint(data, &mut position)?;
        } else {
            return None;
        }
    }
    Some(entry)
}

const UNKNOWN_COORDINATE: i64 = -18_000_000_000;
const COORDINATE_SCALE: f64 = 1e-8;

pub fn parse_wloc_response(
    data: &[u8],
    wanted_bssid: &str,
) -> Result<Option<WlocLocation>, AppError> {
    if data.len() > WLOC_OUTPUT_LIMIT {
        return Err(AppError::new("Apple WLoc response is too large"));
    }
    let wanted = normalize_wloc_bssid(wanted_bssid)?;
    let Some(start) = find_marker(data) else {
        return Ok(None);
    };
    let mut position = start.saturating_add(8);
    if position > data.len() {
        return Ok(None);
    }
    while position < data.len() {
        let Some(tag) = read_varint(data, &mut position) else {
            break;
        };
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        if wire == 2 {
            let Some(length) = read_varint(data, &mut position) else {
                break;
            };
            let length = length as usize;
            if position
                .checked_add(length)
                .map(|end| end > data.len())
                .unwrap_or(true)
            {
                break;
            }
            let value = &data[position..position + length];
            position += length;
            if field != 2 {
                continue;
            }
            let Some(entry) = parse_wifi_entry(value) else {
                continue;
            };
            let (Some(lat_raw), Some(lon_raw)) = (entry.latitude, entry.longitude) else {
                continue;
            };
            if lat_raw == UNKNOWN_COORDINATE || lon_raw == UNKNOWN_COORDINATE {
                continue;
            }
            let latitude = lat_raw as f64 * COORDINATE_SCALE;
            let longitude = lon_raw as f64 * COORDINATE_SCALE;
            if !latitude.is_finite()
                || !longitude.is_finite()
                || !(-90.0..=90.0).contains(&latitude)
                || !(-180.0..=180.0).contains(&longitude)
            {
                continue;
            }
            if normalize_wloc_bssid(&entry.mac).ok().as_deref() == Some(wanted.as_str()) {
                return Ok(Some(WlocLocation {
                    bssid: wanted,
                    latitude,
                    longitude,
                    provider: "apple-wloc".to_string(),
                }));
            }
        } else if wire == 0 {
            if read_varint(data, &mut position).is_none() {
                break;
            }
        } else {
            break;
        }
    }
    Ok(None)
}

pub async fn lookup_wloc(
    transport: &dyn WlocTransport,
    bssid: &str,
) -> Result<Option<WlocLocation>, AppError> {
    let normalized = normalize_wloc_bssid(bssid)?;
    let request = build_wloc_request(&normalized)?;
    let response = transport.lookup(&request).await?;
    parse_wloc_response(&response, &normalized)
}

fn clean_text(value: &str, max_chars: usize, allow_newline: bool) -> Result<String, AppError> {
    let trimmed = value.trim();
    if trimmed.chars().count() > max_chars {
        return Err(AppError::invalid(format!(
            "text exceeds {max_chars} characters"
        )));
    }
    if trimmed
        .chars()
        .any(|character| character.is_control() && !(allow_newline && character == '\n'))
    {
        return Err(AppError::invalid("text contains control characters"));
    }
    Ok(trimmed.to_string())
}

fn normalize_category(value: &str) -> Result<String, AppError> {
    let lower = value.trim().to_ascii_lowercase();
    let normalized = match lower.as_str() {
        "manual" => "manual",
        "lookup" | "wloc" | "apple_wloc" => "lookup",
        "scan" => "scan",
        "cracked_handshake" | "cracked-handshake" => "cracked_handshake",
        "cracked_pixie" | "cracked-pixie" => "cracked_pixie",
        "import" => "import",
        _ => {
            return Err(AppError::invalid(format!(
                "unknown GeoMac category: {value}"
            )));
        }
    };
    Ok(normalized.to_string())
}

fn normalize_source(value: Option<&str>, category: &str) -> Result<String, AppError> {
    let Some(source) = value else {
        return Ok(match category {
            "lookup" => "lookup".to_string(),
            "scan" => "scan".to_string(),
            "cracked_handshake" => "cracked_handshake".to_string(),
            "cracked_pixie" => "cracked_pixie".to_string(),
            "import" => "import".to_string(),
            _ => "manual".to_string(),
        });
    };
    let lower = source.trim().to_ascii_lowercase();
    let normalized = match lower.as_str() {
        "manual" => "manual",
        "lookup" | "wloc" | "apple-wloc" | "apple_wloc" => "lookup",
        "scan" => "scan",
        "scan_import" => "scan_import",
        "cracked_handshake" => "cracked_handshake",
        "cracked_pixie" => "cracked_pixie",
        "import" | "json_import" => "import",
        _ => {
            return Err(AppError::invalid(format!(
                "unknown GeoMac source: {source}"
            )));
        }
    };
    Ok(normalized.to_string())
}

fn validated_pin(
    project_id: &str,
    input: &PinInput,
    source: &str,
    id: String,
    now: i64,
) -> Result<GeomacPinRecord, AppError> {
    let label = clean_text(&input.label, MAX_LABEL_CHARS, false)?;
    if label.is_empty() {
        return Err(AppError::invalid("GeoMac pin label is required"));
    }
    if !input.latitude.is_finite() || !(-90.0..=90.0).contains(&input.latitude) {
        return Err(AppError::invalid(
            "latitude must be a finite number between -90 and 90",
        ));
    }
    if !input.longitude.is_finite() || !(-180.0..=180.0).contains(&input.longitude) {
        return Err(AppError::invalid(
            "longitude must be a finite number between -180 and 180",
        ));
    }
    let category = normalize_category(input.category.as_deref().unwrap_or("manual"))?;
    let bssid = match input
        .bssid
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => Some(normalize_mac_address(value)?),
        None => None,
    };
    let notes = clean_text(input.notes.as_deref().unwrap_or(""), MAX_NOTES_CHARS, true)?;
    if let Some(accuracy) = input.accuracy_m
        && !(0..=100_000).contains(&accuracy)
    {
        return Err(AppError::invalid("accuracyM must be between 0 and 100000"));
    }
    let source = normalize_source(Some(source), &category)?;
    Ok(GeomacPinRecord {
        id,
        project_id: project_id.to_string(),
        label,
        bssid,
        latitude: input.latitude,
        longitude: input.longitude,
        source,
        category,
        accuracy_m: input.accuracy_m,
        notes,
        created_at: now,
        updated_at: now,
    })
}

fn project_or_scratch(project_id: Option<&str>) -> &str {
    project_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(SCRATCH_PROJECT_ID)
}

fn pin_view(pin: &GeomacPinRecord) -> GeomacPinView {
    GeomacPinView {
        id: pin.id.clone(),
        project_id: pin.project_id.clone(),
        label: pin.label.clone(),
        bssid_masked: pin.bssid.as_deref().map(mask_mac),
        latitude: pin.latitude,
        longitude: pin.longitude,
        source: pin.source.clone(),
        category: pin.category.clone(),
        accuracy_m: pin.accuracy_m,
        notes: pin.notes.clone(),
        created_at: pin.created_at,
        updated_at: pin.updated_at,
    }
}

fn next_pin_id(now: i64) -> String {
    let sequence = GEOMAC_SEQUENCE.fetch_add(1, Ordering::SeqCst) + 1;
    format!("geomac-{now}-{sequence}")
}

fn geomac_pins_inner(
    store: &Store,
    project_id: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<GeomacPinView>, AppError> {
    let pins = store.list_geomac_pins(project_id, limit.unwrap_or(1000))?;
    Ok(pins.iter().map(pin_view).collect())
}

#[tauri::command]
pub fn geomac_pins(
    store: State<'_, Store>,
    project_id: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<GeomacPinView>, AppError> {
    geomac_pins_inner(store.inner(), project_id.as_deref(), limit)
}

fn geomac_add_pin_inner(
    store: &Store,
    project_id: Option<&str>,
    input: &PinInput,
) -> Result<GeomacPinView, AppError> {
    let project = project_or_scratch(project_id);
    let now = now_millis();
    let pin = validated_pin(project, input, "manual", next_pin_id(now), now)?;
    store.insert_geomac_pin(&pin)?;
    Ok(pin_view(&pin))
}

#[tauri::command]
pub fn geomac_add_pin(
    store: State<'_, Store>,
    project_id: Option<String>,
    input: PinInput,
) -> Result<GeomacPinView, AppError> {
    geomac_add_pin_inner(store.inner(), project_id.as_deref(), &input)
}

#[tauri::command]
pub fn geomac_delete_pin(store: State<'_, Store>, id: String) -> Result<bool, AppError> {
    store.delete_geomac_pin(&id)
}

fn import_entry(
    project_id: &str,
    value: &serde_json::Value,
    index: usize,
    existing: &mut Vec<(String, Option<String>, f64, f64, String)>,
    now: i64,
) -> Result<Option<GeomacPinRecord>, AppError> {
    let object = value
        .as_object()
        .ok_or_else(|| AppError::invalid(format!("pins[{index}] must be a JSON object")))?;
    let text_field = |names: &[&str]| -> Option<String> {
        names
            .iter()
            .find_map(|name| object.get(*name).and_then(serde_json::Value::as_str))
            .map(str::to_string)
    };
    let number_field = |names: &[&str]| -> Option<f64> {
        names
            .iter()
            .find_map(|name| object.get(*name).and_then(serde_json::Value::as_f64))
    };
    let label = text_field(&["label", "ssid", "name", "title"])
        .ok_or_else(|| AppError::invalid(format!("pins[{index}] is missing a label")))?;
    let latitude = number_field(&["latitude", "lat"])
        .ok_or_else(|| AppError::invalid(format!("pins[{index}] is missing latitude")))?;
    let longitude = number_field(&["longitude", "lng", "lon"])
        .ok_or_else(|| AppError::invalid(format!("pins[{index}] is missing longitude")))?;
    let bssid = text_field(&["bssid", "mac", "address"]);
    let category = text_field(&["category"])
        .map(|value| normalize_category(&value))
        .transpose()?;
    let source = match text_field(&["source"]) {
        Some(value) => normalize_source(Some(&value), category.as_deref().unwrap_or("manual"))?,
        None => normalize_source(None, category.as_deref().unwrap_or("manual"))?,
    };
    let notes = text_field(&["notes", "note", "description"]);
    let accuracy = match object
        .get("accuracy_m")
        .or_else(|| object.get("accuracyM"))
        .or_else(|| object.get("accuracy"))
    {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => value
            .as_i64()
            .filter(|value| (0..=100_000).contains(value))
            .map(Some)
            .ok_or_else(|| AppError::invalid(format!("pins[{index}] accuracy is invalid")))?,
    };
    let input = PinInput {
        label,
        bssid,
        latitude,
        longitude,
        category,
        notes,
        accuracy_m: accuracy,
    };
    let pin = validated_pin(project_id, &input, &source, next_pin_id(now), now)
        .map_err(|error| AppError::invalid(format!("pins[{index}]: {}", error.message)))?;
    let comparable = (
        pin.label.to_ascii_lowercase(),
        pin.bssid.clone(),
        (pin.latitude * 100_000.0).round(),
        (pin.longitude * 100_000.0).round(),
        pin.category.clone(),
    );
    if existing.contains(&comparable) {
        return Ok(None);
    }
    existing.push(comparable);
    Ok(Some(pin))
}

fn geomac_import_json_inner(
    store: &Store,
    project_id: Option<&str>,
    json: &str,
) -> Result<GeomacImportView, AppError> {
    if json.len() > MAX_IMPORT_BYTES {
        return Err(AppError::invalid("GeoMac import is larger than 2 MB"));
    }
    let parsed: serde_json::Value = serde_json::from_str(json)
        .map_err(|error| AppError::invalid(format!("GeoMac import is not valid JSON: {error}")))?;
    let entries = match &parsed {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(object) => {
            if let Some(schema) = object.get("schema").and_then(serde_json::Value::as_str)
                && schema != "crucible.geomac/v1"
            {
                return Err(AppError::invalid(
                    "GeoMac import schema must be crucible.geomac/v1",
                ));
            }
            object
                .get("pins")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| {
                    AppError::invalid("GeoMac import object must contain a pins array")
                })?
        }
        _ => {
            return Err(AppError::invalid(
                "GeoMac import must be a JSON array or object with pins",
            ));
        }
    };
    if entries.len() > MAX_IMPORT_PINS {
        return Err(AppError::invalid(format!(
            "GeoMac import cannot exceed {MAX_IMPORT_PINS} pins"
        )));
    }
    let project = project_or_scratch(project_id);
    let existing_records = store.list_geomac_pins(Some(project), 5000)?;
    if existing_records.len() + entries.len() > 5000 {
        return Err(AppError::invalid("project cannot exceed 5000 GeoMac pins"));
    }
    let mut seen: Vec<(String, Option<String>, f64, f64, String)> = existing_records
        .iter()
        .map(|pin| {
            (
                pin.label.to_ascii_lowercase(),
                pin.bssid.clone(),
                (pin.latitude * 100_000.0).round(),
                (pin.longitude * 100_000.0).round(),
                pin.category.clone(),
            )
        })
        .collect();
    let now = now_millis();
    let mut accepted = Vec::new();
    let mut skipped = 0_usize;
    for (index, entry) in entries.iter().enumerate() {
        match import_entry(project, entry, index, &mut seen, now)? {
            Some(pin) => accepted.push(pin),
            None => skipped += 1,
        }
    }
    let total = accepted.len();
    for pin in &accepted {
        store.insert_geomac_pin(pin)?;
    }
    Ok(GeomacImportView {
        imported: accepted.len(),
        skipped_duplicates: skipped,
        total,
    })
}

#[tauri::command]
pub fn geomac_import_json(
    store: State<'_, Store>,
    project_id: Option<String>,
    json: String,
) -> Result<GeomacImportView, AppError> {
    geomac_import_json_inner(store.inner(), project_id.as_deref(), &json)
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn csv_field(value: &str) -> String {
    let guarded = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub fn format_utc(ts_ms: i64) -> String {
    let seconds = ts_ms.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let hour = second_of_day / 3_600;
    let minute = (second_of_day % 3_600) / 60;
    let second = second_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

fn bssid_for_export(pin: &GeomacPinRecord, include_addresses: bool) -> String {
    match &pin.bssid {
        Some(bssid) if include_addresses => bssid.clone(),
        Some(bssid) => mask_mac(bssid),
        None => String::new(),
    }
}

pub fn build_kml(project_id: &str, pins: &[GeomacPinRecord], include_addresses: bool) -> String {
    let mut content = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    content.push_str("<kml xmlns=\"http://www.opengis.net/kml/2.2\">\n  <Document>\n");
    content.push_str(&format!(
        "    <name>Crucible GeoMac pins: {}</name>\n",
        xml_escape(project_id)
    ));
    content.push_str("    <description>Local GeoMac pins. BSSID addresses are redacted unless explicitly included.</description>\n");
    for pin in pins {
        let bssid = bssid_for_export(pin, include_addresses);
        let description = format!(
            "category={}; source={}; bssid={}; accuracy_m={}; notes={}",
            pin.category,
            pin.source,
            if bssid.is_empty() { "none" } else { &bssid },
            pin.accuracy_m
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            pin.notes
        );
        content.push_str("    <Placemark>\n");
        content.push_str(&format!("      <name>{}</name>\n", xml_escape(&pin.label)));
        content.push_str(&format!(
            "      <description>{}</description>\n",
            xml_escape(&description)
        ));
        content.push_str(&format!(
            "      <Point><coordinates>{:.6},{:.6},0</coordinates></Point>\n",
            pin.longitude, pin.latitude
        ));
        content.push_str("    </Placemark>\n");
    }
    content.push_str("  </Document>\n</kml>\n");
    content
}

pub fn build_csv(pins: &[GeomacPinRecord], include_addresses: bool) -> String {
    let mut content = String::from(
        "label,bssid,latitude,longitude,category,source,accuracy_m,notes,created_at_utc\n",
    );
    for pin in pins {
        let bssid = bssid_for_export(pin, include_addresses);
        let fields = [
            csv_field(&pin.label),
            csv_field(&bssid),
            format!("{:.6}", pin.latitude),
            format!("{:.6}", pin.longitude),
            csv_field(&pin.category),
            csv_field(&pin.source),
            pin.accuracy_m
                .map(|value| value.to_string())
                .unwrap_or_default(),
            csv_field(&pin.notes),
            csv_field(&format_utc(pin.created_at)),
        ];
        content.push_str(&fields.join(","));
        content.push('\n');
    }
    content
}

fn write_export_file(store: &Store, format: &str, content: &str) -> Result<PathBuf, AppError> {
    let directory = store.reports_dir().join("geomac");
    create_private_dir(&directory)?;
    let sequence = GEOMAC_SEQUENCE.fetch_add(1, Ordering::SeqCst) + 1;
    for attempt in 0..EXPORT_FILE_ATTEMPTS {
        let filename = format!(
            "geomac-{}-{sequence}-{attempt}.{}",
            now_millis(),
            if format == "kml" { "kml" } else { "csv" }
        );
        let path = directory.join(filename);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(content.as_bytes())?;
                file.flush()?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(AppError::new(
        "could not create a unique GeoMac export file",
    ))
}

fn geomac_export_inner(
    store: &Store,
    project_id: Option<&str>,
    format: &str,
    include_addresses: Option<bool>,
) -> Result<GeomacExportView, AppError> {
    let format = format.trim().to_ascii_lowercase();
    if format != "kml" && format != "csv" {
        return Err(AppError::invalid("GeoMac export format must be kml or csv"));
    }
    let project = project_or_scratch(project_id);
    let pins = store.list_geomac_pins(Some(project), MAX_EXPORT_PINS)?;
    let include_addresses = include_addresses.unwrap_or(false);
    let content = if format == "kml" {
        build_kml(project, &pins, include_addresses)
    } else {
        build_csv(&pins, include_addresses)
    };
    if content.len() > 5 * 1024 * 1024 {
        return Err(AppError::invalid("GeoMac export would exceed 5 MB"));
    }
    let path = write_export_file(store, &format, &content)?;
    let sha256 = Sha256::digest(content.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let preview: String = content.chars().take(EXPORT_PREVIEW_CHARS).collect();
    Ok(GeomacExportView {
        format,
        path: path.display().to_string(),
        redacted: !include_addresses,
        pin_count: pins.len(),
        sha256,
        bytes: content.len(),
        preview,
    })
}

#[tauri::command]
pub fn geomac_export(
    store: State<'_, Store>,
    project_id: Option<String>,
    format: String,
    include_addresses: Option<bool>,
) -> Result<GeomacExportView, AppError> {
    geomac_export_inner(
        store.inner(),
        project_id.as_deref(),
        &format,
        include_addresses,
    )
}

async fn wloc_lookup_and_store(
    store: &Store,
    transport: &dyn WlocTransport,
    project_id: Option<&str>,
    bssid: &str,
    label: Option<&str>,
) -> Result<GeomacWlocView, AppError> {
    let normalized = normalize_wloc_bssid(bssid)?;
    let location = lookup_wloc(transport, &normalized).await?;
    let Some(location) = location else {
        return Ok(GeomacWlocView {
            found: false,
            provider: "apple-wloc".to_string(),
            message: "Apple WLoc returned no location for this BSSID; no pin was created"
                .to_string(),
            pin: None,
        });
    };
    let project = project_or_scratch(project_id);
    let now = now_millis();
    let default_label = format!("WLoc pin {}", mask_mac(&location.bssid));
    let label = label
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&default_label)
        .to_string();
    let input = PinInput {
        label,
        bssid: Some(location.bssid.clone()),
        latitude: location.latitude,
        longitude: location.longitude,
        category: Some("lookup".to_string()),
        notes: Some(format!(
            "{} lookup; accuracy not reported",
            location.provider
        )),
        accuracy_m: None,
    };
    let pin = validated_pin(project, &input, "lookup", next_pin_id(now), now)?;
    store.insert_geomac_pin(&pin)?;
    Ok(GeomacWlocView {
        found: true,
        provider: location.provider,
        message: "Apple WLoc returned coordinates; pin stored locally with a masked address"
            .to_string(),
        pin: Some(pin_view(&pin)),
    })
}

#[tauri::command]
pub async fn geomac_wloc_lookup(
    store: State<'_, Store>,
    project_id: Option<String>,
    bssid: String,
    label: Option<String>,
) -> Result<GeomacWlocView, AppError> {
    let store = store.inner().clone();
    let transport = CurlWlocTransport::new(store.data_dir());
    wloc_lookup_and_store(
        &store,
        &transport,
        project_id.as_deref(),
        &bssid,
        label.as_deref(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FixtureTransport {
        response: Result<Vec<u8>, String>,
        requests: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl WlocTransport for FixtureTransport {
        async fn lookup(&self, request: &[u8]) -> Result<Vec<u8>, AppError> {
            self.requests.lock().expect("lock").push(request.to_vec());
            self.response.clone().map_err(AppError::new)
        }
    }

    fn encode_varint(value: u64, out: &mut Vec<u8>) {
        push_varint(out, value);
    }

    fn wloc_response(mac: &str, lat: i64, lon: i64, extra_unknown: bool) -> Vec<u8> {
        let mut entry = Vec::new();
        push_length_delimited(&mut entry, 1, mac.as_bytes());
        let mut location = Vec::new();
        push_tag(&mut location, 1, 0);
        encode_varint(lat as u64, &mut location);
        push_tag(&mut location, 2, 0);
        encode_varint(lon as u64, &mut location);
        push_length_delimited(&mut entry, 2, &location);
        let mut out = Vec::new();
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3a]);
        if extra_unknown {
            push_tag(&mut out, 1, 0);
            push_varint(&mut out, 7);
            let mut unknown = Vec::new();
            push_length_delimited(&mut unknown, 1, b"AA:BB:CC:DD:EE:FF");
            let mut loc = Vec::new();
            push_tag(&mut loc, 1, 0);
            encode_varint(UNKNOWN_COORDINATE as u64, &mut loc);
            push_tag(&mut loc, 2, 0);
            encode_varint(UNKNOWN_COORDINATE as u64, &mut loc);
            push_length_delimited(&mut unknown, 2, &loc);
            push_length_delimited(&mut out, 2, &unknown);
        }
        push_length_delimited(&mut out, 2, &entry);
        out
    }

    #[test]
    fn wloc_request_has_apple_header_and_normalized_mac() {
        let request = build_wloc_request("aa-bb-cc-dd-ee-ff").expect("request");
        assert!(request.starts_with(&[0x00, 0x01, 0x00, 0x05]));
        assert!(request.windows(5).any(|window| window == b"en_US"));
        assert!(
            request
                .windows(19)
                .any(|window| window == b"com.apple.locationd")
        );
        assert!(
            request
                .windows(17)
                .any(|window| window == b"AA:BB:CC:DD:EE:FF")
        );
        assert!(request.len() < WLOC_REQUEST_LIMIT);
        assert!(build_wloc_request("not-a-mac").is_err());
        let args = curl_args(std::path::Path::new("/tmp/req.bin"));
        assert!(args.contains(&"--proto".to_string()));
        assert!(args.contains(&"=https".to_string()));
        assert!(args.contains(&"--data-binary".to_string()));
        assert!(args.contains(&"@/tmp/req.bin".to_string()));
        assert!(
            args.iter()
                .any(|arg| arg == "https://gs-loc.apple.com/clls/wloc")
        );
    }

    #[test]
    fn wloc_response_parses_matching_mac_and_skips_unknown_values() {
        let response = wloc_response("AA:BB:CC:DD:EE:FF", 387_223_000, -91_393_000, true);
        let parsed = parse_wloc_response(&response, "aa:bb:cc:dd:ee:ff")
            .expect("parse")
            .expect("location");
        assert!((parsed.latitude - 3.87223).abs() < 1e-9);
        assert!((parsed.longitude - -0.91393).abs() < 1e-9);
        assert_eq!(parsed.provider, "apple-wloc");
        assert!(
            parse_wloc_response(&response, "11:22:33:44:55:66")
                .expect("parse")
                .is_none()
        );
        assert!(
            parse_wloc_response(b"not protobuf", "aa:bb:cc:dd:ee:ff")
                .expect("parse")
                .is_none()
        );
        let truncated = &response[..response.len() / 2];
        let _ = parse_wloc_response(truncated, "aa:bb:cc:dd:ee:ff");
        let only_unknown = wloc_response(
            "AA:BB:CC:DD:EE:FF",
            UNKNOWN_COORDINATE,
            UNKNOWN_COORDINATE,
            false,
        );
        assert!(
            parse_wloc_response(&only_unknown, "aa:bb:cc:dd:ee:ff")
                .expect("parse")
                .is_none()
        );
        let invalid_coords = wloc_response("AA:BB:CC:DD:EE:FF", 990_000_000_000, 0, false);
        assert!(
            parse_wloc_response(&invalid_coords, "aa:bb:cc:dd:ee:ff")
                .expect("parse")
                .is_none()
        );
    }

    #[tokio::test]
    async fn wloc_lookup_creates_local_pin_with_masked_address_and_no_persistence_on_miss() {
        let store = Store::open_in_memory().expect("store");
        let transport = FixtureTransport {
            response: Ok(wloc_response(
                "AA:BB:CC:DD:EE:FF",
                387_223_000,
                -91_393_000,
                false,
            )),
            requests: Mutex::new(Vec::new()),
        };
        let result = wloc_lookup_and_store(
            &store,
            &transport,
            None,
            "aa:bb:cc:dd:ee:ff",
            Some("Office AP"),
        )
        .await
        .expect("lookup");
        assert!(result.found);
        let pin = result.pin.expect("pin");
        assert_eq!(pin.label, "Office AP");
        assert_eq!(pin.bssid_masked.as_deref(), Some("AA:BB:CC:**:**:**"));
        assert_eq!(pin.category, "lookup");
        assert_eq!(pin.source, "lookup");
        let stored = store.list_geomac_pins(Some("scratch"), 10).expect("pins");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].bssid.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        {
            let requests = transport.requests.lock().expect("requests");
            assert_eq!(requests.len(), 1);
            assert!(
                requests[0]
                    .windows(17)
                    .any(|window| window == b"AA:BB:CC:DD:EE:FF")
            );
        }

        let miss = FixtureTransport {
            response: Ok(wloc_response(
                "11:22:33:44:55:66",
                387_223_000,
                -91_393_000,
                false,
            )),
            requests: Mutex::new(Vec::new()),
        };
        let result = wloc_lookup_and_store(&store, &miss, None, "aa:bb:cc:dd:ee:ff", None)
            .await
            .expect("lookup");
        assert!(!result.found);
        assert!(result.pin.is_none());
        assert_eq!(
            store
                .list_geomac_pins(Some("scratch"), 10)
                .expect("pins")
                .len(),
            1
        );
        let failing = FixtureTransport {
            response: Err("network down".to_string()),
            requests: Mutex::new(Vec::new()),
        };
        assert!(
            wloc_lookup_and_store(&store, &failing, None, "aa:bb:cc:dd:ee:ff", None)
                .await
                .is_err()
        );
        assert_eq!(
            store
                .list_geomac_pins(Some("scratch"), 10)
                .expect("pins")
                .len(),
            1
        );
    }

    #[test]
    fn kml_and_csv_exports_escape_and_redact_by_default() {
        let pin = GeomacPinRecord {
            id: "pin-1".to_string(),
            project_id: "scratch".to_string(),
            label: "Cafe <Test> & \"Friends\"".to_string(),
            bssid: Some("AA:BB:CC:DD:EE:FF".to_string()),
            latitude: 41.1496,
            longitude: -8.6109,
            source: "lookup".to_string(),
            category: "lookup".to_string(),
            accuracy_m: Some(25),
            notes: "=cmd|' /C calc'!A0, with \"quotes\"".to_string(),
            created_at: 0,
            updated_at: 0,
        };
        let redacted_kml = build_kml("scratch", std::slice::from_ref(&pin), false);
        assert!(redacted_kml.contains("Cafe &lt;Test&gt; &amp; &quot;Friends&quot;"));
        assert!(redacted_kml.contains("AA:BB:CC:**:**:**"));
        assert!(!redacted_kml.contains("AA:BB:CC:DD:EE:FF"));
        assert!(redacted_kml.contains("<coordinates>-8.610900,41.149600,0</coordinates>"));
        let full_kml = build_kml("scratch", std::slice::from_ref(&pin), true);
        assert!(full_kml.contains("AA:BB:CC:DD:EE:FF"));

        let redacted_csv = build_csv(std::slice::from_ref(&pin), false);
        assert!(redacted_csv.starts_with(
            "label,bssid,latitude,longitude,category,source,accuracy_m,notes,created_at_utc\n"
        ));
        assert!(redacted_csv.contains("AA:BB:CC:**:**:**"));
        assert!(!redacted_csv.contains("AA:BB:CC:DD:EE:FF"));
        assert!(redacted_csv.contains("\"'=cmd|' /C calc'!A0, with \"\"quotes\"\"\""));
        assert!(redacted_csv.contains("1970-01-01 00:00:00"));
        let full_csv = build_csv(std::slice::from_ref(&pin), true);
        assert!(full_csv.contains("AA:BB:CC:DD:EE:FF"));
    }

    #[test]
    fn export_files_are_private_and_never_overwritten() {
        let directory = tempfile::tempdir().expect("temp dir");
        let store = Store::open(directory.path().join("db.sqlite3")).expect("store");
        let first = write_export_file(&store, "kml", "<kml/>").expect("first");
        let second = write_export_file(&store, "kml", "<kml/>").expect("second");
        assert_ne!(first, second);
        use std::os::unix::fs::PermissionsExt;
        for path in [&first, &second] {
            let mode = std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[test]
    fn import_validates_atomically_dedupes_and_accepts_alt_field_names() {
        let directory = tempfile::tempdir().expect("temp dir");
        let store = Store::open(directory.path().join("db.sqlite3")).expect("store");
        let json = r#"{
            "schema": "crucible.geomac/v1",
            "pins": [
                {"label": "Office", "bssid": "aa:bb:cc:dd:ee:ff", "latitude": 38.7223, "longitude": -9.1393, "category": "lookup", "accuracy_m": 30},
                {"ssid": "Cafe", "lat": 41.1496, "lon": -8.6109, "category": "CRACKED_HANDSHAKE", "notes": "from handshake"}
            ]
        }"#;
        let state = geomac_import_json_inner(&store, None, json).expect("import");
        assert_eq!(state.imported, 2);
        assert_eq!(state.skipped_duplicates, 0);
        let again = geomac_import_json_inner(&store, None, json).expect("import");
        assert_eq!(again.imported, 0);
        assert_eq!(again.skipped_duplicates, 2);
        let pins = store.list_geomac_pins(Some("scratch"), 10).expect("pins");
        assert_eq!(pins.len(), 2);
        let lookup = pins
            .iter()
            .find(|pin| pin.category == "lookup")
            .expect("lookup");
        assert_eq!(lookup.source, "lookup");
        let cracked = pins
            .iter()
            .find(|pin| pin.category == "cracked_handshake")
            .expect("cracked");
        assert_eq!(cracked.source, "cracked_handshake");
        let bad = r#"[{"label": "ok", "latitude": 1, "longitude": 2}, {"label": "bad", "latitude": 95, "longitude": 2}]"#;
        assert!(geomac_import_json_inner(&store, None, bad).is_err());
        assert_eq!(
            store
                .list_geomac_pins(Some("scratch"), 10)
                .expect("pins")
                .len(),
            2
        );
        assert!(
            geomac_import_json_inner(&store, None, "{\"schema\":\"wrong\",\"pins\":[]}").is_err()
        );
        assert!(geomac_import_json_inner(&store, None, "[] trailing").is_err());
        let flat = r#"[{"label": "Flat", "lat": 1.5, "lng": 2.5}]"#;
        let state = geomac_import_json_inner(&store, None, flat).expect("import");
        assert_eq!(state.imported, 1);
        let _ = geomac_add_pin_inner(
            &store,
            Some("scratch"),
            &PinInput {
                label: "Bad".to_string(),
                bssid: Some("not mac".to_string()),
                latitude: 0.0,
                longitude: 0.0,
                category: Some("manual".to_string()),
                notes: None,
                accuracy_m: None,
            },
        )
        .expect_err("bad bssid rejected");
        assert_eq!(
            store
                .list_geomac_pins(Some("scratch"), 10)
                .expect("pins")
                .len(),
            3
        );
    }

    #[test]
    fn export_command_writes_file_and_day_formatting_is_correct() {
        let directory = tempfile::tempdir().expect("temp dir");
        let store = Store::open(directory.path().join("db.sqlite3")).expect("store");
        let state = geomac_add_pin_inner(
            &store,
            Some("scratch"),
            &PinInput {
                label: "Home AP".to_string(),
                bssid: Some("AA:BB:CC:DD:EE:FF".to_string()),
                latitude: 38.7223,
                longitude: -9.1393,
                category: Some("manual".to_string()),
                notes: Some("test".to_string()),
                accuracy_m: Some(10),
            },
        )
        .expect("add pin");
        assert_eq!(state.bssid_masked.as_deref(), Some("AA:BB:CC:**:**:**"));
        for format in ["kml", "csv"] {
            let exported = geomac_export_inner(&store, None, format, None).expect("export");
            assert!(exported.redacted);
            assert_eq!(exported.pin_count, 1);
            assert_eq!(exported.format, format);
            assert!(exported.bytes > 20);
            assert!(std::path::Path::new(&exported.path).exists());
            let content = std::fs::read_to_string(&exported.path).expect("read export");
            assert!(!content.contains("AA:BB:CC:DD:EE:FF"));
            assert!(content.contains("AA:BB:CC:**:**:**"));
            assert_eq!(exported.sha256.len(), 64);
        }
        assert!(geomac_export_inner(&store, None, "json", None).is_err());
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_700_000_000_000), "2023-11-14 22:13:20");
    }
}

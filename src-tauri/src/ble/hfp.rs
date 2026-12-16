use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};
use async_trait::async_trait;
use nix::sys::signal::Signal;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::sync::watch;
use zeroize::Zeroize;

use crate::ble::crypto::{bytes_to_mac, mac_to_bytes};
use crate::ble::engine::mask_mac;
use crate::command::{
    capture_argv, capture_argv_with_env, sanitize_environment, signal_group, signal_process,
};
use crate::error::AppError;
use crate::settings::{BlePrivacyLevel, SafetyMode};
use crate::storage::{BleHfpRecordingRecord, Store, create_private_dir, now_millis};
use crate::tools::locate_binary;

pub const MAX_CAPTURE_SECONDS: u64 = 60;
pub const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const PACTL_TIMEOUT: Duration = Duration::from_secs(3);
const PACTL_OUTPUT_LIMIT: usize = 256 * 1024;
const STOP_GRACE: Duration = Duration::from_secs(2);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(35);
const UPLOAD_OUTPUT_LIMIT: usize = 64 * 1024;
const RECORDING_KEY_BYTES: usize = 32;
const ENCRYPTED_MAGIC: &[u8; 8] = b"CRUHFP01";
const NON_SILENCE_THRESHOLD: i32 = 32;
const MAX_ENDPOINT_CHARS: usize = 2048;

static HFP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HfpProfileView {
    pub name: String,
    pub description: String,
    pub available: bool,
    pub is_ag: bool,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HfpCardView {
    pub name: String,
    pub address: String,
    pub address_masked: String,
    pub active_profile: Option<String>,
    pub profiles: Vec<HfpProfileView>,
    pub ag_profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HfpSourceView {
    pub node_name: String,
    pub address: Option<String>,
    pub address_masked: Option<String>,
    pub media_class: Option<String>,
    pub device_api: Option<String>,
    pub profile: Option<String>,
    pub codec: Option<String>,
    pub sample_rate_hz: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HfpDiagnosticsView {
    pub pactl_available: bool,
    pub pw_record_available: bool,
    pub pipewire_server: Option<String>,
    pub cards: Vec<HfpCardView>,
    pub sources: Vec<HfpSourceView>,
    pub target_address_masked: Option<String>,
    pub target_card: Option<String>,
    pub target_ag_profile: Option<String>,
    pub target_ag_active: bool,
    pub target_source_node: Option<String>,
    pub target_source_node_masked: Option<String>,
    pub target_codec: Option<String>,
    pub target_sample_rate_hz: Option<u32>,
    pub verified: bool,
    pub verification_error: Option<String>,
    pub diagnostics_error: Option<String>,
    pub capture_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HfpCaptureView {
    pub id: String,
    pub project_id: String,
    pub address_masked: String,
    pub address_type: String,
    pub source_node_masked: String,
    pub card: String,
    pub profile: String,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub privacy_level: String,
    pub keep_on_stop: bool,
    pub duration_s: u64,
    pub started_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HfpRecordingView {
    pub id: String,
    pub project_id: String,
    pub address: String,
    pub address_masked: String,
    pub address_type: String,
    pub file_name: Option<String>,
    pub source_node_masked: String,
    pub card: String,
    pub profile: String,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub duration_ms: i64,
    pub bytes: i64,
    pub sha256: String,
    pub kept: bool,
    pub deleted: bool,
    pub encrypted: bool,
    pub privacy_level: String,
    pub upload_status: String,
    pub upload_host: Option<String>,
    pub upload_at: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HfpUploadView {
    pub recording: HfpRecordingView,
    pub uploaded: bool,
    pub host: String,
    pub message: String,
}

pub struct RecordingKey([u8; RECORDING_KEY_BYTES]);

impl RecordingKey {
    fn from_bytes(bytes: [u8; RECORDING_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    fn as_bytes(&self) -> &[u8; RECORDING_KEY_BYTES] {
        &self.0
    }
}

impl Drop for RecordingKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for RecordingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecordingKey(redacted)")
    }
}

#[derive(Debug)]
pub struct CapturedAudio {
    pub bytes: Vec<u8>,
    pub duration_ms: i64,
    pub sha256: String,
}

#[async_trait]
pub trait HfpProcess: Send {
    async fn wait_exit(&mut self) -> Option<i32>;
    async fn stop(&mut self) -> Result<Option<i32>, String>;
}

#[async_trait]
pub trait HfpBackend: Send + Sync {
    async fn diagnostics(&self, target: Option<&str>) -> HfpDiagnosticsView;
    async fn set_card_profile(&self, card: &str, profile: &str) -> Result<(), String>;
    async fn start_recorder(
        &self,
        node: &str,
        rate_hz: u32,
        path: &Path,
    ) -> Result<Box<dyn HfpProcess>, String>;
}

pub struct SystemHfpBackend;

impl SystemHfpBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SystemHfpBackend {
    fn default() -> Self {
        Self::new()
    }
}

struct SystemHfpProcess {
    child: Option<tokio::process::Child>,
}

#[async_trait]
impl HfpProcess for SystemHfpProcess {
    async fn wait_exit(&mut self) -> Option<i32> {
        let child = self.child.as_mut()?;
        match child.wait().await {
            Ok(status) => {
                self.child = None;
                status.code()
            }
            Err(_) => {
                self.child = None;
                None
            }
        }
    }

    async fn stop(&mut self) -> Result<Option<i32>, String> {
        let Some(mut child) = self.child.take() else {
            return Ok(None);
        };
        let pid = child.id();
        if let Some(pid) = pid {
            let _ = signal_process(pid, Signal::SIGTERM);
            let _ = signal_group(pid, Signal::SIGTERM);
        }
        match tokio::time::timeout(STOP_GRACE, child.wait()).await {
            Ok(Ok(status)) => Ok(status.code()),
            Ok(Err(error)) => Err(format!("failed to stop pw-record: {error}")),
            Err(_) => {
                if let Some(pid) = pid {
                    let _ = signal_process(pid, Signal::SIGKILL);
                    let _ = signal_group(pid, Signal::SIGKILL);
                }
                match tokio::time::timeout(STOP_GRACE, child.wait()).await {
                    Ok(Ok(status)) => Ok(status.code()),
                    Ok(Err(error)) => Err(format!("failed to stop pw-record: {error}")),
                    Err(_) => Err("pw-record did not stop after SIGTERM and SIGKILL".to_string()),
                }
            }
        }
    }
}

fn value_text(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn property_text(
    properties: Option<&serde_json::Map<String, Value>>,
    keys: &[&str],
) -> Option<String> {
    let properties = properties?;
    for key in keys {
        if let Some(text) = properties.get(*key).and_then(value_text) {
            return Some(text);
        }
    }
    None
}

pub fn normalize_mac(value: &str) -> Result<String, String> {
    let bytes = mac_to_bytes(value).map_err(|error| error.to_string())?;
    Ok(bytes_to_mac(&bytes))
}

fn normalize_loose(value: &str) -> Option<String> {
    let hex: String = value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    if hex.len() != 12 {
        return None;
    }
    let mut bytes = [0_u8; 6];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes_to_mac(&bytes))
}

pub fn mask_node_address(value: &str) -> String {
    value
        .split('.')
        .map(|part| {
            let hex_count = part
                .chars()
                .filter(|character| character.is_ascii_hexdigit())
                .count();
            if hex_count != 12 {
                return part.to_string();
            }
            let mut seen = 0_usize;
            part.chars()
                .map(|character| {
                    if character.is_ascii_hexdigit() {
                        seen += 1;
                        if seen > 6 {
                            return '*';
                        }
                    }
                    character
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn is_ag_profile(name: &str, description: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let description = description.to_ascii_lowercase();
    if name.contains("a2dp")
        || name.contains("headset-head-unit")
        || name.contains("handsfree-head-unit")
        || name == "off"
    {
        return false;
    }
    name.contains("audio-gateway") || name == "hfp-ag" || description.contains("audio gateway")
}

fn profile_priority(name: &str) -> u8 {
    let name = name.to_ascii_lowercase();
    if name.contains("headset-audio-gateway") || name.contains("handsfree-audio-gateway") {
        0
    } else if name.contains("audio-gateway") {
        1
    } else {
        2
    }
}

pub fn parse_pactl_cards_json(text: &str) -> Result<Vec<HfpCardView>, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("pactl cards JSON: {error}"))?;
    let entries = value
        .as_array()
        .ok_or_else(|| "pactl cards JSON must be an array".to_string())?;
    let mut cards = Vec::new();
    for entry in entries {
        let Some(name) = entry.get("name").and_then(value_text) else {
            continue;
        };
        let Some(prefix) = name.strip_prefix("bluez_card.") else {
            continue;
        };
        let properties = entry.get("properties").and_then(Value::as_object);
        let address = property_text(properties, &["api.bluez5.address", "bluez5.address"])
            .and_then(|value| normalize_loose(&value))
            .or_else(|| normalize_loose(prefix));
        let Some(address) = address else {
            continue;
        };
        let active_profile = entry
            .get("active_profile")
            .and_then(value_text)
            .or_else(|| property_text(properties, &["api.bluez5.profile"]));
        let mut profiles = Vec::new();
        if let Some(object) = entry.get("profiles").and_then(Value::as_object) {
            for (profile_name, profile_value) in object {
                let description = profile_value
                    .get("description")
                    .and_then(value_text)
                    .unwrap_or_else(|| profile_name.clone());
                let available = profile_value
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let is_ag = is_ag_profile(profile_name, &description);
                profiles.push(HfpProfileView {
                    name: profile_name.clone(),
                    description,
                    available,
                    is_ag,
                    active: active_profile.as_deref() == Some(profile_name.as_str()),
                });
            }
        }
        profiles.sort_by(|left, right| {
            profile_priority(&left.name)
                .cmp(&profile_priority(&right.name))
                .then_with(|| left.name.cmp(&right.name))
        });
        let ag_profile = profiles
            .iter()
            .find(|profile| profile.is_ag && profile.available)
            .map(|profile| profile.name.clone());
        cards.push(HfpCardView {
            name,
            address: address.clone(),
            address_masked: mask_mac(&address),
            active_profile,
            profiles,
            ag_profile,
        });
    }
    Ok(cards)
}

pub fn parse_pactl_sources_json(text: &str) -> Result<Vec<HfpSourceView>, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("pactl sources JSON: {error}"))?;
    let entries = value
        .as_array()
        .ok_or_else(|| "pactl sources JSON must be an array".to_string())?;
    let mut sources = Vec::new();
    for entry in entries {
        let properties = entry.get("properties").and_then(Value::as_object);
        let node_name = property_text(properties, &["node.name"])
            .or_else(|| entry.get("name").and_then(value_text));
        let Some(node_name) = node_name else {
            continue;
        };
        let media_class = property_text(properties, &["media.class"])
            .or_else(|| entry.get("media.class").and_then(value_text));
        let device_api = property_text(properties, &["device.api"])
            .or_else(|| entry.get("device.api").and_then(value_text));
        let address = property_text(
            properties,
            &[
                "api.bluez5.address",
                "bluez5.address",
                "device.string",
                "api.bluez5.path",
            ],
        )
        .and_then(|value| normalize_loose(&value));
        let profile = property_text(
            properties,
            &[
                "api.bluez5.profile",
                "bluez5.profile",
                "device.profile.name",
            ],
        );
        let codec = property_text(properties, &["api.bluez5.codec", "bluez5.codec"]);
        let sample_rate_hz = property_text(
            properties,
            &["api.bluez5.rate", "sample_rate", "api.bluez5.sample_rate"],
        )
        .and_then(|value| value.parse::<i64>().ok())
        .or_else(|| {
            entry
                .get("sample_specification")
                .and_then(|spec| spec.get("rate"))
                .and_then(Value::as_i64)
        });
        sources.push(HfpSourceView {
            node_name,
            address: address.clone(),
            address_masked: address.as_deref().map(mask_mac),
            media_class,
            device_api,
            profile,
            codec,
            sample_rate_hz,
        });
    }
    Ok(sources)
}

pub fn parse_pactl_info_json(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    value
        .get("server_name")
        .and_then(value_text)
        .or_else(|| value.get("server_string").and_then(value_text))
        .or_else(|| value.get("server_version").and_then(value_text))
        .map(|text| text.chars().take(160).collect())
}

fn source_profile_is_hfp(source: &HfpSourceView) -> bool {
    if let Some(profile) = &source.profile {
        let profile = profile.to_ascii_lowercase();
        if !(profile.contains("headset")
            || profile.contains("handsfree")
            || profile.contains("audio-gateway")
            || profile.contains("hfp"))
        {
            return false;
        }
    }
    if let Some(codec) = &source.codec {
        let codec = codec.to_ascii_lowercase();
        if !(codec.contains("msbc") || codec.contains("cvsd")) {
            return false;
        }
    }
    true
}

pub fn verify_hfp_source(target: &str, sources: &[HfpSourceView]) -> Result<HfpSourceView, String> {
    let target = normalize_mac(target)?;
    let masked = mask_mac(&target);
    let bluez5_sources: Vec<&HfpSourceView> = sources
        .iter()
        .filter(|source| {
            source
                .device_api
                .as_deref()
                .is_some_and(|api| api.eq_ignore_ascii_case("bluez5"))
        })
        .collect();
    if bluez5_sources.is_empty() {
        return Err(format!(
            "no verified bluez5 HFP source for {masked}; refusing to record the host microphone or another source"
        ));
    }
    let matched = bluez5_sources.iter().copied().find(|source| {
        source
            .media_class
            .as_deref()
            .is_some_and(|class| class.eq_ignore_ascii_case("Audio/Source"))
            && source
                .node_name
                .to_ascii_lowercase()
                .starts_with("bluez_input.")
            && source
                .address
                .as_deref()
                .and_then(normalize_loose)
                .is_some_and(|address| address == target)
            && source_profile_is_hfp(source)
    });
    match matched {
        Some(source) => Ok(source.clone()),
        None => {
            let other_device = bluez5_sources.iter().any(|source| {
                source
                    .address
                    .as_deref()
                    .and_then(normalize_loose)
                    .is_some_and(|address| address != target)
            });
            if other_device {
                Err(format!(
                    "no verified bluez5 HFP source for {masked}; refusing to record another device's microphone"
                ))
            } else {
                Err(format!(
                    "no verified bluez5 HFP source for {masked}; refusing to record the host microphone or another source"
                ))
            }
        }
    }
}

pub fn capture_rate_hz(source: &HfpSourceView) -> u32 {
    if let Some(rate) = source.sample_rate_hz {
        if rate == 8_000 {
            return 8_000;
        }
        if rate == 16_000 {
            return 16_000;
        }
    }
    let codec = source.codec.as_deref().unwrap_or("").to_ascii_lowercase();
    if codec.contains("cvsd") {
        8_000
    } else {
        16_000
    }
}

pub fn diagnostics_from_json(
    cards_json: Result<&str, String>,
    sources_json: Result<&str, String>,
    info_json: Result<&str, String>,
    target: Option<&str>,
    pactl_available: bool,
    pw_record_available: bool,
) -> HfpDiagnosticsView {
    let mut errors = Vec::new();
    let cards = match cards_json {
        Ok(text) => match parse_pactl_cards_json(text) {
            Ok(cards) => cards,
            Err(error) => {
                errors.push(error);
                Vec::new()
            }
        },
        Err(error) => {
            errors.push(error);
            Vec::new()
        }
    };
    let sources = match sources_json {
        Ok(text) => match parse_pactl_sources_json(text) {
            Ok(sources) => sources,
            Err(error) => {
                errors.push(error);
                Vec::new()
            }
        },
        Err(error) => {
            errors.push(error);
            Vec::new()
        }
    };
    let pipewire_server = match info_json {
        Ok(text) => parse_pactl_info_json(text),
        Err(error) => {
            errors.push(error);
            None
        }
    };
    let mut view = HfpDiagnosticsView {
        pactl_available,
        pw_record_available,
        pipewire_server,
        cards,
        sources,
        diagnostics_error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
        ..HfpDiagnosticsView::default()
    };
    if let Some(target) = target {
        match normalize_mac(target) {
            Ok(target) => {
                view.target_address_masked = Some(mask_mac(&target));
                if let Some(card) = view.cards.iter().find(|card| card.address == target) {
                    view.target_card = Some(mask_node_address(&card.name));
                    view.target_ag_profile = card.ag_profile.clone();
                    view.target_ag_active = card
                        .profiles
                        .iter()
                        .any(|profile| profile.active && profile.is_ag && profile.available);
                }
                match verify_hfp_source(&target, &view.sources) {
                    Ok(source) => {
                        view.verified = true;
                        view.target_source_node = Some(source.node_name.clone());
                        view.target_source_node_masked = Some(mask_node_address(&source.node_name));
                        view.target_codec =
                            source.codec.clone().or_else(|| Some("cvsd".to_string()));
                        view.target_sample_rate_hz = Some(capture_rate_hz(&source));
                    }
                    Err(error) => view.verification_error = Some(error),
                }
            }
            Err(error) => view.verification_error = Some(error),
        }
    }
    view.capture_supported = view.pactl_available && view.pw_record_available && view.verified;
    view
}

fn pipewire_runtime_dir() -> Option<std::ffi::OsString> {
    if let Some(value) = std::env::var_os("XDG_RUNTIME_DIR") {
        let path = PathBuf::from(&value);
        if path.is_absolute() && path.is_dir() {
            return Some(value);
        }
    }
    let uid = nix::unistd::geteuid().as_raw();
    let fallback = PathBuf::from(format!("/run/user/{uid}"));
    if fallback.is_dir() {
        Some(fallback.into_os_string())
    } else {
        None
    }
}

fn wire_session_env() -> Vec<(&'static str, std::ffi::OsString)> {
    match pipewire_runtime_dir() {
        Some(directory) => vec![("XDG_RUNTIME_DIR", directory)],
        None => Vec::new(),
    }
}

async fn run_pactl(pactl: &Path, args: &[&str]) -> Result<String, String> {
    let envs = wire_session_env();
    let captured = capture_argv_with_env(pactl, args, &envs, PACTL_TIMEOUT, PACTL_OUTPUT_LIMIT)
        .await
        .map_err(|error| error.message)?;
    if captured.timed_out {
        return Err(format!("pactl {} timed out", args.join(" ")));
    }
    if captured.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&captured.stderr);
        let detail: String = stderr.trim().chars().take(160).collect();
        return Err(format!(
            "pactl {} failed with exit {:?}: {detail}",
            args.join(" "),
            captured.exit_code
        ));
    }
    String::from_utf8(captured.stdout)
        .map_err(|error| format!("pactl output is not UTF-8: {error}"))
}

#[async_trait]
impl HfpBackend for SystemHfpBackend {
    async fn diagnostics(&self, target: Option<&str>) -> HfpDiagnosticsView {
        let pactl = locate_binary("pactl");
        let pw_record_available = locate_binary("pw-record").is_some();
        let Some(pactl) = pactl else {
            let mut view = diagnostics_from_json(
                Err("pactl is not installed".to_string()),
                Err("pactl is not installed".to_string()),
                Err("pactl is not installed".to_string()),
                target,
                false,
                pw_record_available,
            );
            if !pw_record_available {
                view.diagnostics_error = Some(
                    "pactl and pw-record are not installed; PipeWire HFP diagnostics are unavailable"
                        .to_string(),
                );
            }
            return view;
        };
        let info = run_pactl(&pactl, &["-f", "json", "info"]).await;
        let cards = run_pactl(&pactl, &["-f", "json", "list", "cards"]).await;
        let sources = run_pactl(&pactl, &["-f", "json", "list", "sources"]).await;
        diagnostics_from_json(
            cards.as_deref().map_err(|error| error.clone()),
            sources.as_deref().map_err(|error| error.clone()),
            info.as_deref().map_err(|error| error.clone()),
            target,
            true,
            pw_record_available,
        )
    }

    async fn set_card_profile(&self, card: &str, profile: &str) -> Result<(), String> {
        let pactl = locate_binary("pactl").ok_or_else(|| "pactl is not installed".to_string())?;
        let envs = wire_session_env();
        let captured = capture_argv_with_env(
            &pactl,
            &["set-card-profile", card, profile],
            &envs,
            PACTL_TIMEOUT,
            8 * 1024,
        )
        .await
        .map_err(|error| error.message)?;
        if captured.timed_out {
            return Err("pactl set-card-profile timed out".to_string());
        }
        if captured.exit_code != Some(0) {
            let stderr = String::from_utf8_lossy(&captured.stderr);
            let detail: String = stderr.trim().chars().take(160).collect();
            return Err(format!(
                "pactl set-card-profile failed with exit {:?}: {detail}",
                captured.exit_code
            ));
        }
        Ok(())
    }

    async fn start_recorder(
        &self,
        node: &str,
        rate_hz: u32,
        path: &Path,
    ) -> Result<Box<dyn HfpProcess>, String> {
        let binary =
            locate_binary("pw-record").ok_or_else(|| "pw-record is not installed".to_string())?;
        let mut command = Command::new(binary);
        command
            .args([
                "--target",
                node,
                "--rate",
                &rate_hz.to_string(),
                "--channels",
                "1",
                "--format",
                "s16",
            ])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
        sanitize_environment(&mut command);
        for (key, value) in wire_session_env() {
            command.env(key, value);
        }
        let child = command
            .spawn()
            .map_err(|error| format!("failed to start pw-record: {error}"))?;
        Ok(Box::new(SystemHfpProcess { child: Some(child) }))
    }
}

pub fn validate_capture_duration(seconds: u64) -> Result<u64, String> {
    if !(1..=MAX_CAPTURE_SECONDS).contains(&seconds) {
        return Err(format!(
            "HFP capture duration must be between 1 and {MAX_CAPTURE_SECONDS} seconds"
        ));
    }
    Ok(seconds)
}

pub fn check_capture_scope(
    level: BlePrivacyLevel,
    safety_mode: SafetyMode,
    lab_target_matches: bool,
) -> Result<(), String> {
    if safety_mode != SafetyMode::Destructive {
        return Err(
            "HFP AG capture requires Destructive Safety Mode (lab or explicit normal-device capture at level C)"
                .to_string(),
        );
    }
    if !lab_target_matches && !level.permits_normal_capture() {
        return Err(format!(
            "privacy level {} allows HFP capture only for the active BLE lab target; select the target as the BLE lab target or use privacy level C for explicit normal-device capture",
            level.as_str().to_ascii_uppercase()
        ));
    }
    Ok(())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut normalized = [0_u8; 64];
    if key.len() > 64 {
        normalized[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for index in 0..64 {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn aes256_ctr_xor(key: &[u8; 32], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new(key.into());
    let mut out = Vec::with_capacity(data.len());
    let mut counter = 0_u32;
    let mut offset = 0_usize;
    while offset < data.len() {
        let mut block = [0_u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        cipher.encrypt_block((&mut block).into());
        let take = (data.len() - offset).min(16);
        for index in 0..take {
            out.push(data[offset + index] ^ block[index]);
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

pub fn encrypt_recording_bytes(plaintext: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = aes256_ctr_xor(key, &nonce, plaintext);
    let mut out = Vec::with_capacity(ENCRYPTED_MAGIC.len() + nonce.len() + ciphertext.len() + 32);
    out.extend_from_slice(ENCRYPTED_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(key, &out);
    out.extend_from_slice(&tag);
    out
}

pub fn decrypt_recording_bytes(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    if data.len() < ENCRYPTED_MAGIC.len() + 12 + 32 {
        return Err("encrypted recording is truncated".to_string());
    }
    if &data[..8] != ENCRYPTED_MAGIC {
        return Err("encrypted recording header is invalid".to_string());
    }
    let body_end = data.len() - 32;
    let expected_tag = hmac_sha256(key, &data[..body_end]);
    let actual_tag = &data[body_end..];
    let difference = expected_tag
        .iter()
        .zip(actual_tag)
        .fold(0_u8, |acc, (left, right)| acc | (left ^ right));
    if difference != 0 {
        return Err("encrypted recording authentication failed".to_string());
    }
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&data[8..20]);
    Ok(aes256_ctr_xor(key, &nonce, &data[20..body_end]))
}

fn recording_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("ble").join("hfp").join("local.key")
}

pub fn load_or_create_recording_key(data_dir: &Path) -> Result<RecordingKey, AppError> {
    let directory = data_dir.join("ble").join("hfp");
    create_private_dir(&data_dir.join("ble"))?;
    create_private_dir(&directory)?;
    let path = recording_key_path(data_dir);
    match OpenOptions::new().read(true).open(&path) {
        Ok(mut file) => {
            let metadata = file.metadata()?;
            let effective = nix::unistd::geteuid().as_raw();
            if !metadata.is_file() || metadata.uid() != effective || metadata.mode() & 0o077 != 0 {
                return Err(AppError::new(
                    "local recording key file must be a private 0600 regular file owned by the user",
                ));
            }
            if metadata.len() != RECORDING_KEY_BYTES as u64 {
                return Err(AppError::new(
                    "local recording key file has an invalid size",
                ));
            }
            let mut bytes = [0_u8; RECORDING_KEY_BYTES];
            file.read_exact(&mut bytes)?;
            Ok(RecordingKey::from_bytes(bytes))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut bytes = [0_u8; RECORDING_KEY_BYTES];
            OsRng.fill_bytes(&mut bytes);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(RecordingKey::from_bytes(bytes))
        }
        Err(error) => Err(error.into()),
    }
}

pub fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

pub fn hfp_capture_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("ble").join("hfp").join("captures")
}

pub fn precreate_temp_capture(data_dir: &Path, id: &str) -> Result<(PathBuf, String), AppError> {
    let directory = hfp_capture_dir(data_dir);
    create_private_dir(&data_dir.join("ble"))?;
    create_private_dir(&data_dir.join("ble").join("hfp"))?;
    create_private_dir(&directory)?;
    let file_name = format!(".capture-{id}.wav");
    let path = directory.join(&file_name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    drop(file);
    Ok((path, file_name))
}

pub fn persist_capture_file(
    data_dir: &Path,
    id: &str,
    plaintext: &[u8],
    privacy_level: BlePrivacyLevel,
) -> Result<(String, bool), AppError> {
    let directory = hfp_capture_dir(data_dir);
    create_private_dir(&directory)?;
    if privacy_level.encrypts_recordings() {
        let key = load_or_create_recording_key(data_dir)?;
        let encrypted = encrypt_recording_bytes(plaintext, key.as_bytes());
        let file_name = format!("{id}.cruhfp");
        write_private_new(&directory.join(&file_name), &encrypted)?;
        Ok((file_name, true))
    } else {
        let file_name = format!("{id}.wav");
        write_private_new(&directory.join(&file_name), plaintext)?;
        Ok((file_name, false))
    }
}

pub fn recording_path(data_dir: &Path, file_name: &str) -> Result<PathBuf, AppError> {
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains("..")
        || file_name.chars().any(char::is_control)
    {
        return Err(AppError::invalid("recording file name is unsafe"));
    }
    Ok(hfp_capture_dir(data_dir).join(file_name))
}

pub fn decode_recording_for_upload(
    data_dir: &Path,
    file_name: &str,
    encrypted: bool,
) -> Result<Vec<u8>, AppError> {
    let path = recording_path(data_dir, file_name)?;
    let metadata = fs::metadata(&path)?;
    let effective = nix::unistd::geteuid().as_raw();
    if !metadata.is_file() || metadata.uid() != effective || metadata.mode() & 0o077 != 0 {
        return Err(AppError::new(
            "stored HFP recording must be a private 0600 regular file owned by the user",
        ));
    }
    if metadata.len() as usize > MAX_CAPTURE_BYTES + 1024 {
        return Err(AppError::new("stored HFP recording is too large"));
    }
    let bytes = fs::read(&path)?;
    if encrypted {
        let key = load_or_create_recording_key(data_dir)?;
        decrypt_recording_bytes(&bytes, key.as_bytes()).map_err(AppError::new)
    } else {
        Ok(bytes)
    }
}

pub fn finalize_wav(bytes: &[u8], expected_rate: u32) -> Result<CapturedAudio, String> {
    if bytes.len() > MAX_CAPTURE_BYTES {
        return Err(format!(
            "HFP recording exceeds the {MAX_CAPTURE_BYTES}-byte cap"
        ));
    }
    if bytes.len() < 44 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("pw-record output is not a WAV file".to_string());
    }
    let mut offset = 12_usize;
    let mut format: Option<(u16, u16, u32, u16, u16)> = None;
    let mut data_range: Option<(usize, usize)> = None;
    while offset + 8 <= bytes.len() {
        let chunk_id = &bytes[offset..offset + 4];
        let chunk_size = u32::from_le_bytes(
            bytes[offset + 4..offset + 8]
                .try_into()
                .map_err(|_| "WAV chunk size is truncated".to_string())?,
        ) as usize;
        let body_start = offset + 8;
        let available = bytes.len().saturating_sub(body_start);
        if chunk_id == b"fmt " {
            if available < 16 || chunk_size < 16 {
                return Err("WAV fmt chunk is truncated".to_string());
            }
            let audio_format = u16::from_le_bytes([bytes[body_start], bytes[body_start + 1]]);
            let channels = u16::from_le_bytes([bytes[body_start + 2], bytes[body_start + 3]]);
            let rate = u32::from_le_bytes([
                bytes[body_start + 4],
                bytes[body_start + 5],
                bytes[body_start + 6],
                bytes[body_start + 7],
            ]);
            let block_align = u16::from_le_bytes([bytes[body_start + 12], bytes[body_start + 13]]);
            let bits = u16::from_le_bytes([bytes[body_start + 14], bytes[body_start + 15]]);
            format = Some((audio_format, channels, rate, block_align, bits));
        } else if chunk_id == b"data" {
            data_range = Some((body_start, available));
            break;
        }
        let advance = chunk_size + (chunk_size & 1);
        offset = body_start.saturating_add(advance);
        if chunk_size == 0 && chunk_id != b"data" {
            break;
        }
    }
    let (audio_format, channels, rate, block_align, bits) =
        format.ok_or_else(|| "WAV fmt chunk is missing".to_string())?;
    if audio_format != 1 || channels != 1 || bits != 16 || block_align != 2 {
        return Err("WAV must be linear PCM, mono, 16-bit".to_string());
    }
    if rate != expected_rate {
        return Err(format!(
            "WAV sample rate {rate} Hz does not match the expected {expected_rate} Hz"
        ));
    }
    let (data_start, available) =
        data_range.ok_or_else(|| "WAV data chunk is missing".to_string())?;
    if available == 0 || available > MAX_CAPTURE_BYTES {
        return Err("WAV data chunk is empty or too large".to_string());
    }
    let data_len = available - (available % 2);
    let data = &bytes[data_start..data_start + data_len];
    let (samples, _) = data.as_chunks::<2>();
    let peak = samples
        .iter()
        .map(|sample| i32::from(i16::from_le_bytes(*sample)).abs())
        .max()
        .unwrap_or(0);
    if peak <= NON_SILENCE_THRESHOLD {
        return Err("recording was silent; no file was kept".to_string());
    }
    let duration_ms = (data_len as i64 * 1000) / (i64::from(rate) * 2);
    if duration_ms <= 0 {
        return Err("recording is too short".to_string());
    }
    let mut out = Vec::with_capacity(44 + data_len);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((36_u32 + data_len as u32).to_le_bytes()));
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16_u32.to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes());
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&(rate * 2).to_le_bytes());
    out.extend_from_slice(&2_u16.to_le_bytes());
    out.extend_from_slice(&16_u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(data_len as u32).to_le_bytes());
    out.extend_from_slice(data);
    let sha256: String = Sha256::digest(&out)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(CapturedAudio {
        bytes: out,
        duration_ms,
        sha256,
    })
}

pub fn read_final_capture(path: &Path, expected_rate: u32) -> Result<CapturedAudio, String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("recording file unavailable: {error}"))?;
    let effective = nix::unistd::geteuid().as_raw();
    if !metadata.is_file() || metadata.uid() != effective || metadata.mode() & 0o077 != 0 {
        return Err(
            "recording file must be a private 0600 regular file owned by the user".to_string(),
        );
    }
    if metadata.len() as usize > MAX_CAPTURE_BYTES {
        return Err("recording file exceeds the size cap".to_string());
    }
    let bytes = fs::read(path).map_err(|error| format!("recording file unreadable: {error}"))?;
    finalize_wav(&bytes, expected_rate)
}

pub fn validate_https_endpoint(endpoint: &str) -> Result<String, String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_ENDPOINT_CHARS {
        return Err("upload endpoint must be 1 to 2048 characters".to_string());
    }
    if trimmed
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(
            "upload endpoint must not contain whitespace or control characters".to_string(),
        );
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("upload endpoint must use https:// (TLS)".to_string());
    };
    if rest.contains('@') {
        return Err("upload endpoint must not contain userinfo".to_string());
    }
    if rest.contains('?') || rest.contains('#') {
        return Err("upload endpoint must not contain a query or fragment".to_string());
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.starts_with(':')
        || authority.ends_with(':')
        || !authority.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | ':' | '[' | ']')
        })
    {
        return Err("upload endpoint host is invalid".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn validate_upload_request(
    level: BlePrivacyLevel,
    safety_mode: SafetyMode,
    confirmed: bool,
    endpoint: &str,
) -> Result<String, String> {
    if level != BlePrivacyLevel::C {
        return Err(
            "HFP upload is disabled at privacy levels A and B; only privacy level C allows an explicit upload"
                .to_string(),
        );
    }
    if safety_mode != SafetyMode::Destructive {
        return Err("HFP upload requires Destructive Safety Mode".to_string());
    }
    if !confirmed {
        return Err("HFP upload requires an explicit per-run confirmation".to_string());
    }
    validate_https_endpoint(endpoint)
}

pub fn upload_host(endpoint: &str) -> String {
    endpoint
        .strip_prefix("https://")
        .unwrap_or(endpoint)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

pub fn upload_curl_args(path: &Path, endpoint: &str) -> Vec<String> {
    vec![
        "--silent".to_string(),
        "--show-error".to_string(),
        "--fail".to_string(),
        "--max-time".to_string(),
        "30".to_string(),
        "--proto".to_string(),
        "=https".to_string(),
        "--tlsv1.2".to_string(),
        "--max-filesize".to_string(),
        MAX_CAPTURE_BYTES.to_string(),
        "--upload-file".to_string(),
        path.display().to_string(),
        endpoint.to_string(),
    ]
}

pub async fn upload_file(endpoint: &str, path: &Path) -> Result<(), AppError> {
    let curl = locate_binary("curl")
        .ok_or_else(|| AppError::new("curl is not installed; HFP upload is unavailable"))?;
    let args = upload_curl_args(path, endpoint);
    let captured = capture_argv(&curl, &args, UPLOAD_TIMEOUT, UPLOAD_OUTPUT_LIMIT).await?;
    if captured.timed_out {
        return Err(AppError::new("HFP upload timed out"));
    }
    if captured.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&captured.stderr);
        let detail: String = stderr.trim().chars().take(200).collect();
        return Err(AppError::new(format!(
            "HFP upload failed (curl exit {:?}): {detail}",
            captured.exit_code
        )));
    }
    Ok(())
}

pub fn next_hfp_id(now: i64) -> String {
    let sequence = HFP_SEQUENCE.fetch_add(1, Ordering::SeqCst) + 1;
    format!("hfp-{now}-{sequence}")
}

#[derive(Debug, Clone)]
pub struct HfpCaptureParams {
    pub id: String,
    pub project_id: String,
    pub address: String,
    pub address_type: String,
    pub source_node: String,
    pub card: String,
    pub profile: String,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub privacy_level: BlePrivacyLevel,
    pub keep_on_stop: bool,
    pub duration_s: u64,
    pub started_at: i64,
    pub expires_at: i64,
}

impl HfpCaptureParams {
    pub fn view(&self) -> HfpCaptureView {
        HfpCaptureView {
            id: self.id.clone(),
            project_id: self.project_id.clone(),
            address_masked: mask_mac(&self.address),
            address_type: self.address_type.clone(),
            source_node_masked: mask_node_address(&self.source_node),
            card: mask_node_address(&self.card),
            profile: self.profile.clone(),
            codec: self.codec.clone(),
            sample_rate_hz: self.sample_rate_hz,
            privacy_level: self.privacy_level.as_str().to_string(),
            keep_on_stop: self.keep_on_stop,
            duration_s: self.duration_s,
            started_at: self.started_at,
            expires_at: self.expires_at,
        }
    }
}

pub fn recording_view(record: &BleHfpRecordingRecord) -> HfpRecordingView {
    HfpRecordingView {
        id: record.id.clone(),
        project_id: record.project_id.clone(),
        address: record.address.clone(),
        address_masked: mask_mac(&record.address),
        address_type: record.address_type.clone(),
        file_name: record.file_name.clone(),
        source_node_masked: mask_node_address(&record.source_node),
        card: mask_node_address(&record.card),
        profile: record.profile.clone(),
        codec: record.codec.clone(),
        sample_rate_hz: record.sample_rate as u32,
        duration_ms: record.duration_ms,
        bytes: record.bytes,
        sha256: record.sha256.clone(),
        kept: record.kept,
        deleted: record.deleted,
        encrypted: record.encrypted,
        privacy_level: record.privacy_level.clone(),
        upload_status: record.upload_status.clone(),
        upload_host: record.upload_host.clone(),
        upload_at: record.upload_at,
        started_at: record.started_at,
        finished_at: record.finished_at,
    }
}

async fn wait_for_capture_stop(
    mut stop_rx: watch::Receiver<Option<bool>>,
    deadline: tokio::time::Instant,
    keep_on_stop: bool,
) -> bool {
    let wait = async {
        loop {
            if let Some(keep) = *stop_rx.borrow() {
                return keep;
            }
            if stop_rx.changed().await.is_err() {
                return false;
            }
        }
    };
    match tokio::time::timeout_at(deadline, wait).await {
        Ok(keep) => keep,
        Err(_) => keep_on_stop,
    }
}

fn finish_capture(
    store: &Store,
    params: &HfpCaptureParams,
    temp_path: &Path,
    keep: bool,
) -> Result<HfpRecordingView, String> {
    let data_dir = store.data_dir();
    let audio = read_final_capture(temp_path, params.sample_rate_hz)?;
    let finished_at = now_millis();
    let (file_name, encrypted) = if keep {
        let (name, encrypted) =
            persist_capture_file(data_dir, &params.id, &audio.bytes, params.privacy_level)
                .map_err(|error| error.message)?;
        (Some(name), encrypted)
    } else {
        (None, false)
    };
    let record = BleHfpRecordingRecord {
        id: params.id.clone(),
        project_id: params.project_id.clone(),
        address: params.address.clone(),
        address_type: params.address_type.clone(),
        file_name: file_name.clone(),
        source_node: params.source_node.clone(),
        card: params.card.clone(),
        profile: params.profile.clone(),
        codec: params.codec.clone(),
        sample_rate: i64::from(params.sample_rate_hz),
        duration_ms: audio.duration_ms,
        bytes: audio.bytes.len() as i64,
        sha256: audio.sha256,
        kept: keep,
        deleted: !keep,
        encrypted,
        privacy_level: params.privacy_level.as_str().to_string(),
        upload_status: "none".to_string(),
        upload_host: None,
        upload_at: None,
        started_at: params.started_at,
        finished_at,
    };
    if let Err(error) = store.insert_ble_hfp_recording(&record) {
        if let Some(name) = &file_name
            && let Ok(path) = recording_path(data_dir, name)
        {
            let _ = fs::remove_file(path);
        }
        return Err(error.message);
    }
    Ok(recording_view(&record))
}

pub async fn run_capture_session(
    store: Store,
    params: HfpCaptureParams,
    temp_path: PathBuf,
    mut process: Box<dyn HfpProcess>,
    stop_rx: watch::Receiver<Option<bool>>,
    deadline: tokio::time::Instant,
) -> Result<HfpRecordingView, String> {
    let keep = wait_for_capture_stop(stop_rx, deadline, params.keep_on_stop).await;
    let outcome = match process.stop().await {
        Ok(_) => finish_capture(&store, &params, &temp_path, keep),
        Err(error) => Err(error),
    };
    let _ = fs::remove_file(&temp_path);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::adv::hex_encode;
    use crate::storage::Store;
    use std::sync::Arc;
    use tokio::sync::Notify;

    struct MockProcess {
        path: PathBuf,
        bytes: Vec<u8>,
        finished: Arc<Notify>,
    }

    #[async_trait]
    impl HfpProcess for MockProcess {
        async fn wait_exit(&mut self) -> Option<i32> {
            self.finished.notified().await;
            Some(0)
        }

        async fn stop(&mut self) -> Result<Option<i32>, String> {
            fs::write(&self.path, &self.bytes).map_err(|error| error.to_string())?;
            self.finished.notify_waiters();
            Ok(Some(0))
        }
    }

    fn source(
        address: &str,
        node: &str,
        api: &str,
        class: &str,
        profile: &str,
        codec: &str,
    ) -> HfpSourceView {
        HfpSourceView {
            node_name: node.to_string(),
            address: Some(address.to_string()),
            address_masked: Some(mask_mac(address)),
            media_class: Some(class.to_string()),
            device_api: Some(api.to_string()),
            profile: Some(profile.to_string()),
            codec: Some(codec.to_string()),
            sample_rate_hz: None,
        }
    }

    fn wav_pcm(rate: u32, samples: &[i16]) -> Vec<u8> {
        let data: Vec<u8> = samples
            .iter()
            .flat_map(|sample| sample.to_le_bytes())
            .collect();
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&((36 + data.len()) as u32).to_le_bytes());
        out.extend_from_slice(b"WAVEfmt ");
        out.extend_from_slice(&16_u32.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&rate.to_le_bytes());
        out.extend_from_slice(&(rate * 2).to_le_bytes());
        out.extend_from_slice(&2_u16.to_le_bytes());
        out.extend_from_slice(&16_u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&data);
        out
    }

    #[test]
    fn parses_pactl_cards_and_sources_and_verifies_only_the_target_hfp_source() {
        let cards = r#"[
          {"name":"alsa_card.pci","properties":{"device.api":"alsa"},"profiles":{"off":{"description":"Off","available":true}}},
          {"name":"bluez_card.AA_BB_CC_DD_EE_FF","active_profile":"off","profiles":{
            "off":{"description":"Off","available":true},
            "a2dp-sink":{"description":"A2DP Sink","available":true},
            "headset-audio-gateway":{"description":"Headset Audio Gateway (HSP/HFP)","available":true}
          },"properties":{"api.bluez5.address":"AA:BB:CC:DD:EE:FF"}}
        ]"#;
        let parsed_cards = parse_pactl_cards_json(cards).expect("cards");
        assert_eq!(parsed_cards.len(), 1);
        assert_eq!(parsed_cards[0].address, "AA:BB:CC:DD:EE:FF");
        assert_eq!(parsed_cards[0].address_masked, "AA:BB:CC:**:**:**");
        assert_eq!(
            parsed_cards[0].ag_profile.as_deref(),
            Some("headset-audio-gateway")
        );
        assert!(
            parsed_cards[0]
                .profiles
                .iter()
                .any(|profile| profile.name == "a2dp-sink" && !profile.is_ag)
        );
        assert!(!parsed_cards[0].profiles[0].active);

        let sources = r#"[
          {"name":"alsa_input.pci","properties":{"device.api":"alsa","media.class":"Audio/Source","node.name":"alsa_input.mic"}},
          {"name":"bluez_input.AA_BB_CC_DD_EE_FF.0","properties":{
            "device.api":"bluez5","media.class":"Audio/Source",
            "api.bluez5.address":"AA:BB:CC:DD:EE:FF",
            "api.bluez5.profile":"headset-audio-gateway",
            "api.bluez5.codec":"msbc","node.name":"bluez_input.AA_BB_CC_DD_EE_FF.0"
          }},
          {"name":"bluez_input.11_22_33_44_55_66.0","properties":{
            "device.api":"bluez5","media.class":"Audio/Source",
            "api.bluez5.address":"11:22:33:44:55:66",
            "api.bluez5.profile":"headset-audio-gateway",
            "api.bluez5.codec":"cvsd","node.name":"bluez_input.11_22_33_44_55_66.0"
          }}
        ]"#;
        let parsed_sources = parse_pactl_sources_json(sources).expect("sources");
        assert_eq!(parsed_sources.len(), 3);
        let verified = verify_hfp_source("aa:bb:cc:dd:ee:ff", &parsed_sources).expect("target");
        assert_eq!(verified.node_name, "bluez_input.AA_BB_CC_DD_EE_FF.0");
        assert_eq!(capture_rate_hz(&verified), 16_000);
        let wrong_target =
            verify_hfp_source("aa:bb:cc:dd:ee:00", &parsed_sources).expect_err("other device only");
        assert!(wrong_target.contains("another device's microphone"));
        let host_only = verify_hfp_source("aa:bb:cc:dd:ee:ff", &parsed_sources[..1])
            .expect_err("host mic only");
        assert!(host_only.contains("host microphone"));
        let a2dp = vec![source(
            "AA:BB:CC:DD:EE:FF",
            "bluez_input.AA_BB_CC_DD_EE_FF.0",
            "bluez5",
            "Audio/Source",
            "a2dp-sink",
            "sbc",
        )];
        assert!(verify_hfp_source("AA:BB:CC:DD:EE:FF", &a2dp).is_err());
    }

    #[test]
    fn diagnostics_marks_target_card_source_and_support() {
        let cards = r#"[{"name":"bluez_card.AA_BB_CC_DD_EE_FF","active_profile":"headset-audio-gateway","profiles":{"headset-audio-gateway":{"description":"AG","available":true}}}]"#;
        let sources = r#"[{"name":"bluez_input.AA_BB_CC_DD_EE_FF.0","properties":{"device.api":"bluez5","media.class":"Audio/Source","api.bluez5.address":"AA:BB:CC:DD:EE:FF","api.bluez5.profile":"headset-audio-gateway","api.bluez5.codec":"cvsd","node.name":"bluez_input.AA_BB_CC_DD_EE_FF.0"}}]"#;
        let info = r#"{"server_string":"PulseAudio (on PipeWire 1.6.12)"}"#;
        let view = diagnostics_from_json(
            Ok(cards),
            Ok(sources),
            Ok(info),
            Some("aa:bb:cc:dd:ee:ff"),
            true,
            true,
        );
        assert!(view.verified);
        assert!(view.target_ag_active);
        assert!(view.capture_supported);
        assert_eq!(
            view.target_address_masked.as_deref(),
            Some("AA:BB:CC:**:**:**")
        );
        assert_eq!(
            view.target_source_node_masked.as_deref(),
            Some("bluez_input.AA_BB_CC_**_**_**.0")
        );
        assert_eq!(view.target_sample_rate_hz, Some(8_000));
        assert_eq!(
            view.pipewire_server.as_deref(),
            Some("PulseAudio (on PipeWire 1.6.12)")
        );
        assert_eq!(
            mask_node_address("bluez_card.AA_BB_CC_DD_EE_FF"),
            "bluez_card.AA_BB_CC_**_**_**"
        );
    }

    #[test]
    fn capture_scope_requires_destructive_and_privacy_rules() {
        assert!(check_capture_scope(BlePrivacyLevel::A, SafetyMode::Destructive, true).is_ok());
        assert!(check_capture_scope(BlePrivacyLevel::B, SafetyMode::Destructive, true).is_ok());
        assert!(check_capture_scope(BlePrivacyLevel::C, SafetyMode::Destructive, false).is_ok());
        for level in [BlePrivacyLevel::A, BlePrivacyLevel::B] {
            let error = check_capture_scope(level, SafetyMode::Destructive, false)
                .expect_err("needs lab target");
            assert!(error.contains("active BLE lab target"));
        }
        for mode in [SafetyMode::Safe, SafetyMode::Intrusive] {
            let error =
                check_capture_scope(BlePrivacyLevel::C, mode, true).expect_err("needs destructive");
            assert!(error.contains("Destructive"));
        }
        assert!(validate_capture_duration(0).is_err());
        assert!(validate_capture_duration(1).is_ok());
        assert!(validate_capture_duration(60).is_ok());
        assert!(validate_capture_duration(61).is_err());
    }

    #[test]
    fn upload_requires_level_c_destructive_explicit_confirmation_and_https() {
        let endpoint = "https://upload.example.test/hfp/audio";
        assert_eq!(
            validate_upload_request(BlePrivacyLevel::C, SafetyMode::Destructive, true, endpoint)
                .expect("valid upload"),
            endpoint
        );
        for level in [BlePrivacyLevel::A, BlePrivacyLevel::B] {
            let error = validate_upload_request(level, SafetyMode::Destructive, true, endpoint)
                .expect_err("disabled");
            assert!(error.contains("privacy levels A and B"));
        }
        assert!(
            validate_upload_request(BlePrivacyLevel::C, SafetyMode::Intrusive, true, endpoint)
                .is_err()
        );
        assert!(
            validate_upload_request(BlePrivacyLevel::C, SafetyMode::Destructive, false, endpoint)
                .is_err()
        );
        for bad in [
            "http://upload.example.test/x",
            "https://user:pass@upload.example.test/x",
            "https://upload.example.test/x?token=1",
            "ftp://upload.example.test/x",
            "https://",
            "https://bad host/x",
        ] {
            assert!(
                validate_upload_request(BlePrivacyLevel::C, SafetyMode::Destructive, true, bad)
                    .is_err()
            );
        }
        assert_eq!(upload_host(endpoint), "upload.example.test");
        let args = upload_curl_args(Path::new("/tmp/a.wav"), endpoint);
        assert!(args.windows(2).any(|pair| pair == ["--proto", "=https"]));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--tlsv1.2", "--max-filesize"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--upload-file", "/tmp/a.wav"])
        );
        assert_eq!(args.last().map(String::as_str), Some(endpoint));
    }

    #[test]
    fn recording_encryption_round_trips_and_rejects_tampering_or_wrong_key() {
        let key = [7_u8; 32];
        let plaintext = b"crucible hfp recording test payload".repeat(10);
        let encrypted = encrypt_recording_bytes(&plaintext, &key);
        assert_ne!(&encrypted[..plaintext.len()], &plaintext[..]);
        assert_eq!(
            decrypt_recording_bytes(&encrypted, &key).expect("decrypt"),
            plaintext
        );
        let mut tampered = encrypted.clone();
        tampered[30] ^= 0x01;
        assert!(decrypt_recording_bytes(&tampered, &key).is_err());
        let wrong = [8_u8; 32];
        assert!(decrypt_recording_bytes(&encrypted, &wrong).is_err());
        let vector = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            hex_encode(&vector),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn wav_finalization_hashes_audio_and_rejects_silence_and_bad_headers() {
        let samples: Vec<i16> = (0..3200)
            .map(|index| ((index % 200) as i16 - 100) * 120)
            .collect();
        let raw = wav_pcm(16_000, &samples);
        let captured = finalize_wav(&raw, 16_000).expect("wav");
        assert_eq!(captured.duration_ms, 200);
        assert_eq!(captured.bytes.len(), 44 + samples.len() * 2);
        let again = finalize_wav(&raw, 16_000).expect("wav again");
        assert_eq!(captured.sha256, again.sha256);
        assert_eq!(captured.sha256.len(), 64);
        let silence = wav_pcm(16_000, &[0; 3200]);
        assert!(
            finalize_wav(&silence, 16_000)
                .expect_err("silent")
                .contains("silent")
        );
        let wrong_rate = wav_pcm(8_000, &samples);
        assert!(finalize_wav(&wrong_rate, 16_000).is_err());
        assert!(finalize_wav(b"not a wav", 16_000).is_err());
    }

    #[test]
    fn privacy_levels_keep_at_most_a_local_recording_key_never_account_keys() {
        let directory = tempfile::tempdir().expect("temp dir");
        let data_dir = directory.path();
        let audio = finalize_wav(&wav_pcm(16_000, &[5000_i16; 3200]), 16_000).expect("audio");
        let (plain_name, encrypted_a) =
            persist_capture_file(data_dir, "hfp-1", &audio.bytes, BlePrivacyLevel::A)
                .expect("persist a");
        assert_eq!(plain_name, "hfp-1.wav");
        assert!(!encrypted_a);
        assert!(!recording_key_path(data_dir).exists());
        let (encrypted_name_b, encrypted_b) =
            persist_capture_file(data_dir, "hfp-2", &audio.bytes, BlePrivacyLevel::B)
                .expect("persist b");
        assert!(encrypted_b);
        assert!(encrypted_name_b.ends_with(".cruhfp"));
        let key = load_or_create_recording_key(data_dir).expect("key");
        let stored =
            fs::read(recording_path(data_dir, &encrypted_name_b).expect("path")).expect("read");
        assert_eq!(
            decrypt_recording_bytes(&stored, key.as_bytes()).expect("decrypt"),
            audio.bytes
        );
        assert_eq!(
            fs::metadata(recording_key_path(data_dir))
                .expect("key metadata")
                .mode()
                & 0o777,
            0o600
        );
        let decoded =
            decode_recording_for_upload(data_dir, &encrypted_name_b, true).expect("decode");
        assert_eq!(decoded, audio.bytes);
        let (_, encrypted_c) =
            persist_capture_file(data_dir, "hfp-3", &audio.bytes, BlePrivacyLevel::C)
                .expect("persist c");
        assert!(encrypted_c);
        assert!(
            !recording_key_path(data_dir)
                .parent()
                .expect("parent")
                .join("account.key")
                .exists()
        );
    }

    #[tokio::test]
    async fn capture_session_keeps_encrypts_or_deletes_and_records_metadata() {
        let directory = tempfile::tempdir().expect("temp dir");
        let store = Store::open(directory.path().join("db.sqlite3")).expect("store");
        let wav = wav_pcm(16_000, &[6000_i16; 3200]);
        let params = HfpCaptureParams {
            id: "hfp-test-1".to_string(),
            project_id: "scratch".to_string(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            address_type: "random".to_string(),
            source_node: "bluez_input.AA_BB_CC_DD_EE_FF.0".to_string(),
            card: "bluez_card.AA_BB_CC_DD_EE_FF".to_string(),
            profile: "headset-audio-gateway".to_string(),
            codec: "msbc".to_string(),
            sample_rate_hz: 16_000,
            privacy_level: BlePrivacyLevel::B,
            keep_on_stop: true,
            duration_s: 10,
            started_at: 1_000,
            expires_at: 11_000,
        };
        let (temp_path, _) = precreate_temp_capture(store.data_dir(), &params.id).expect("temp");
        let process = Box::new(MockProcess {
            path: temp_path.clone(),
            bytes: wav.clone(),
            finished: Arc::new(Notify::new()),
        });
        let (stop_tx, stop_rx) = watch::channel(None::<bool>);
        stop_tx.send(Some(true)).expect("send stop");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let view = run_capture_session(
            store.clone(),
            params.clone(),
            temp_path,
            process,
            stop_rx,
            deadline,
        )
        .await
        .expect("capture");
        assert!(view.kept);
        assert!(view.encrypted);
        assert_eq!(view.sha256.len(), 64);
        assert_eq!(view.source_node_masked, "bluez_input.AA_BB_CC_**_**_**.0");
        assert_eq!(view.card, "bluez_card.AA_BB_CC_**_**_**");
        let stored = store
            .get_ble_hfp_recording("hfp-test-1")
            .expect("record")
            .expect("row");
        assert!(stored.kept);
        assert_eq!(stored.privacy_level, "b");
        let stored_name = stored.file_name.clone().expect("file");
        assert!(stored_name.ends_with(".cruhfp"));
        let decoded =
            decode_recording_for_upload(store.data_dir(), &stored_name, true).expect("decode");
        assert_eq!(decoded, finalize_wav(&wav, 16_000).expect("wav").bytes);

        let mut discard = params.clone();
        discard.id = "hfp-test-2".to_string();
        discard.keep_on_stop = false;
        let (temp_path, _) = precreate_temp_capture(store.data_dir(), &discard.id).expect("temp");
        let process = Box::new(MockProcess {
            path: temp_path.clone(),
            bytes: wav.clone(),
            finished: Arc::new(Notify::new()),
        });
        let (stop_tx, stop_rx) = watch::channel(Some(false));
        let view = run_capture_session(
            store.clone(),
            discard,
            temp_path.clone(),
            process,
            stop_rx,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("discard");
        drop(stop_tx);
        assert!(!view.kept);
        assert!(view.deleted);
        assert!(view.file_name.is_none());
        assert!(!temp_path.exists());

        let mut silent = params;
        silent.id = "hfp-test-3".to_string();
        let (temp_path, _) = precreate_temp_capture(store.data_dir(), &silent.id).expect("temp");
        let process = Box::new(MockProcess {
            path: temp_path.clone(),
            bytes: wav_pcm(16_000, &[0_i16; 3200]),
            finished: Arc::new(Notify::new()),
        });
        let (_stop_tx, stop_rx) = watch::channel(Some(true));
        let error = run_capture_session(
            store.clone(),
            silent,
            temp_path.clone(),
            process,
            stop_rx,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect_err("silent");
        assert!(error.contains("silent"));
        assert!(!temp_path.exists());
        assert_eq!(
            store
                .list_ble_hfp_recordings(Some("scratch"), 20)
                .expect("list")
                .len(),
            2
        );
    }

    #[test]
    fn temp_capture_files_are_private_and_never_overwrite() {
        let directory = tempfile::tempdir().expect("temp dir");
        let (path, name) = precreate_temp_capture(directory.path(), "hfp-1").expect("temp");
        assert_eq!(name, ".capture-hfp-1.wav");
        let metadata = fs::metadata(&path).expect("metadata");
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert!(precreate_temp_capture(directory.path(), "hfp-1").is_err());
        assert!(recording_path(directory.path(), "../escape").is_err());
    }
}

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::settings::SafetyMode;

pub const ATTACK_NAMESPACE: &str = "crucible-attack";
pub const SHARED_MONITOR_INTERFACE: &str = "crucible-mon";
pub const MAX_DEAUTH_COUNT: u32 = 32;
pub const MIN_CAPTURE_MS: u64 = 1_000;
pub const MAX_CAPTURE_MS: u64 = 120_000;
pub const MAX_WORDLIST_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_WORDLIST_LINES: usize = 2_000_000;
pub const MAX_WORDLIST_LINE_CHARS: usize = 128;
pub const MAX_GENERATED_WORDS: usize = 50_000;
pub const MAX_HANDSHAKE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterIdentity {
    pub mac: String,
    pub phy: String,
    pub usb_path: String,
}

impl AdapterIdentity {
    pub fn validate(&self) -> Result<(), String> {
        normalize_mac(&self.mac).ok_or_else(|| "adapter MAC is invalid".to_string())?;
        if self.phy.is_empty()
            || self.phy.len() > 32
            || !self
                .phy
                .chars()
                .all(|value| value.is_ascii_alphanumeric() || matches!(value, '_' | '-'))
        {
            return Err("adapter phy is invalid".to_string());
        }
        if self.usb_path.is_empty()
            || self.usb_path.len() > 160
            || self.usb_path.contains("..")
            || self.usb_path.chars().any(|value| {
                value.is_control()
                    || value == ' '
                    || !(value.is_ascii_alphanumeric()
                        || matches!(value, '/' | ':' | '.' | '_' | '-'))
            })
        {
            return Err("adapter device path is invalid".to_string());
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        format!("{}@{}@{}", self.mac, self.phy, self.usb_path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedAdapter {
    pub identity: AdapterIdentity,
    pub shared: bool,
    pub saved_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeRecord {
    pub identity: AdapterIdentity,
    pub shared: bool,
    pub monitor_proven: bool,
    pub injection_proven: bool,
    pub detail: String,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WifiConfig {
    pub adapter: Option<SavedAdapter>,
    pub probe: Option<ProbeRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiPhyFeatures {
    pub monitor: bool,
    pub ap: bool,
    pub set_wiphy_netns: bool,
    pub modes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RfkillEntry {
    pub index: u32,
    pub name: String,
    pub soft_blocked: bool,
    pub hard_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiAdapter {
    pub name: String,
    pub driver: String,
    pub bus: String,
    pub mac: String,
    pub permanent_mac: String,
    pub phy: String,
    pub usb_path: String,
    pub modes: Vec<String>,
    pub internal: bool,
    pub monitor_supported: bool,
    pub netns_supported: bool,
    pub rfkill_index: Option<u32>,
    pub rfkill_soft: bool,
    pub rfkill_hard: bool,
    pub eligible_isolated: bool,
    pub eligible_shared: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiCapabilities {
    pub managed: bool,
    pub monitor: bool,
    pub injection: bool,
    pub ap: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WifiAction {
    Scan,
    Capture,
    Deauth,
    Wps,
    MacChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WifiPhase {
    Host,
    Preparing,
    Isolated,
    Monitor,
    Running,
    Stopping,
    Restoring,
    Recovering,
}

impl WifiPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            WifiPhase::Host => "host",
            WifiPhase::Preparing => "preparing",
            WifiPhase::Isolated => "isolated",
            WifiPhase::Monitor => "monitor",
            WifiPhase::Running => "running",
            WifiPhase::Stopping => "stopping",
            WifiPhase::Restoring => "restoring",
            WifiPhase::Recovering => "recovering",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WifiEvent {
    Start,
    Prepared,
    Isolated,
    Monitor,
    Run,
    Stop,
    Stopped,
    Recover,
    Restored,
    Fail,
}

pub fn advance_phase(current: WifiPhase, event: WifiEvent) -> WifiPhase {
    use WifiEvent as E;
    use WifiPhase as P;
    match (current, event) {
        (P::Host, E::Start) => P::Preparing,
        (P::Preparing, E::Prepared) => P::Preparing,
        (P::Preparing, E::Isolated) => P::Isolated,
        (P::Isolated, E::Monitor) | (P::Monitor, E::Monitor) => P::Monitor,
        (P::Isolated, E::Run) | (P::Monitor, E::Run) => P::Running,
        (P::Running, E::Monitor) => P::Monitor,
        (P::Isolated, E::Stop) | (P::Monitor, E::Stop) | (P::Running, E::Stop) => P::Stopping,
        (P::Stopping, E::Stopped) => P::Restoring,
        (P::Restoring, E::Restored) => P::Host,
        (_, E::Recover) => P::Recovering,
        (P::Recovering, E::Stopped) => P::Restoring,
        (P::Preparing, E::Fail)
        | (P::Isolated, E::Fail)
        | (P::Monitor, E::Fail)
        | (P::Running, E::Fail)
        | (P::Stopping, E::Fail)
        | (P::Restoring, E::Fail) => P::Recovering,
        (P::Recovering, E::Fail) => P::Recovering,
        (status, _) => status,
    }
}

pub fn capability_matrix(
    has_adapter: bool,
    monitor_proven: bool,
    injection_proven: bool,
    ap_proven: bool,
) -> WifiCapabilities {
    WifiCapabilities {
        managed: has_adapter,
        monitor: has_adapter && monitor_proven,
        injection: has_adapter && monitor_proven && injection_proven,
        ap: has_adapter && ap_proven,
    }
}

pub fn action_allowed(
    action: WifiAction,
    capabilities: &WifiCapabilities,
    mode: SafetyMode,
) -> bool {
    match action {
        WifiAction::Scan => capabilities.managed,
        WifiAction::Capture => capabilities.monitor,
        WifiAction::Deauth | WifiAction::Wps => {
            capabilities.monitor && capabilities.injection && mode == SafetyMode::Destructive
        }
        WifiAction::MacChange => capabilities.managed,
    }
}

pub fn shared_mac_change_allowed(shared: bool, capabilities: &WifiCapabilities) -> bool {
    !shared || (capabilities.monitor && capabilities.injection)
}

pub fn normalize_mac(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    if parts
        .iter()
        .any(|part| part.len() != 2 || !part.chars().all(|character| character.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|part| part.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn is_unicast_mac(value: &str) -> bool {
    let Some(mac) = normalize_mac(value) else {
        return false;
    };
    let Some(first) = mac
        .get(0..2)
        .and_then(|part| u8::from_str_radix(part, 16).ok())
    else {
        return false;
    };
    first & 0x01 == 0 && mac != "00:00:00:00:00:00"
}

pub fn validate_bssid(value: &str) -> Result<String, String> {
    let normalized = normalize_mac(value)
        .ok_or_else(|| "BSSID must be a colon-separated MAC address".to_string())?;
    if !is_unicast_mac(&normalized) {
        return Err("BSSID must be a unicast non-zero MAC address".to_string());
    }
    Ok(normalized)
}

pub fn validate_client_mac(value: &str) -> Result<String, String> {
    let normalized = normalize_mac(value)
        .ok_or_else(|| "client MAC must be a colon-separated MAC address".to_string())?;
    if !is_unicast_mac(&normalized) {
        return Err("client MAC must be a unicast non-zero MAC address".to_string());
    }
    Ok(normalized)
}

pub fn valid_channel(channel: u32) -> bool {
    (1..=233).contains(&channel)
}

pub fn validate_channel(channel: u32) -> Result<(), String> {
    if valid_channel(channel) {
        Ok(())
    } else {
        Err("channel must be between 1 and 233".to_string())
    }
}

pub fn validate_handshake_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 120 || trimmed.chars().any(char::is_control)
    {
        return Err("handshake name must be 1 to 120 printable characters".to_string());
    }
    Ok(())
}

pub fn validate_deauth(
    bssid: &str,
    client: Option<&str>,
    count: u32,
    broadcast: bool,
) -> Result<(String, Option<String>), String> {
    let bssid = validate_bssid(bssid)?;
    if count == 0 || count > MAX_DEAUTH_COUNT {
        return Err(format!(
            "deauth count must be between 1 and {MAX_DEAUTH_COUNT}"
        ));
    }
    match (broadcast, client) {
        (true, Some(_)) => Err("broadcast deauth must not include a client MAC".to_string()),
        (false, None) => Err("broadcast deauth is blocked by default; choose a client or enable broadcast explicitly".to_string()),
        (false, Some(client)) => Ok((bssid, Some(validate_client_mac(client)?))),
        (true, None) => Ok((bssid, None)),
    }
}

pub fn validate_duration(duration_ms: u64) -> Result<(), String> {
    if !(MIN_CAPTURE_MS..=MAX_CAPTURE_MS).contains(&duration_ms) {
        return Err(format!(
            "duration must be between {MIN_CAPTURE_MS} and {MAX_CAPTURE_MS} milliseconds"
        ));
    }
    Ok(())
}

pub fn validate_capture_prefix(prefix: &str) -> Result<(), String> {
    if !prefix.starts_with('/') || prefix.len() > 240 || prefix.ends_with('/') {
        return Err("capture prefix must be an absolute file prefix".to_string());
    }
    if prefix
        .chars()
        .any(|character| character == '\0' || character.is_control())
    {
        return Err("capture prefix contains control characters".to_string());
    }
    let Some(name) = std::path::Path::new(prefix)
        .file_name()
        .and_then(|value| value.to_str())
    else {
        return Err("capture prefix needs a file name".to_string());
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err("capture prefix file name is invalid".to_string());
    }
    Ok(())
}

pub fn usb_path_from_device_path(path: &str) -> Option<String> {
    let components: Vec<&str> = path
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    let start = components
        .iter()
        .position(|component| component.starts_with("usb") || *component == "usb")?;
    let joined = components[start..].join("/");
    (joined.starts_with("usb") && !joined.contains(' ')).then_some(joined)
}

pub fn parse_default_route_interfaces(table: &str) -> HashSet<String> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let interface = fields.next()?;
            let destination = fields.next()?;
            let _gateway = fields.next()?;
            let flags = u16::from_str_radix(fields.next()?, 16).ok()?;
            (destination == "00000000" && flags & 0x1 != 0).then(|| interface.to_string())
        })
        .collect()
}

pub fn parse_iw_phy_features(output: &str) -> WifiPhyFeatures {
    let mut features = WifiPhyFeatures {
        monitor: false,
        ap: false,
        set_wiphy_netns: false,
        modes: Vec::new(),
    };
    let mut section = "";
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with("interface modes:") {
            section = "modes";
            continue;
        }
        if trimmed.ends_with("commands:") {
            section = "commands";
            continue;
        }
        if trimmed.starts_with("Band ") || trimmed.starts_with("valid interface combinations:") {
            section = "";
        }
        let Some(value) = trimmed.strip_prefix("* ").map(str::trim) else {
            continue;
        };
        match section {
            "modes" => {
                features.modes.push(value.to_string());
                if value == "monitor" {
                    features.monitor = true;
                }
                if value == "AP" {
                    features.ap = true;
                }
            }
            "commands" if value == "set_wiphy_netns" => features.set_wiphy_netns = true,
            _ => {}
        }
    }
    features
}

pub fn parse_rfkill_list(output: &str) -> Vec<RfkillEntry> {
    let mut entries = Vec::new();
    let mut current: Option<RfkillEntry> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(head) = trimmed.split(':').next()
            && let Ok(index) = head.trim().parse::<u32>()
            && trimmed.contains(':')
        {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            let rest = trimmed.split(':').nth(1).unwrap_or("").trim();
            let name = rest.split_whitespace().next().unwrap_or("").to_string();
            current = Some(RfkillEntry {
                index,
                name,
                soft_blocked: false,
                hard_blocked: false,
            });
            continue;
        }
        if let Some(entry) = current.as_mut() {
            if trimmed.starts_with("Soft blocked:") {
                entry.soft_blocked = trimmed.ends_with("yes");
            } else if trimmed.starts_with("Hard blocked:") {
                entry.hard_blocked = trimmed.ends_with("yes");
            }
        }
    }
    if let Some(entry) = current {
        entries.push(entry);
    }
    entries
}

pub fn rfkill_for_phy(entries: &[RfkillEntry], phy: &str) -> Option<RfkillEntry> {
    entries.iter().find(|entry| entry.name == phy).cloned()
}

pub fn parse_reg_country(output: &str) -> Option<String> {
    for line in output.lines().take(64) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("country ") {
            let code = rest.split(':').next().unwrap_or("").trim();
            if code.len() == 2 && code.chars().all(|value| value.is_ascii_uppercase()) {
                return Some(code.to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiAp {
    pub bssid: String,
    pub ssid: String,
    pub frequency: u32,
    pub channel: u32,
    pub signal_dbm: i32,
    pub security: String,
    pub privacy: bool,
    pub cipher: String,
    pub authentication: String,
    pub width: String,
    pub wps: bool,
    pub clients: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiClient {
    pub mac: String,
    pub bssid: String,
    pub signal_dbm: i32,
    pub packets: u32,
    pub probed_ssids: Vec<String>,
}

pub fn frequency_to_channel(frequency: u32) -> u32 {
    if (2412..=2472).contains(&frequency) {
        (frequency - 2407) / 5
    } else if (5000..=5900).contains(&frequency) {
        (frequency - 5000) / 5
    } else if (5955..=7115).contains(&frequency) {
        (frequency - 5950) / 5
    } else {
        0
    }
}

pub fn parse_iw_scan(output: &str) -> Vec<WifiAp> {
    let mut aps: Vec<WifiAp> = Vec::new();
    let mut current: Option<WifiAp> = None;
    let mut rsn_auth: Vec<String> = Vec::new();
    let mut wpa_auth: Vec<String> = Vec::new();
    let mut in_rsn = false;
    let mut in_wpa = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("BSS ") {
            if let Some(mut ap) = current.take() {
                finalize_scan_ap(&mut ap, &rsn_auth, &wpa_auth);
                aps.push(ap);
            }
            let bssid = rest.split('(').next().unwrap_or("").trim();
            current = normalize_mac(bssid).map(|bssid| WifiAp {
                bssid,
                ssid: String::new(),
                frequency: 0,
                channel: 0,
                signal_dbm: 0,
                security: "Open".to_string(),
                privacy: false,
                cipher: String::new(),
                authentication: String::new(),
                width: "20 MHz".to_string(),
                wps: false,
                clients: 0,
            });
            rsn_auth.clear();
            wpa_auth.clear();
            in_rsn = false;
            in_wpa = false;
            continue;
        }
        let Some(ap) = current.as_mut() else {
            continue;
        };
        if let Some(value) = trimmed.strip_prefix("freq:") {
            if let Ok(frequency) = value.trim().parse::<u32>() {
                ap.frequency = frequency;
                ap.channel = frequency_to_channel(frequency);
            }
            in_rsn = false;
            in_wpa = false;
        } else if let Some(value) = trimmed.strip_prefix("signal:") {
            if let Ok(signal) = value.split_whitespace().next().unwrap_or("").parse::<f64>() {
                ap.signal_dbm = signal.round() as i32;
            }
        } else if let Some(value) = trimmed.strip_prefix("capability:") {
            ap.privacy = value.split_whitespace().any(|token| token == "Privacy");
        } else if let Some(value) = trimmed.strip_prefix("SSID:") {
            ap.ssid = value.strip_prefix(' ').unwrap_or(value).to_string();
        } else if let Some(value) = trimmed.strip_prefix("RSN:") {
            in_rsn = true;
            in_wpa = false;
            scan_rsn_line(ap, &mut rsn_auth, value);
        } else if let Some(value) = trimmed.strip_prefix("WPA:") {
            in_wpa = true;
            in_rsn = false;
            scan_wpa_line(ap, &mut wpa_auth, value);
        } else if let Some(value) = trimmed.strip_prefix("WPS:") {
            let _ = value;
            ap.wps = true;
            in_rsn = false;
            in_wpa = false;
        } else if trimmed.starts_with("HT20/HT40")
            || trimmed.starts_with("VHT")
            || trimmed.starts_with("HE")
        {
            if trimmed.contains("80") {
                ap.width = "80 MHz".to_string();
            } else if trimmed.contains("40") {
                ap.width = "40 MHz".to_string();
            }
        } else if in_rsn && trimmed.starts_with('*') {
            scan_rsn_line(ap, &mut rsn_auth, trimmed.trim_start_matches('*').trim());
        } else if in_wpa && trimmed.starts_with('*') {
            scan_wpa_line(ap, &mut wpa_auth, trimmed.trim_start_matches('*').trim());
        } else if !line.starts_with('\t')
            && !line.starts_with(' ')
            && !trimmed.is_empty()
            && !trimmed.starts_with('*')
        {
            in_rsn = false;
            in_wpa = false;
        }
    }
    if let Some(mut ap) = current.take() {
        finalize_scan_ap(&mut ap, &rsn_auth, &wpa_auth);
        aps.push(ap);
    }
    aps.sort_by(|left, right| {
        right
            .signal_dbm
            .cmp(&left.signal_dbm)
            .then_with(|| left.bssid.cmp(&right.bssid))
    });
    aps
}

fn scan_rsn_line(ap: &mut WifiAp, auth: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix("Group cipher:") {
        ap.cipher = rest.trim().to_string();
    } else if let Some(rest) = value.strip_prefix("Pairwise ciphers:") {
        if ap.cipher.is_empty() {
            ap.cipher = rest.trim().to_string();
        }
    } else if let Some(rest) = value.strip_prefix("Authentication suites:") {
        for token in rest.split_whitespace() {
            if token != "*" && !token.is_empty() && !auth.iter().any(|item| item == token) {
                auth.push(token.to_string());
            }
        }
    }
}

fn scan_wpa_line(ap: &mut WifiAp, auth: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix("Group cipher:") {
        if ap.cipher.is_empty() {
            ap.cipher = rest.trim().to_string();
        }
    } else if let Some(rest) = value.strip_prefix("Authentication suites:") {
        for token in rest.split_whitespace() {
            if token != "*" && !token.is_empty() && !auth.iter().any(|item| item == token) {
                auth.push(token.to_string());
            }
        }
    }
}

fn finalize_scan_ap(ap: &mut WifiAp, rsn_auth: &[String], wpa_auth: &[String]) {
    let mut auths = Vec::new();
    auths.extend(rsn_auth.iter().cloned());
    auths.extend(wpa_auth.iter().cloned());
    ap.authentication = auths.join(" ");
    ap.security = classify_security(ap.privacy, rsn_auth, wpa_auth);
    if ap.channel == 0 {
        ap.channel = frequency_to_channel(ap.frequency);
    }
}

pub fn classify_security(privacy: bool, rsn_auth: &[String], wpa_auth: &[String]) -> String {
    if !privacy {
        return "Open".to_string();
    }
    if rsn_auth.iter().any(|value| value == "SAE") {
        return "WPA3".to_string();
    }
    if rsn_auth
        .iter()
        .any(|value| matches!(value.as_str(), "PSK" | "FT/PSK"))
    {
        return "WPA2".to_string();
    }
    if !wpa_auth.is_empty() {
        return "WPA".to_string();
    }
    if !rsn_auth.is_empty() {
        return "WPA2-Enterprise".to_string();
    }
    "WEP".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AirodumpSnapshot {
    pub aps: Vec<WifiAp>,
    pub clients: Vec<WifiClient>,
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '"' {
            if quoted && chars.peek() == Some(&'"') {
                current.push('"');
                chars.next();
            } else {
                quoted = !quoted;
            }
        } else if character == ',' && !quoted {
            fields.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(character);
        }
    }
    fields.push(current.trim().to_string());
    fields
}

pub fn parse_airodump_csv(content: &str) -> AirodumpSnapshot {
    let mut aps: Vec<WifiAp> = Vec::new();
    let mut clients: Vec<WifiClient> = Vec::new();
    let mut section = "";
    for line in content.lines().take(20_000) {
        let trimmed = line.trim();
        if trimmed.starts_with("BSSID, First time seen") {
            section = "ap";
            continue;
        }
        if trimmed.starts_with("Station MAC, First time seen") {
            section = "client";
            continue;
        }
        if trimmed.is_empty()
            || trimmed.starts_with("BSSID,")
            || trimmed.starts_with("Station MAC,")
        {
            continue;
        }
        let fields = split_csv_line(trimmed);
        match section {
            "ap" if fields.len() >= 14 => {
                let Some(bssid) = normalize_mac(&fields[0]) else {
                    continue;
                };
                let channel = fields[3].trim().parse::<u32>().unwrap_or(0);
                let privacy = fields[5].trim() == "WPA"
                    || fields[5].trim() == "WEP"
                    || fields[5].trim() == "WPA2"
                    || fields[5].trim() == "WPA3";
                let cipher = fields[6].trim().to_string();
                let authentication = fields[7].trim().to_string();
                let signal = fields[8].trim().parse::<i32>().unwrap_or(0);
                let ssid = fields[13].clone();
                let security = airodump_security(&fields[5], &fields[7]);
                aps.push(WifiAp {
                    bssid,
                    ssid,
                    frequency: channel_to_frequency(channel),
                    channel,
                    signal_dbm: signal,
                    security,
                    privacy,
                    cipher,
                    authentication,
                    width: "unknown".to_string(),
                    wps: false,
                    clients: 0,
                });
            }
            "client" if fields.len() >= 6 => {
                let Some(mac) = normalize_mac(&fields[0]) else {
                    continue;
                };
                let bssid = normalize_mac(&fields[5]).unwrap_or_default();
                let signal = fields[3].trim().parse::<i32>().unwrap_or(0);
                let packets = fields[4].trim().parse::<u32>().unwrap_or(0);
                let probed = fields
                    .get(6)
                    .map(|value| {
                        value
                            .split_whitespace()
                            .filter(|item| !item.is_empty())
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                clients.push(WifiClient {
                    mac,
                    bssid,
                    signal_dbm: signal,
                    packets,
                    probed_ssids: probed,
                });
            }
            _ => {}
        }
    }
    for client in &clients {
        if let Some(ap) = aps.iter_mut().find(|ap| ap.bssid == client.bssid) {
            ap.clients += 1;
        }
    }
    AirodumpSnapshot { aps, clients }
}

fn airodump_security(privacy: &str, auth: &str) -> String {
    let combined = format!("{privacy} {auth}").to_ascii_uppercase();
    if combined.contains("WPA3") || combined.contains("SAE") {
        "WPA3".to_string()
    } else if combined.contains("WPA2") || combined.contains("PSK") || combined.contains("CCMP") {
        "WPA2".to_string()
    } else if combined.contains("WPA") {
        "WPA".to_string()
    } else if combined.contains("WEP") {
        "WEP".to_string()
    } else {
        "Open".to_string()
    }
}

pub fn channel_to_frequency(channel: u32) -> u32 {
    if (1..=14).contains(&channel) {
        2407 + channel * 5
    } else if (32..=177).contains(&channel) {
        5000 + channel * 5
    } else if channel >= 181 {
        5950 + channel * 5
    } else {
        0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeVerification {
    pub verified: bool,
    pub detail: String,
}

pub fn parse_aircrack_handshake_output(output: &str) -> HandshakeVerification {
    let lower = output.to_ascii_lowercase();
    if lower.contains("no valid wpa handshakes") || lower.contains("0 handshake") {
        return HandshakeVerification {
            verified: false,
            detail: "no WPA handshake found".to_string(),
        };
    }
    for line in lower.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for window in tokens.windows(2) {
            if window[1].starts_with("handshake")
                && let Ok(count) = window[0].parse::<u32>()
                && count > 0
            {
                return HandshakeVerification {
                    verified: true,
                    detail: format!("{count} handshake"),
                };
            }
        }
    }
    HandshakeVerification {
        verified: false,
        detail: "no handshake evidence".to_string(),
    }
}

pub fn detect_hash_type(path: &str, prefix: &[u8]) -> String {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".22000") || lower.ends_with(".hc22000") {
        return "wpa-pmkid".to_string();
    }
    if lower.ends_with(".hccapx") {
        return "wpa-hccapx".to_string();
    }
    if lower.ends_with(".cap")
        || lower.ends_with(".pcap")
        || lower.ends_with(".pcapng")
        || lower.ends_with(".ivs")
    {
        return "wpa-handshake".to_string();
    }
    if prefix.starts_with(b"WPA*")
        || prefix.starts_with(b"WPA*01*")
        || prefix.starts_with(b"WPA*02*")
    {
        return "wpa-pmkid".to_string();
    }
    "unknown".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrackPlan {
    pub tool: String,
    pub args: Vec<String>,
    pub hash_type: String,
    pub outfile: Option<String>,
}

pub fn crack_plan(
    tool: &str,
    handshake_path: &str,
    hash_type: &str,
    bssid: Option<&str>,
    wordlist_path: &str,
    outfile: Option<&str>,
) -> Result<CrackPlan, String> {
    if !std::path::Path::new(handshake_path).is_absolute()
        || !std::path::Path::new(wordlist_path).is_absolute()
    {
        return Err("handshake and wordlist paths must be absolute".to_string());
    }
    match tool {
        "aircrack-ng" => {
            if !matches!(hash_type, "wpa-handshake" | "wpa-hccapx") {
                return Err("aircrack-ng needs a capture or hccapx handshake".to_string());
            }
            let mut args = vec!["-w".to_string(), wordlist_path.to_string()];
            if let Some(bssid) = bssid {
                let bssid = validate_bssid(bssid)?;
                args.push("-b".to_string());
                args.push(bssid);
            }
            args.push(handshake_path.to_string());
            Ok(CrackPlan {
                tool: "aircrack-ng".to_string(),
                args,
                hash_type: hash_type.to_string(),
                outfile: None,
            })
        }
        "hashcat" => {
            let mode = match hash_type {
                "wpa-pmkid" => "22000",
                "wpa-hccapx" => "2500",
                _ => return Err("hashcat needs a PMKID 22000 or hccapx handshake file".to_string()),
            };
            let outfile =
                outfile.ok_or_else(|| "hashcat needs a private outfile path".to_string())?;
            if !std::path::Path::new(outfile).is_absolute() {
                return Err("hashcat outfile must be absolute".to_string());
            }
            Ok(CrackPlan {
                tool: "hashcat".to_string(),
                args: vec![
                    "-m".to_string(),
                    mode.to_string(),
                    "-a".to_string(),
                    "0".to_string(),
                    "--potfile-disable".to_string(),
                    "--quiet".to_string(),
                    "--outfile".to_string(),
                    outfile.to_string(),
                    "--outfile-format".to_string(),
                    "2".to_string(),
                    handshake_path.to_string(),
                    wordlist_path.to_string(),
                ],
                hash_type: hash_type.to_string(),
                outfile: Some(outfile.to_string()),
            })
        }
        _ => Err("crack tool must be aircrack-ng or hashcat".to_string()),
    }
}

pub fn parse_aircrack_key(output: &str) -> Option<String> {
    let start = output.find("KEY FOUND!")?;
    let rest = &output[start..];
    let open = rest.find('[')?;
    let close = rest[open + 1..].find(']')?;
    let key = rest[open + 1..open + 1 + close].trim().to_string();
    (!key.is_empty()).then_some(key)
}

pub fn parse_hashcat_outfile(content: &str) -> Option<String> {
    content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

pub fn normalize_wordlist(bytes: &[u8]) -> Result<(String, usize, String), String> {
    if bytes.len() as u64 > MAX_WORDLIST_BYTES {
        return Err(format!("wordlist exceeds {MAX_WORDLIST_BYTES} bytes"));
    }
    if bytes.contains(&0) {
        return Err("wordlist contains NUL bytes".to_string());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "wordlist must be UTF-8".to_string())?;
    let mut seen = HashSet::new();
    let mut output = String::new();
    let mut lines = 0usize;
    for raw in text.lines() {
        let line = raw.trim().trim_end_matches('\r');
        if line.is_empty()
            || line.chars().count() > MAX_WORDLIST_LINE_CHARS
            || line.chars().any(char::is_control)
        {
            continue;
        }
        if !seen.insert(line.to_string()) {
            continue;
        }
        lines += 1;
        if lines > MAX_WORDLIST_LINES {
            return Err(format!("wordlist exceeds {MAX_WORDLIST_LINES} lines"));
        }
        output.push_str(line);
        output.push('\n');
    }
    if lines == 0 {
        return Err("wordlist has no usable entries".to_string());
    }
    let digest = Sha256::digest(output.as_bytes());
    Ok((output, lines, hex_digest(&digest)))
}

pub fn generate_wordlist(
    seeds: &[String],
    digits: bool,
) -> Result<(String, usize, String), String> {
    let seeds: Vec<String> = seeds
        .iter()
        .map(|seed| seed.trim().to_string())
        .filter(|seed| !seed.is_empty())
        .collect();
    if seeds.is_empty() {
        return Err("at least one seed word is required".to_string());
    }
    if seeds.len() > 64 {
        return Err("at most 64 seed words are supported".to_string());
    }
    if seeds.iter().any(|seed| {
        seed.chars().count() > MAX_WORDLIST_LINE_CHARS || seed.chars().any(char::is_control)
    }) {
        return Err("seed words must be printable and at most 128 characters".to_string());
    }
    let mut seen = HashSet::new();
    let mut output = String::new();
    let mut count = 0usize;
    let mut push = |value: String| -> Result<(), String> {
        if !seen.insert(value.clone()) {
            return Ok(());
        }
        count += 1;
        if count > MAX_GENERATED_WORDS {
            return Err(format!(
                "generated wordlist exceeds {MAX_GENERATED_WORDS} entries"
            ));
        }
        output.push_str(&value);
        output.push('\n');
        Ok(())
    };
    for seed in &seeds {
        let lower = seed.to_ascii_lowercase();
        let upper = seed.to_ascii_uppercase();
        let capitalized = {
            let mut chars = lower.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        };
        push(seed.clone())?;
        push(lower.clone())?;
        push(capitalized)?;
        if upper != lower {
            push(upper)?;
        }
        if digits {
            for suffix in 0..10_000u32 {
                push(format!("{lower}{suffix:04}"))?;
            }
        }
    }
    let digest = Sha256::digest(output.as_bytes());
    Ok((output, count, hex_digest(&digest)))
}

pub fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_digest(&Sha256::digest(bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WpsEvent {
    pub kind: String,
    pub bssid: String,
    pub stage: String,
    pub message: String,
}

pub fn wps_event_line(event: &WpsEvent) -> String {
    let payload =
        serde_json::to_string(event).unwrap_or_else(|_| "{\"kind\":\"error\"}".to_string());
    format!("CRUCIBLE:{payload}")
}

fn redact_wps_message(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if lower.contains("pin")
        || lower.contains("psk")
        || lower.contains("password")
        || lower.contains("key")
    {
        return "secret-bearing WPS line redacted".to_string();
    }
    let clean: String = line
        .chars()
        .filter(|character| !character.is_control())
        .take(200)
        .collect();
    clean
}

pub fn wps_events_from_output(bssid: &str, output: &str) -> (Vec<WpsEvent>, String, String) {
    let mut events = Vec::new();
    let mut status = "inconclusive".to_string();
    let mut detail = "no WPS evidence".to_string();
    let mut emit = |kind: &str, stage: &str, message: &str| {
        events.push(WpsEvent {
            kind: kind.to_string(),
            bssid: bssid.to_string(),
            stage: stage.to_string(),
            message: message.to_string(),
        });
    };
    emit(
        "started",
        "started",
        "WPS exchange started on the isolated interface",
    );
    for raw in output.lines().take(2000) {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("m1") || lower.contains("m2") || lower.contains("wps exchange") {
            emit("stage", "m1-m3", &redact_wps_message(line));
        } else if lower.contains("m3") {
            emit("stage", "m3", &redact_wps_message(line));
        } else if lower.contains("pke")
            || lower.contains("pkr")
            || lower.contains("e-hash")
            || lower.contains("nonce")
        {
            emit("stage", "handshake", &redact_wps_message(line));
        } else if lower.contains("vulnerable")
            || lower.contains("pixie dust succeeded")
            || lower.contains("pixie-dust success")
        {
            status = "vulnerable".to_string();
            detail = "weak nonce generation reported by the exchange".to_string();
            emit("result", "result", &detail);
        } else if lower.contains("not vulnerable")
            || lower.contains("strong nonce")
            || lower.contains("patched")
        {
            status = "not_vulnerable".to_string();
            detail = "no weak nonce evidence".to_string();
            emit("result", "result", &detail);
        } else if lower.contains("locked") || lower.contains("failed") || lower.contains("timeout")
        {
            emit("stage", "error", &redact_wps_message(line));
        }
    }
    emit("finished", "finished", &detail);
    (events, status, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn capability_matrix_hides_unproven_actions() {
        let managed = capability_matrix(true, false, false, false);
        assert!(managed.managed);
        assert!(!managed.monitor && !managed.injection && !managed.ap);
        assert!(action_allowed(WifiAction::Scan, &managed, SafetyMode::Safe));
        assert!(!action_allowed(
            WifiAction::Capture,
            &managed,
            SafetyMode::Safe
        ));
        assert!(!action_allowed(
            WifiAction::Deauth,
            &managed,
            SafetyMode::Destructive
        ));

        let monitor = capability_matrix(true, true, false, false);
        assert!(action_allowed(
            WifiAction::Capture,
            &monitor,
            SafetyMode::Safe
        ));
        assert!(!action_allowed(
            WifiAction::Deauth,
            &monitor,
            SafetyMode::Destructive
        ));
        assert!(!action_allowed(
            WifiAction::Wps,
            &monitor,
            SafetyMode::Destructive
        ));

        let injection = capability_matrix(true, true, true, false);
        assert!(action_allowed(
            WifiAction::Capture,
            &injection,
            SafetyMode::Safe
        ));
        assert!(!action_allowed(
            WifiAction::Deauth,
            &injection,
            SafetyMode::Intrusive
        ));
        assert!(action_allowed(
            WifiAction::Deauth,
            &injection,
            SafetyMode::Destructive
        ));
        assert!(action_allowed(
            WifiAction::Wps,
            &injection,
            SafetyMode::Destructive
        ));
        assert!(!injection.ap);
    }

    #[test]
    fn shared_adapter_mac_change_needs_proven_capabilities() {
        let managed = capability_matrix(true, false, false, false);
        let monitor = capability_matrix(true, true, false, false);
        let injection = capability_matrix(true, true, true, false);
        assert!(shared_mac_change_allowed(false, &managed));
        assert!(!shared_mac_change_allowed(true, &managed));
        assert!(!shared_mac_change_allowed(true, &monitor));
        assert!(shared_mac_change_allowed(true, &injection));
    }

    #[test]
    fn phase_machine_restores_host_and_recovers_any_state() {
        assert_eq!(
            advance_phase(WifiPhase::Host, WifiEvent::Start),
            WifiPhase::Preparing
        );
        assert_eq!(
            advance_phase(WifiPhase::Preparing, WifiEvent::Isolated),
            WifiPhase::Isolated
        );
        assert_eq!(
            advance_phase(WifiPhase::Isolated, WifiEvent::Monitor),
            WifiPhase::Monitor
        );
        assert_eq!(
            advance_phase(WifiPhase::Monitor, WifiEvent::Run),
            WifiPhase::Running
        );
        assert_eq!(
            advance_phase(WifiPhase::Running, WifiEvent::Stop),
            WifiPhase::Stopping
        );
        assert_eq!(
            advance_phase(WifiPhase::Stopping, WifiEvent::Stopped),
            WifiPhase::Restoring
        );
        assert_eq!(
            advance_phase(WifiPhase::Restoring, WifiEvent::Restored),
            WifiPhase::Host
        );
        for phase in [
            WifiPhase::Host,
            WifiPhase::Preparing,
            WifiPhase::Isolated,
            WifiPhase::Monitor,
            WifiPhase::Running,
            WifiPhase::Stopping,
            WifiPhase::Restoring,
            WifiPhase::Recovering,
        ] {
            assert_eq!(
                advance_phase(phase, WifiEvent::Recover),
                WifiPhase::Recovering
            );
        }
        assert_eq!(
            advance_phase(WifiPhase::Host, WifiEvent::Run),
            WifiPhase::Host
        );
        assert_eq!(
            advance_phase(WifiPhase::Recovering, WifiEvent::Restored),
            WifiPhase::Recovering
        );
    }

    #[test]
    fn bssid_and_client_mac_validation_rejects_broadcast_and_multicast() {
        assert_eq!(
            validate_bssid("AA:BB:CC:DD:EE:01").expect("bssid"),
            "aa:bb:cc:dd:ee:01"
        );
        assert!(validate_bssid("ff:ff:ff:ff:ff:ff").is_err());
        assert!(validate_bssid("01:00:5e:00:00:01").is_err());
        assert!(validate_bssid("00:00:00:00:00:00").is_err());
        assert!(validate_bssid("not-a-mac").is_err());
        assert_eq!(
            validate_client_mac("02:00:00:00:00:09").expect("client"),
            "02:00:00:00:00:09"
        );
        assert!(validate_client_mac("03:00:00:00:00:09").is_err());
    }

    #[test]
    fn deauth_requires_explicit_target_and_bounded_count() {
        let (bssid, client) =
            validate_deauth("02:00:00:00:00:01", Some("02:00:00:00:00:02"), 3, false)
                .expect("deauth");
        assert_eq!(bssid, "02:00:00:00:00:01");
        assert_eq!(client.as_deref(), Some("02:00:00:00:00:02"));
        assert!(validate_deauth("02:00:00:00:00:01", None, 3, false).is_err());
        let (_, broadcast_client) =
            validate_deauth("02:00:00:00:00:01", None, 3, true).expect("broadcast");
        assert!(broadcast_client.is_none());
        assert!(validate_deauth("02:00:00:00:00:01", Some("02:00:00:00:00:02"), 3, true).is_err());
        assert!(validate_deauth("02:00:00:00:00:01", Some("02:00:00:00:00:02"), 0, false).is_err());
        assert!(
            validate_deauth("02:00:00:00:00:01", Some("02:00:00:00:00:02"), 33, false).is_err()
        );
        assert!(validate_deauth("ff:ff:ff:ff:ff:ff", Some("02:00:00:00:00:02"), 3, false).is_err());
    }

    #[test]
    fn duration_prefix_and_channel_bounds_are_enforced() {
        assert!(validate_duration(1_000).is_ok());
        assert!(validate_duration(120_000).is_ok());
        assert!(validate_duration(999).is_err());
        assert!(validate_duration(120_001).is_err());
        assert!(valid_channel(1));
        assert!(valid_channel(233));
        assert!(!valid_channel(0));
        assert!(!valid_channel(234));
        assert!(validate_capture_prefix("/tmp/private dir/hs-1").is_ok());
        assert!(validate_capture_prefix("relative/prefix").is_err());
        assert!(validate_capture_prefix("/tmp/bad\nprefix").is_err());
        assert!(validate_capture_prefix("/tmp/ending/").is_err());
    }

    #[test]
    fn parse_phy_features_and_rfkill_target_only() {
        let phy = "\
Wiphy phy0
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * monitor
\tBand 1:
\tSupported commands:
\t\t * set_wiphy_netns
\t\t * set_channel
";
        let features = parse_iw_phy_features(phy);
        assert!(features.monitor);
        assert!(features.ap);
        assert!(features.set_wiphy_netns);
        assert!(features.modes.contains(&"monitor".to_string()));

        let rfkill = "\
0: hci0: Bluetooth
\tSoft blocked: no
\tHard blocked: no
1: phy1: Wireless LAN
\tSoft blocked: no
\tHard blocked: no
2: phy0: Wireless LAN
\tSoft blocked: yes
\tHard blocked: no
";
        let entries = parse_rfkill_list(rfkill);
        assert_eq!(entries.len(), 3);
        let target = rfkill_for_phy(&entries, "phy0").expect("target");
        assert_eq!(target.index, 2);
        assert!(target.soft_blocked);
        assert!(!target.hard_blocked);
        assert_eq!(
            parse_reg_country("global\ncountry PT: DFS-ETSI\n").as_deref(),
            Some("PT")
        );
    }

    #[test]
    fn parses_iw_scan_fixture_into_aps() {
        let output = "\
BSS 02:00:00:00:00:01(on wlan0) -- associated
\tfreq: 2437
\tsignal: -42.50 dBm
\tcapability: ESS Privacy ShortSlotTime (0x0411)
\tSSID: Lab WPA2
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK
\tWPS:\t * Version: 1.0
BSS 02:00:00:00:00:02(on wlan0)
\tfreq: 5180
\tsignal: -70.00 dBm
\tcapability: ESS Privacy (0x0411)
\tSSID: Lab WPA3
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: SAE
BSS 02:00:00:00:00:03(on wlan0)
\tfreq: 2412
\tsignal: -88.00 dBm
\tcapability: ESS (0x0401)
\tSSID: Open Guest
";
        let aps = parse_iw_scan(output);
        assert_eq!(aps.len(), 3);
        assert_eq!(aps[0].bssid, "02:00:00:00:00:01");
        assert_eq!(aps[0].ssid, "Lab WPA2");
        assert_eq!(aps[0].channel, 6);
        assert_eq!(aps[0].signal_dbm, -43);
        assert_eq!(aps[0].security, "WPA2");
        assert!(aps[0].wps);
        assert_eq!(aps[1].channel, 36);
        assert_eq!(aps[1].security, "WPA3");
        assert_eq!(aps[2].security, "Open");
        assert!(!aps[2].privacy);
    }

    #[test]
    fn parses_airodump_csv_with_clients_and_quoted_ssid() {
        let csv = "\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key

AA:BB:CC:DD:EE:01, 2026-12-15 10:00:00, 2026-12-15 10:00:10,  6,  270, WPA2, CCMP, PSK, -40,       10,        0,   0.  0.  0.  0,   8, \"Lab, WPA2\", 

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs

02:00:00:00:00:09, 2026-12-15 10:00:05, 2026-12-15 10:00:10, -45,        5, AA:BB:CC:DD:EE:01, Lab
";
        let snapshot = parse_airodump_csv(csv);
        assert_eq!(snapshot.aps.len(), 1);
        assert_eq!(snapshot.aps[0].bssid, "aa:bb:cc:dd:ee:01");
        assert_eq!(snapshot.aps[0].ssid, "Lab, WPA2");
        assert_eq!(snapshot.aps[0].channel, 6);
        assert_eq!(snapshot.aps[0].security, "WPA2");
        assert_eq!(snapshot.aps[0].clients, 1);
        assert_eq!(snapshot.clients.len(), 1);
        assert_eq!(snapshot.clients[0].mac, "02:00:00:00:00:09");
        assert_eq!(snapshot.clients[0].probed_ssids, vec!["Lab".to_string()]);
    }

    #[test]
    fn verifies_handshake_output_without_false_positive() {
        let verified = parse_aircrack_handshake_output("Opening lab.cap\n1 handshake\n");
        assert!(verified.verified);
        assert_eq!(verified.detail, "1 handshake");
        let missing = parse_aircrack_handshake_output("Opening lab.cap\n0 handshakes\n");
        assert!(!missing.verified);
        let none = parse_aircrack_handshake_output("No valid WPA handshakes found\n");
        assert!(!none.verified);
        assert!(!parse_aircrack_handshake_output("random output").verified);
    }

    #[test]
    fn hash_type_detection_and_crack_plans_are_strict() {
        assert_eq!(detect_hash_type("/tmp/a.cap", b""), "wpa-handshake");
        assert_eq!(detect_hash_type("/tmp/a.hc22000", b""), "wpa-pmkid");
        assert_eq!(detect_hash_type("/tmp/a.hccapx", b""), "wpa-hccapx");
        assert_eq!(detect_hash_type("/tmp/a.txt", b"WPA*02*abc"), "wpa-pmkid");
        let aircrack = crack_plan(
            "aircrack-ng",
            "/tmp/lab cap.cap",
            "wpa-handshake",
            Some("02:00:00:00:00:01"),
            "/tmp/words list.txt",
            None,
        )
        .expect("aircrack plan");
        assert_eq!(
            aircrack.args,
            vec![
                "-w",
                "/tmp/words list.txt",
                "-b",
                "02:00:00:00:00:01",
                "/tmp/lab cap.cap"
            ]
        );
        let hashcat = crack_plan(
            "hashcat",
            "/tmp/hash.22000",
            "wpa-pmkid",
            None,
            "/tmp/words.txt",
            Some("/tmp/out.txt"),
        )
        .expect("hashcat plan");
        assert_eq!(hashcat.args[0..2], ["-m".to_string(), "22000".to_string()]);
        assert_eq!(
            hashcat.args.last().map(String::as_str),
            Some("/tmp/words.txt")
        );
        assert!(
            crack_plan(
                "hashcat",
                "/tmp/a.cap",
                "wpa-handshake",
                None,
                "/tmp/w",
                Some("/tmp/o")
            )
            .is_err()
        );
        assert!(
            crack_plan(
                "aircrack-ng",
                "relative.cap",
                "wpa-handshake",
                None,
                "/tmp/w",
                None
            )
            .is_err()
        );
        assert!(crack_plan("john", "/tmp/a", "wpa-handshake", None, "/tmp/w", None).is_err());
        assert_eq!(
            parse_aircrack_key("KEY FOUND! [ correcthorse ]\n").as_deref(),
            Some("correcthorse")
        );
        assert_eq!(
            parse_hashcat_outfile("correcthorse\n"),
            Some("correcthorse".to_string())
        );
    }

    #[test]
    fn wordlist_normalization_dedupes_and_generation_is_bounded() {
        let input = b"alpha\r\n beta \n\n alpha\n bad\tline \n gamma \n";
        let (normalized, count, hash) = normalize_wordlist(input).expect("normalize");
        assert_eq!(normalized, "alpha\nbeta\ngamma\n");
        assert_eq!(count, 3);
        assert_eq!(hash.len(), 64);
        assert!(normalize_wordlist(b"\0bad").is_err());
        assert!(normalize_wordlist(b"\n\n").is_err());
        assert!(normalize_wordlist(&vec![b'a'; (MAX_WORDLIST_BYTES + 1) as usize]).is_err());

        let (generated, count, _) =
            generate_wordlist(&["Lab".to_string()], false).expect("generate");
        assert_eq!(count, 3);
        assert!(generated.lines().any(|line| line == "lab"));
        assert!(generated.lines().any(|line| line == "LAB"));
        let (with_digits, count, _) =
            generate_wordlist(&["Lab".to_string()], true).expect("digits");
        assert_eq!(count, 10_003);
        assert!(with_digits.lines().any(|line| line == "lab0000"));
        assert!(with_digits.lines().any(|line| line == "lab9999"));
        assert!(generate_wordlist(&[], false).is_err());
    }

    #[test]
    fn wps_events_redact_secrets_and_report_outcome() {
        let output = "\
[+] WPS M1/M2 received
[+] M3 received, E-Hash1 captured
[+] WPS pin 12345670 found
[+] Pixie Dust succeeded: vulnerable
";
        let (events, status, detail) = wps_events_from_output("02:00:00:00:00:01", output);
        assert_eq!(status, "vulnerable");
        assert!(detail.contains("weak nonce"));
        let rendered: Vec<String> = events.iter().map(wps_event_line).collect();
        assert!(rendered.iter().all(|line| line.starts_with("CRUCIBLE:{")));
        assert!(!rendered.join("\n").contains("12345670"));
        let parsed: serde_json::Value =
            serde_json::from_str(rendered[0].trim_start_matches("CRUCIBLE:")).expect("event json");
        assert_eq!(
            parsed.get("kind").and_then(|value| value.as_str()),
            Some("started")
        );
        let (_, status, _) = wps_events_from_output("02:00:00:00:00:01", "WPS locked\n");
        assert_eq!(status, "inconclusive");
    }

    #[test]
    fn adapter_identity_rejects_bad_paths_and_phy() {
        let good = AdapterIdentity {
            mac: "00:C0:CA:B7:62:5F".to_string(),
            phy: "phy0".to_string(),
            usb_path: "usb2/2-1/2-1:1.0".to_string(),
        };
        assert!(good.validate().is_ok());
        assert_eq!(
            good.fingerprint(),
            "00:C0:CA:B7:62:5F@phy0@usb2/2-1/2-1:1.0"
        );
        let mut bad = good.clone();
        bad.phy = "../phy0".to_string();
        assert!(bad.validate().is_err());
        let mut bad = good.clone();
        bad.usb_path = "bad path".to_string();
        assert!(bad.validate().is_err());
        let mut shared_internal = good;
        shared_internal.usb_path = "pci0000:00/0000:02:00.0".to_string();
        assert!(shared_internal.validate().is_ok());
        assert_eq!(frequency_to_channel(2437), 6);
        assert_eq!(frequency_to_channel(5180), 36);
        assert_eq!(frequency_to_channel(5955), 1);
        assert_eq!(
            parse_default_route_interfaces(
                "Iface\tDestination\tGateway\tFlags\nwlo1\t00000000\t0101A8C0\t0003\n"
            )
            .len(),
            1
        );
        assert_eq!(Ipv4Addr::LOCALHOST.to_string(), "127.0.0.1");
    }
}

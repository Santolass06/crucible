use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const FAST_PAIR_SERVICE_UUID: &str = "0000fe2c-0000-1000-8000-00805f9b34fb";

pub fn uuid16(value: u16) -> String {
    format!("0000{value:04x}-0000-1000-8000-00805f9b34fb")
}

pub fn normalize_uuid(value: &str) -> String {
    let lower = value.trim().to_ascii_lowercase();
    if lower.len() == 4 && lower.chars().all(|c| c.is_ascii_hexdigit()) {
        return uuid16(u16::from_str_radix(&lower, 16).unwrap_or(0));
    }
    lower
}

pub fn is_fast_pair_uuid(value: &str) -> bool {
    normalize_uuid(value) == FAST_PAIR_SERVICE_UUID
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdData {
    pub flags: Option<u8>,
    pub local_name: Option<String>,
    pub tx_power: Option<i8>,
    pub service_uuids: BTreeSet<String>,
    pub service_data: BTreeMap<String, Vec<u8>>,
    pub manufacturer_data: BTreeMap<u16, Vec<u8>>,
}

fn uuid_from_le(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        2 => Some(uuid16(u16::from_le_bytes([bytes[0], bytes[1]]))),
        4 => Some(format!(
            "{:08x}-0000-1000-8000-00805f9b34fb",
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        )),
        16 => {
            let mut reversed = [0_u8; 16];
            for (index, byte) in bytes.iter().rev().enumerate() {
                reversed[index] = *byte;
            }
            let hex: String = reversed.iter().map(|byte| format!("{byte:02x}")).collect();
            Some(format!(
                "{}-{}-{}-{}-{}",
                &hex[0..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..32]
            ))
        }
        _ => None,
    }
}

pub fn parse_ad_structures(raw: &[u8]) -> Result<AdData, String> {
    if raw.len() > 2048 {
        return Err("advertisement data is too large".to_string());
    }
    let mut out = AdData::default();
    let mut index = 0;
    while index < raw.len() {
        let length = raw[index] as usize;
        index += 1;
        if length == 0 {
            if raw[index..].iter().any(|byte| *byte != 0) {
                return Err("non-zero padding after the last AD structure".to_string());
            }
            break;
        }
        if index + length > raw.len() {
            return Err("truncated AD structure".to_string());
        }
        let kind = raw[index];
        let data = &raw[index + 1..index + length];
        index += length;
        match kind {
            0x01 => {
                if data.len() != 1 {
                    return Err("flags AD structure must contain one byte".to_string());
                }
                out.flags = Some(data[0]);
            }
            0x02 | 0x03 => {
                if !data.len().is_multiple_of(2) {
                    return Err("16-bit UUID list has an odd length".to_string());
                }
                for chunk in data.chunks(2) {
                    if let Some(uuid) = uuid_from_le(chunk) {
                        out.service_uuids.insert(uuid);
                    }
                }
            }
            0x06 | 0x07 => {
                if !data.len().is_multiple_of(16) {
                    return Err("128-bit UUID list length is not a multiple of 16".to_string());
                }
                for chunk in data.chunks(16) {
                    if let Some(uuid) = uuid_from_le(chunk) {
                        out.service_uuids.insert(uuid);
                    }
                }
            }
            0x08 | 0x09 => {
                if data.len() > 64 {
                    return Err("local name is too long".to_string());
                }
                let text = String::from_utf8_lossy(data).trim().to_string();
                if !text.is_empty() && text.chars().all(|c| !c.is_control()) {
                    out.local_name = Some(text);
                }
            }
            0x0a => {
                if data.len() != 1 {
                    return Err("TX power AD structure must contain one byte".to_string());
                }
                out.tx_power = Some(data[0] as i8);
            }
            0x16 | 0x20 | 0x21 => {
                let uuid_bytes = match kind {
                    0x16 => 2,
                    0x20 => 4,
                    _ => 16,
                };
                if data.len() < uuid_bytes {
                    return Err("service data UUID is truncated".to_string());
                }
                if let Some(uuid) = uuid_from_le(&data[..uuid_bytes]) {
                    let value = data[uuid_bytes..].to_vec();
                    if value.len() > 512 {
                        return Err("service data is too large".to_string());
                    }
                    out.service_data.insert(uuid, value);
                }
            }
            0xff => {
                if data.len() < 2 {
                    return Err("manufacturer data header is truncated".to_string());
                }
                let company = u16::from_le_bytes([data[0], data[1]]);
                let value = data[2..].to_vec();
                if value.len() > 512 {
                    return Err("manufacturer data is too large".to_string());
                }
                out.manufacturer_data.insert(company, value);
            }
            _ => {}
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountFilter {
    pub hide_ui: bool,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryData {
    pub raw_hex: String,
    pub left_percent: u8,
    pub left_charging: bool,
    pub right_percent: u8,
    pub right_charging: bool,
    pub case_percent: u8,
    pub case_charging: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastPairField {
    pub field_type: u8,
    pub data_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedFastPair {
    pub version_flags: u8,
    pub account_filter: Option<AccountFilter>,
    pub salt: Option<Vec<u8>>,
    pub battery: Option<BatteryData>,
    pub model_id: Option<u32>,
    pub capability_map: Option<u8>,
    pub coordinated_set_hex: Option<String>,
    pub unknown_fields: Vec<FastPairField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum FastPairPayload {
    Discoverable { model_id: u32 },
    Versioned(VersionedFastPair),
    Malformed { reason: String, raw_hex: String },
}

impl FastPairPayload {
    pub fn model_id(&self) -> Option<u32> {
        match self {
            FastPairPayload::Discoverable { model_id } => Some(*model_id),
            FastPairPayload::Versioned(data) => data.model_id,
            FastPairPayload::Malformed { .. } => None,
        }
    }

    pub fn pairing_mode_advertised(&self) -> bool {
        matches!(self, FastPairPayload::Discoverable { .. })
    }

    pub fn has_account_filter(&self) -> bool {
        matches!(
            self,
            FastPairPayload::Versioned(VersionedFastPair {
                account_filter: Some(_),
                ..
            })
        )
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if !cleaned.len().is_multiple_of(2) || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("hex value must have an even number of hex digits".to_string());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().chunks(2) {
        let text = std::str::from_utf8(pair).map_err(|_| "hex value is not ASCII".to_string())?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| "hex value is invalid".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

fn battery_from(data: &[u8]) -> Result<BatteryData, String> {
    if data.len() != 3 {
        return Err("battery field must be three bytes".to_string());
    }
    Ok(BatteryData {
        raw_hex: hex_encode(data),
        left_percent: data[0] & 0x7f,
        left_charging: data[0] & 0x80 != 0,
        right_percent: data[1] & 0x7f,
        right_charging: data[1] & 0x80 != 0,
        case_percent: data[2] & 0x7f,
        case_charging: data[2] & 0x80 != 0,
    })
}

pub fn parse_fast_pair(data: &[u8]) -> FastPairPayload {
    let raw_hex = hex_encode(data);
    if data.len() < 3 {
        return FastPairPayload::Malformed {
            reason: "Fast Pair service data is shorter than a model ID".to_string(),
            raw_hex,
        };
    }
    if data.len() == 3 {
        return FastPairPayload::Discoverable {
            model_id: (u32::from(data[0]) << 16) | (u32::from(data[1]) << 8) | u32::from(data[2]),
        };
    }
    let mut versioned = VersionedFastPair {
        version_flags: data[0],
        account_filter: None,
        salt: None,
        battery: None,
        model_id: None,
        capability_map: None,
        coordinated_set_hex: None,
        unknown_fields: Vec::new(),
    };
    let mut index = 1;
    while index < data.len() {
        let descriptor = data[index];
        index += 1;
        let length = usize::from(descriptor >> 4);
        let field_type = descriptor & 0x0f;
        if index + length > data.len() {
            return FastPairPayload::Malformed {
                reason: "Fast Pair TLV is truncated".to_string(),
                raw_hex,
            };
        }
        let value = &data[index..index + length];
        index += length;
        match field_type {
            0x0 | 0x2 => {
                if value.is_empty() {
                    return FastPairPayload::Malformed {
                        reason: "Fast Pair account filter is empty".to_string(),
                        raw_hex,
                    };
                }
                versioned.account_filter = Some(AccountFilter {
                    hide_ui: field_type == 0x2,
                    bytes: value.to_vec(),
                });
            }
            0x1 => {
                if value.len() != 2 {
                    return FastPairPayload::Malformed {
                        reason: "Fast Pair salt must be two bytes".to_string(),
                        raw_hex,
                    };
                }
                versioned.salt = Some(value.to_vec());
            }
            0x3 => match battery_from(value) {
                Ok(battery) => versioned.battery = Some(battery),
                Err(reason) => return FastPairPayload::Malformed { reason, raw_hex },
            },
            0x7 => {
                if value.len() != 3 {
                    return FastPairPayload::Malformed {
                        reason: "Fast Pair model ID field must be three bytes".to_string(),
                        raw_hex,
                    };
                }
                versioned.model_id = Some(
                    (u32::from(value[0]) << 16) | (u32::from(value[1]) << 8) | u32::from(value[2]),
                );
            }
            0x8 => {
                if value.len() != 1 {
                    return FastPairPayload::Malformed {
                        reason: "Fast Pair capability map must be one byte".to_string(),
                        raw_hex,
                    };
                }
                versioned.capability_map = Some(value[0]);
            }
            0xb => {
                if value.len() != 6 {
                    return FastPairPayload::Malformed {
                        reason: "Fast Pair coordinated set info must be six bytes".to_string(),
                        raw_hex,
                    };
                }
                versioned.coordinated_set_hex = Some(hex_encode(value));
            }
            _ => versioned.unknown_fields.push(FastPairField {
                field_type,
                data_hex: hex_encode(value),
            }),
        }
    }
    FastPairPayload::Versioned(versioned)
}

pub fn extract_fast_pair(service_data: &BTreeMap<String, Vec<u8>>) -> Option<FastPairPayload> {
    service_data
        .iter()
        .find(|(uuid, _)| is_fast_pair_uuid(uuid))
        .map(|(_, data)| parse_fast_pair(data))
}

pub fn parse_account_key_hex(text: &str) -> Result<[u8; 16], String> {
    let bytes = hex_decode(text)?;
    if bytes.len() != 16 {
        return Err("account key must be exactly 16 bytes (32 hex digits)".to_string());
    }
    let mut key = [0_u8; 16];
    key.copy_from_slice(&bytes);
    Ok(key)
}

pub fn parse_salt_hex(text: &str) -> Result<[u8; 2], String> {
    let bytes = hex_decode(text)?;
    if bytes.len() != 2 {
        return Err("salt must be exactly 2 bytes (4 hex digits)".to_string());
    }
    Ok([bytes[0], bytes[1]])
}

pub fn bloom_filter(keys: &[[u8; 16]], salt: [u8; 2]) -> Vec<u8> {
    if keys.is_empty() {
        return Vec::new();
    }
    let size = ((1.2 * keys.len() as f32) as usize) + 3;
    let bit_count = size * 8;
    let mut filter = vec![0_u8; size];
    for key in keys {
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update(salt);
        let hash = hasher.finalize();
        for chunk in hash.chunks(4) {
            let value = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let index = (value as usize) % bit_count;
            filter[index / 8] |= 1 << (index % 8);
        }
    }
    filter
}

pub fn bloom_may_contain(filter: &[u8], key: &[u8; 16], salt: [u8; 2]) -> Result<bool, String> {
    if filter.is_empty() || filter.len() > 64 {
        return Err("account key filter size must be 1 to 64 bytes".to_string());
    }
    let bit_count = filter.len() * 8;
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(salt);
    let hash = hasher.finalize();
    for chunk in hash.chunks(4) {
        let value = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let index = (value as usize) % bit_count;
        if filter[index / 8] & (1 << (index % 8)) == 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ad_parser_decodes_fast_pair_model_id_with_high_bit_and_truncated_is_error() {
        let mut raw = vec![0x02, 0x01, 0x06, 0x05, 0x09, b'B', b'u', b'd', b's'];
        raw.extend_from_slice(&[0x06, 0x16, 0x2c, 0xfe, 0xf0, 0x00, 0x00]);
        let parsed = parse_ad_structures(&raw).expect("parse AD");
        assert_eq!(parsed.local_name.as_deref(), Some("Buds"));
        let fingerprint = parsed
            .service_data
            .get(FAST_PAIR_SERVICE_UUID)
            .expect("service data");
        assert_eq!(fingerprint, &vec![0xf0, 0x00, 0x00]);
        let fast_pair = extract_fast_pair(&parsed.service_data).expect("fast pair");
        assert_eq!(
            fast_pair,
            FastPairPayload::Discoverable { model_id: 0xf00000 }
        );
        assert!(
            serde_json::to_string(&fast_pair)
                .expect("json")
                .contains("\"modelId\":15728640")
        );
        assert!(fast_pair.pairing_mode_advertised());

        let truncated = [0x07, 0x16, 0x2c, 0xfe, 0x01];
        assert!(parse_ad_structures(&truncated).is_err());
        let odd_uuid = [0x04, 0x02, 0x01, 0x02, 0x03];
        assert!(parse_ad_structures(&odd_uuid).is_err());
    }

    #[test]
    fn ad_parser_decodes_uuid_lists_manufacturer_data_and_tx_power() {
        let mut raw = vec![0x03, 0x03, 0x0f, 0x18, 0x02, 0x0a, 0xf4];
        raw.extend_from_slice(&[0x06, 0xff, 0x4c, 0x00, 0x01, 0x02, 0x03]);
        raw.extend_from_slice(&[0x11, 0x07]);
        for byte in [
            0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0x2c, 0xfe,
            0x00, 0x00,
        ] {
            raw.push(byte);
        }
        let parsed = parse_ad_structures(&raw).expect("parse AD");
        assert!(
            parsed
                .service_uuids
                .contains("0000180f-0000-1000-8000-00805f9b34fb")
        );
        assert!(parsed.service_uuids.contains(FAST_PAIR_SERVICE_UUID));
        assert_eq!(parsed.tx_power, Some(-12));
        assert_eq!(
            parsed.manufacturer_data.get(&0x004c),
            Some(&vec![0x01, 0x02, 0x03])
        );
    }

    #[test]
    fn fast_pair_account_data_parses_filter_salt_battery_and_unknown_fields() {
        let payload = [
            0x00, 0x40, 0x02, 0x0c, 0x80, 0x2a, 0x21, 0xc7, 0xc8, 0x33, 0x40, 0x40, 0x40, 0x55,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        ];
        let parsed = parse_fast_pair(&payload);
        let json = serde_json::to_string(&parsed).expect("json");
        assert!(json.contains("\"kind\":\"versioned\""));
        assert!(json.contains("\"versionFlags\""));
        let FastPairPayload::Versioned(ref data) = parsed else {
            panic!("expected versioned data");
        };
        assert_eq!(data.version_flags, 0);
        let filter = data.account_filter.clone().expect("filter");
        assert!(!filter.hide_ui);
        assert_eq!(filter.bytes, vec![0x02, 0x0c, 0x80, 0x2a]);
        assert_eq!(data.salt, Some(vec![0xc7, 0xc8]));
        let battery = data.battery.clone().expect("battery");
        assert_eq!(battery.left_percent, 64);
        assert!(!battery.left_charging);
        assert_eq!(
            data.unknown_fields,
            vec![FastPairField {
                field_type: 5,
                data_hex: "aabbccddee".to_string()
            }]
        );
        assert!(!parsed.pairing_mode_advertised());
        assert!(parsed.has_account_filter());

        let truncated = parse_fast_pair(&[0x00, 0x40, 0x02, 0x0c]);
        assert!(matches!(truncated, FastPairPayload::Malformed { .. }));
        let short = parse_fast_pair(&[0x01, 0x02]);
        assert!(matches!(short, FastPairPayload::Malformed { .. }));
        let bad_battery = parse_fast_pair(&[0x00, 0x32, 0x40, 0x40]);
        assert!(matches!(bad_battery, FastPairPayload::Malformed { .. }));
    }

    #[test]
    fn fast_pair_le_audio_sharing_payload_parses_model_id_and_capability_map() {
        let payload = [0x00, 0x37, 0x1d, 0x41, 0xcd, 0x18, 0x03];
        let parsed = parse_fast_pair(&payload);
        let FastPairPayload::Versioned(data) = parsed else {
            panic!("expected versioned");
        };
        assert_eq!(data.model_id, Some(1917389));
        assert_eq!(data.capability_map, Some(0x03));
    }

    #[test]
    fn bloom_filter_matches_google_cryptographic_test_vectors() {
        let salt = [0xc7, 0xc8];
        let first: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let second: [u8; 16] = [
            0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66, 0x77, 0x77,
            0x88, 0x88,
        ];
        assert_eq!(bloom_filter(&[first], salt), vec![0x02, 0x0c, 0x80, 0x2a]);
        assert_eq!(
            bloom_filter(&[first, second], salt),
            vec![0x84, 0x4a, 0x62, 0x20, 0x8b]
        );
        let combined = bloom_filter(&[first, second], salt);
        assert!(bloom_may_contain(&combined, &first, salt).expect("first"));
        assert!(bloom_may_contain(&combined, &second, salt).expect("second"));
        let absent: [u8; 16] = [0x42; 16];
        assert!(!bloom_may_contain(&combined, &absent, salt).expect("absent"));
        assert!(bloom_may_contain(&[0xff; 4], &first, salt).expect("all bits set"));
        assert!(bloom_may_contain(&[], &first, salt).is_err());
    }

    #[test]
    fn account_key_and_salt_hex_parsing_is_strict() {
        let key = parse_account_key_hex("11223344556677889900AABBCCDDEEFF").expect("key");
        assert_eq!(key[0], 0x11);
        assert_eq!(key[15], 0xff);
        assert!(parse_account_key_hex("1122").is_err());
        assert!(parse_account_key_hex("zzzz").is_err());
        assert_eq!(parse_salt_hex("c7c8").expect("salt"), [0xc7, 0xc8]);
        assert!(parse_salt_hex("c7").is_err());
    }
}

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ble::adv::{FastPairPayload, extract_fast_pair, hex_encode, normalize_uuid};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedAdvertisement {
    pub address: String,
    pub address_type: String,
    pub name: Option<String>,
    pub rssi: Option<i16>,
    pub tx_power: Option<i16>,
    pub connectable: Option<bool>,
    pub scannable: Option<bool>,
    pub uuids: Vec<String>,
    pub service_data: BTreeMap<String, Vec<u8>>,
    pub manufacturer_data: BTreeMap<u16, Vec<u8>>,
    pub raw: Vec<u8>,
    pub ts: i64,
}

impl ObservedAdvertisement {
    pub fn sanitize(&mut self) {
        self.address = self.address.trim().to_ascii_uppercase();
        self.address_type = match self.address_type.as_str() {
            "public" => "public",
            "random" => "random",
            "identity" => "identity",
            "br_edr" => "br_edr",
            _ => "unknown",
        }
        .to_string();
        self.name = self.name.take().and_then(|name| {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.chars().count() > 64 {
                None
            } else {
                let cleaned: String = trimmed
                    .chars()
                    .filter(|character| !character.is_control())
                    .collect();
                let cleaned = cleaned.trim().to_string();
                if cleaned.is_empty() {
                    None
                } else {
                    Some(cleaned)
                }
            }
        });
        self.uuids = self
            .uuids
            .iter()
            .map(|uuid| normalize_uuid(uuid))
            .filter(|uuid| !uuid.is_empty())
            .take(64)
            .collect();
        self.uuids.sort();
        self.uuids.dedup();
        self.service_data = self
            .service_data
            .iter()
            .map(|(uuid, value)| {
                (
                    normalize_uuid(uuid),
                    value.iter().take(512).copied().collect(),
                )
            })
            .collect();
        self.manufacturer_data = self
            .manufacturer_data
            .iter()
            .take(32)
            .map(|(company, value)| (*company, value.iter().take(512).copied().collect()))
            .collect();
        self.raw.truncate(2048);
    }

    pub fn fast_pair(&self) -> Option<FastPairPayload> {
        extract_fast_pair(&self.service_data)
    }

    pub fn model_id(&self) -> Option<u32> {
        self.fast_pair().and_then(|payload| payload.model_id())
    }

    pub fn advertised_pairing_mode(&self) -> bool {
        self.fast_pair()
            .map(|payload| payload.pairing_mode_advertised())
            .unwrap_or(false)
    }

    pub fn fast_pair_json(&self) -> Option<String> {
        self.fast_pair()
            .and_then(|payload| serde_json::to_string(&payload).ok())
    }

    pub fn service_data_json(&self) -> String {
        let map: BTreeMap<String, String> = self
            .service_data
            .iter()
            .map(|(uuid, value)| (uuid.clone(), hex_encode(value)))
            .collect();
        serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn manufacturer_data_json(&self) -> String {
        let map: BTreeMap<String, String> = self
            .manufacturer_data
            .iter()
            .map(|(company, value)| (company.to_string(), hex_encode(value)))
            .collect();
        serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn uuids_json(&self) -> String {
        serde_json::to_string(&self.uuids).unwrap_or_else(|_| "[]".to_string())
    }

    pub fn raw_hex(&self) -> String {
        hex_encode(&self.raw)
    }

    pub fn payload_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.normalized_payload().as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn normalized_payload(&self) -> String {
        let payload = PayloadFingerprint {
            name: self.name.clone(),
            connectable: self.connectable,
            scannable: self.scannable,
            uuids: self.uuids.clone(),
            service_data: self.service_data_json(),
            manufacturer_data: self.manufacturer_data_json(),
            fast_pair: self.fast_pair_json(),
        };
        serde_json::to_string(&payload).unwrap_or_default()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PayloadFingerprint {
    name: Option<String>,
    connectable: Option<bool>,
    scannable: Option<bool>,
    uuids: Vec<String>,
    service_data: String,
    manufacturer_data: String,
    fast_pair: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::adv::FAST_PAIR_SERVICE_UUID;

    fn sample(rssi: i16) -> ObservedAdvertisement {
        let mut observation = ObservedAdvertisement {
            address: "aa:bb:cc:dd:ee:ff".to_string(),
            address_type: "random".to_string(),
            name: Some("  Buds \u{0007}".to_string()),
            rssi: Some(rssi),
            tx_power: Some(-4),
            connectable: Some(true),
            scannable: Some(false),
            uuids: vec![FAST_PAIR_SERVICE_UUID.to_string()],
            service_data: BTreeMap::from([(
                FAST_PAIR_SERVICE_UUID.to_string(),
                vec![0x1d, 0x41, 0xcd],
            )]),
            manufacturer_data: BTreeMap::from([(0x004c, vec![1, 2])]),
            raw: vec![1, 2, 3],
            ts: 100,
        };
        observation.sanitize();
        observation
    }

    #[test]
    fn normalization_hashes_payload_not_rssi_or_timestamp() {
        let first = sample(-40);
        let second = sample(-75);
        assert_eq!(first.address, "AA:BB:CC:DD:EE:FF");
        assert_eq!(first.name.as_deref(), Some("Buds"));
        assert_eq!(first.model_id(), Some(1917389));
        assert_eq!(first.payload_hash(), second.payload_hash());
        let mut changed = sample(-40);
        changed.service_data.insert(
            FAST_PAIR_SERVICE_UUID.to_string(),
            vec![0x1d, 0x41, 0xcd, 0x21, 0x01, 0x02],
        );
        assert_ne!(changed.payload_hash(), first.payload_hash());
        assert!(changed.fast_pair_json().is_some());
    }

    #[test]
    fn sanitize_bounds_names_and_data() {
        let mut observation = sample(-50);
        observation.name = Some("x".repeat(200));
        observation.raw = vec![0xaa; 4096];
        observation.sanitize();
        assert_eq!(observation.name, None);
        assert_eq!(observation.raw.len(), 2048);
    }
}

use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use bluer::gatt::WriteOp;
use bluer::gatt::remote::{Characteristic, CharacteristicWriteRequest};
use bluer::{
    AdapterEvent, Address, AddressType, Device, DiscoveryFilter, DiscoveryTransport, ErrorKind,
    Session,
};
use futures_util::StreamExt;
use serde::Serialize;
use tokio::sync::{mpsc, watch};

use crate::ble::adv::{FAST_PAIR_SERVICE_UUID, is_fast_pair_uuid, normalize_uuid};
use crate::ble::engine::{ACCOUNT_KEY_UUID, KBP_UUID, PASSKEY_UUID};
use crate::ble::observation::ObservedAdvertisement;
use crate::ble::transport::{
    CharacteristicInfo, GattTransport, NotificationStream, ServiceInfo, TransportError, WriteKind,
};
use crate::error::AppError;
use crate::storage::{Store, now_millis};

const D_BUS_PATIENCE: Duration = Duration::from_secs(3);
const PROPERTY_PATIENCE: Duration = Duration::from_millis(1500);
const VERSION_PATIENCE: Duration = Duration::from_secs(1);
const VERSION_LIMIT: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BluezAdapterInfo {
    pub name: String,
    pub address: Option<String>,
    pub alias: Option<String>,
    pub powered: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BluezStatus {
    pub available: bool,
    pub bluez_version: Option<String>,
    pub adapters: Vec<BluezAdapterInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    FastPair,
    All,
}

impl ScanMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "fastpair" => Some(ScanMode::FastPair),
            "all" => Some(ScanMode::All),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ScanMode::FastPair => "fastpair",
            ScanMode::All => "all",
        }
    }
}

pub fn format_address(address: Address) -> String {
    address
        .0
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn properties_from_flags(flags: &bluer::gatt::CharacteristicFlags) -> Vec<String> {
    let mut properties = Vec::new();
    if flags.read {
        properties.push("read".to_string());
    }
    if flags.write {
        properties.push("write".to_string());
    }
    if flags.write_without_response {
        properties.push("write-without-response".to_string());
    }
    if flags.notify {
        properties.push("notify".to_string());
    }
    if flags.indicate {
        properties.push("indicate".to_string());
    }
    if flags.encrypt_read
        || flags.encrypt_write
        || flags.encrypt_authenticated_read
        || flags.encrypt_authenticated_write
    {
        properties.push("encrypted".to_string());
    }
    if flags.authorize {
        properties.push("authorize".to_string());
    }
    properties
}

fn map_error(error: bluer::Error, context: &str) -> TransportError {
    match error.kind {
        ErrorKind::NotPermitted
        | ErrorKind::NotAuthorized
        | ErrorKind::AuthenticationFailed
        | ErrorKind::AuthenticationRejected => TransportError::Rejected {
            att_error: None,
            message: format!("{context}: {}", error.message),
        },
        ErrorKind::NotSupported | ErrorKind::NotAvailable => {
            TransportError::Unsupported(format!("{context}: {}", error.message))
        }
        _ => TransportError::Io(format!("{context}: {}", error.message)),
    }
}

async fn bluez_version() -> Option<String> {
    let binary = crate::tools::locate_binary("bluetoothctl")?;
    let captured =
        crate::command::capture_argv(&binary, &["--version"], VERSION_PATIENCE, VERSION_LIMIT)
            .await
            .ok()?;
    if captured.exit_code != Some(0) {
        return None;
    }
    let stdout = String::from_utf8_lossy(&captured.stdout);
    let line = stdout.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }
    let version = line.split_whitespace().last().unwrap_or(line);
    Some(version.chars().take(64).collect())
}

pub async fn version() -> Option<String> {
    bluez_version().await
}

pub async fn first_adapter_name() -> Result<String, AppError> {
    let session = tokio::time::timeout(D_BUS_PATIENCE, Session::new())
        .await
        .map_err(|_| AppError::new("BlueZ D-Bus did not answer in time"))?
        .map_err(|error| AppError::new(format!("BlueZ D-Bus is unavailable: {}", error.message)))?;
    let names = tokio::time::timeout(PROPERTY_PATIENCE, session.adapter_names())
        .await
        .map_err(|_| AppError::new("BlueZ adapter listing timed out"))?
        .map_err(|error| {
            AppError::new(format!("BlueZ adapter listing failed: {}", error.message))
        })?;
    names
        .into_iter()
        .next()
        .ok_or_else(|| AppError::new("no Bluetooth adapter is available"))
}

pub async fn status() -> BluezStatus {
    let bluez_version = bluez_version().await;
    let session = match tokio::time::timeout(D_BUS_PATIENCE, Session::new()).await {
        Ok(Ok(session)) => session,
        Ok(Err(error)) => {
            return BluezStatus {
                available: false,
                bluez_version,
                adapters: Vec::new(),
                error: Some(format!("BlueZ D-Bus is unavailable: {}", error.message)),
            };
        }
        Err(_) => {
            return BluezStatus {
                available: false,
                bluez_version,
                adapters: Vec::new(),
                error: Some("BlueZ D-Bus did not answer in time".to_string()),
            };
        }
    };
    let names = match tokio::time::timeout(PROPERTY_PATIENCE, session.adapter_names()).await {
        Ok(Ok(names)) => names,
        Ok(Err(error)) => {
            return BluezStatus {
                available: false,
                bluez_version,
                adapters: Vec::new(),
                error: Some(format!("BlueZ adapter listing failed: {}", error.message)),
            };
        }
        Err(_) => {
            return BluezStatus {
                available: false,
                bluez_version,
                adapters: Vec::new(),
                error: Some("BlueZ adapter listing timed out".to_string()),
            };
        }
    };
    if names.is_empty() {
        return BluezStatus {
            available: false,
            bluez_version,
            adapters: Vec::new(),
            error: Some("no Bluetooth adapter is available".to_string()),
        };
    }
    let mut adapters = Vec::new();
    for name in names {
        let Ok(adapter) = session.adapter(&name) else {
            continue;
        };
        let address = tokio::time::timeout(PROPERTY_PATIENCE, adapter.address())
            .await
            .ok()
            .and_then(|result| result.ok())
            .map(format_address);
        let alias = tokio::time::timeout(PROPERTY_PATIENCE, adapter.alias())
            .await
            .ok()
            .and_then(|result| result.ok());
        let powered = tokio::time::timeout(PROPERTY_PATIENCE, adapter.is_powered())
            .await
            .ok()
            .and_then(|result| result.ok());
        adapters.push(BluezAdapterInfo {
            name,
            address,
            alias,
            powered,
        });
    }
    let error = if adapters.is_empty() {
        Some("BlueZ reported adapters but none could be opened".to_string())
    } else {
        None
    };
    BluezStatus {
        available: !adapters.is_empty(),
        bluez_version,
        adapters,
        error,
    }
}

fn raw_from_advertising_data(data: &HashMap<u8, Vec<u8>>) -> Vec<u8> {
    let mut kinds: Vec<u8> = data.keys().copied().collect();
    kinds.sort_unstable();
    let mut raw = Vec::new();
    for kind in kinds {
        if kind == 0 {
            continue;
        }
        let value = &data[&kind];
        if value.len() + 1 > 255 || raw.len() + value.len() + 2 > 2048 {
            continue;
        }
        raw.push((value.len() + 1) as u8);
        raw.push(kind);
        raw.extend_from_slice(value);
    }
    raw
}

async fn read_observation(
    device: &Device,
    address: Address,
    ts: i64,
) -> Option<ObservedAdvertisement> {
    let rssi = tokio::time::timeout(PROPERTY_PATIENCE, device.rssi())
        .await
        .ok()?
        .ok()??;
    let address_type = tokio::time::timeout(PROPERTY_PATIENCE, device.address_type())
        .await
        .ok()?
        .ok()?;
    let address_type = match address_type {
        AddressType::LePublic => "public",
        AddressType::LeRandom => "random",
        AddressType::BrEdr => "br_edr",
    };
    let name = tokio::time::timeout(PROPERTY_PATIENCE, device.name())
        .await
        .ok()
        .and_then(|result| result.ok())
        .flatten();
    let alias = tokio::time::timeout(PROPERTY_PATIENCE, device.alias())
        .await
        .ok()
        .and_then(|result| result.ok());
    let address_text = format_address(address);
    let display_name = name.or(alias.filter(|alias| !alias.is_empty() && alias != &address_text));
    let tx_power = tokio::time::timeout(PROPERTY_PATIENCE, device.tx_power())
        .await
        .ok()
        .and_then(|result| result.ok())
        .flatten();
    let uuids = tokio::time::timeout(PROPERTY_PATIENCE, device.uuids())
        .await
        .ok()
        .and_then(|result| result.ok())
        .flatten()
        .unwrap_or_default();
    let service_data = tokio::time::timeout(PROPERTY_PATIENCE, device.service_data())
        .await
        .ok()
        .and_then(|result| result.ok())
        .flatten()
        .unwrap_or_default();
    let manufacturer_data = tokio::time::timeout(PROPERTY_PATIENCE, device.manufacturer_data())
        .await
        .ok()
        .and_then(|result| result.ok())
        .flatten()
        .unwrap_or_default();
    let advertising_flags = tokio::time::timeout(PROPERTY_PATIENCE, device.advertising_flags())
        .await
        .ok()
        .and_then(|result| result.ok())
        .flatten()
        .unwrap_or_default();
    let advertising_data = tokio::time::timeout(PROPERTY_PATIENCE, device.advertising_data())
        .await
        .ok()
        .and_then(|result| result.ok())
        .flatten()
        .unwrap_or_default();
    let mut raw = raw_from_advertising_data(&advertising_data);
    if raw.is_empty() {
        if !advertising_flags.is_empty() {
            raw.push((advertising_flags.len() + 1).min(255) as u8);
            raw.push(0x01);
            raw.extend_from_slice(&advertising_flags[..advertising_flags.len().min(254)]);
        }
        for (uuid, value) in &service_data {
            if is_fast_pair_uuid(&uuid.to_string())
                && value.len() + 3 <= 255
                && raw.len() + value.len() + 4 <= 2048
            {
                raw.push((value.len() + 3) as u8);
                raw.push(0x16);
                raw.extend_from_slice(&uuid.as_u128().to_le_bytes()[..2]);
                raw.extend_from_slice(value);
            }
        }
    }
    let mut observation = ObservedAdvertisement {
        address: address_text,
        address_type: address_type.to_string(),
        name: display_name,
        rssi: Some(rssi),
        tx_power,
        connectable: None,
        scannable: None,
        uuids: uuids
            .iter()
            .map(|uuid| normalize_uuid(&uuid.to_string()))
            .collect(),
        service_data: service_data
            .iter()
            .map(|(uuid, value)| (normalize_uuid(&uuid.to_string()), value.clone()))
            .collect::<BTreeMap<_, _>>(),
        manufacturer_data: manufacturer_data.into_iter().collect::<BTreeMap<_, _>>(),
        raw,
        ts,
    };
    observation.sanitize();
    Some(observation)
}

pub async fn run_scan(
    store: &Store,
    mode: ScanMode,
    mut stop: watch::Receiver<bool>,
) -> Result<usize, String> {
    let session = tokio::time::timeout(D_BUS_PATIENCE, Session::new())
        .await
        .map_err(|_| "BlueZ D-Bus did not answer in time".to_string())?
        .map_err(|error| format!("BlueZ D-Bus is unavailable: {}", error.message))?;
    let names = tokio::time::timeout(PROPERTY_PATIENCE, session.adapter_names())
        .await
        .map_err(|_| "BlueZ adapter listing timed out".to_string())?
        .map_err(|error| format!("BlueZ adapter listing failed: {}", error.message))?;
    let adapter_name = names
        .first()
        .cloned()
        .ok_or_else(|| "no Bluetooth adapter is available".to_string())?;
    let adapter = session.adapter(&adapter_name).map_err(|error| {
        format!(
            "Bluetooth adapter {adapter_name} is unavailable: {}",
            error.message
        )
    })?;
    let powered = tokio::time::timeout(PROPERTY_PATIENCE, adapter.is_powered())
        .await
        .map_err(|_| "Bluetooth adapter power state timed out".to_string())?
        .map_err(|error| format!("Bluetooth adapter power state failed: {}", error.message))?;
    if !powered {
        return Err(
            "Bluetooth adapter is powered off; enable it in system settings and retry".to_string(),
        );
    }
    let filter = DiscoveryFilter {
        transport: DiscoveryTransport::Le,
        duplicate_data: true,
        ..DiscoveryFilter::default()
    };
    tokio::time::timeout(PROPERTY_PATIENCE, adapter.set_discovery_filter(filter))
        .await
        .map_err(|_| "BlueZ discovery filter timed out".to_string())?
        .map_err(|error| format!("BlueZ discovery filter failed: {}", error.message))?;
    let stream = tokio::time::timeout(PROPERTY_PATIENCE, adapter.discover_devices_with_changes())
        .await
        .map_err(|_| "BlueZ discovery start timed out".to_string())?
        .map_err(|error| format!("BlueZ discovery failed: {}", error.message))?;
    futures_util::pin_mut!(stream);
    let mut recorded = 0_usize;
    loop {
        if *stop.borrow() {
            break;
        }
        let event = tokio::select! {
            biased;
            _ = stop.changed() => break,
            event = stream.next() => event,
        };
        let Some(AdapterEvent::DeviceAdded(address)) = event else {
            if event.is_none() {
                break;
            }
            continue;
        };
        let Ok(device) = adapter.device(address) else {
            continue;
        };
        let Ok(Some(observation)) = tokio::time::timeout(
            Duration::from_secs(3),
            read_observation(&device, address, now_millis()),
        )
        .await
        else {
            continue;
        };
        let has_fast_pair = observation
            .service_data
            .keys()
            .any(|uuid| is_fast_pair_uuid(uuid) && uuid == FAST_PAIR_SERVICE_UUID);
        if mode == ScanMode::FastPair && !has_fast_pair {
            continue;
        }
        if store.record_ble_observation(&observation).unwrap_or(false) {
            recorded += 1;
        }
    }
    Ok(recorded)
}

async fn characteristic(device: &Device, uuid: &str) -> Result<Characteristic, TransportError> {
    let services = device
        .services()
        .await
        .map_err(|error| map_error(error, "service discovery"))?;
    for service in services {
        let service_uuid = service
            .uuid()
            .await
            .map_err(|error| map_error(error, "service UUID"))?;
        let _ = service_uuid;
        let characteristics = service
            .characteristics()
            .await
            .map_err(|error| map_error(error, "characteristic discovery"))?;
        for characteristic in characteristics {
            let characteristic_uuid = characteristic
                .uuid()
                .await
                .map_err(|error| map_error(error, "characteristic UUID"))?;
            if normalize_uuid(&characteristic_uuid.to_string()) == normalize_uuid(uuid) {
                return Ok(characteristic);
            }
        }
    }
    Err(TransportError::Unsupported(format!(
        "characteristic {uuid} is not present on the device"
    )))
}

pub struct BluezGattTransport {
    adapter_name: String,
    address: String,
    device: Option<Device>,
}

impl BluezGattTransport {
    pub fn new(adapter_name: String, address: String) -> Self {
        Self {
            adapter_name,
            address,
            device: None,
        }
    }

    fn device_ref(&self) -> Result<&Device, TransportError> {
        self.device.as_ref().ok_or(TransportError::NotConnected)
    }
}

#[async_trait]
impl GattTransport for BluezGattTransport {
    fn transport_name(&self) -> &'static str {
        "bluez"
    }

    async fn connect(&mut self) -> Result<(), TransportError> {
        if self.device.is_some() {
            return Ok(());
        }
        let session = Session::new()
            .await
            .map_err(|error| map_error(error, "BlueZ session"))?;
        let adapter = session
            .adapter(&self.adapter_name)
            .map_err(|error| map_error(error, "adapter lookup"))?;
        let address = Address::from_str(&self.address).map_err(|_| {
            TransportError::Protocol(format!("invalid Bluetooth address {}", self.address))
        })?;
        let device = adapter
            .device(address)
            .map_err(|error| map_error(error, "device lookup"))?;
        device
            .connect()
            .await
            .map_err(|error| map_error(error, "GATT connect"))?;
        self.device = Some(device);
        Ok(())
    }

    async fn disconnect(&mut self) -> Result<(), TransportError> {
        let Some(device) = self.device.take() else {
            return Ok(());
        };
        device
            .disconnect()
            .await
            .map_err(|error| map_error(error, "GATT disconnect"))
    }

    async fn services(&mut self) -> Result<Vec<ServiceInfo>, TransportError> {
        let device = self.device_ref()?;
        let services = device
            .services()
            .await
            .map_err(|error| map_error(error, "service discovery"))?;
        let mut out = Vec::new();
        for service in services {
            let uuid = service
                .uuid()
                .await
                .map_err(|error| map_error(error, "service UUID"))?;
            let primary = service
                .primary()
                .await
                .map_err(|error| map_error(error, "service primary flag"))?;
            let mut characteristics = Vec::new();
            for characteristic in service
                .characteristics()
                .await
                .map_err(|error| map_error(error, "characteristic discovery"))?
            {
                let characteristic_uuid = characteristic
                    .uuid()
                    .await
                    .map_err(|error| map_error(error, "characteristic UUID"))?;
                let flags = characteristic
                    .flags()
                    .await
                    .map_err(|error| map_error(error, "characteristic flags"))?;
                characteristics.push(CharacteristicInfo {
                    uuid: normalize_uuid(&characteristic_uuid.to_string()),
                    properties: properties_from_flags(&flags),
                });
            }
            out.push(ServiceInfo {
                uuid: normalize_uuid(&uuid.to_string()),
                primary,
                characteristics,
            });
        }
        Ok(out)
    }

    async fn read(&mut self, uuid: &str) -> Result<Vec<u8>, TransportError> {
        let device = self.device_ref()?;
        let characteristic = characteristic(device, uuid).await?;
        characteristic
            .read()
            .await
            .map_err(|error| map_error(error, "characteristic read"))
    }

    async fn write(
        &mut self,
        uuid: &str,
        value: &[u8],
        kind: WriteKind,
    ) -> Result<(), TransportError> {
        let normalized = normalize_uuid(uuid);
        if (normalized == ACCOUNT_KEY_UUID || normalized == PASSKEY_UUID || normalized == KBP_UUID)
            && value.len() > 512
        {
            return Err(TransportError::Protocol(
                "write value is too large".to_string(),
            ));
        }
        let device = self.device_ref()?;
        let characteristic = characteristic(device, uuid).await?;
        let request = CharacteristicWriteRequest {
            op_type: match kind {
                WriteKind::WithResponse => WriteOp::Request,
                WriteKind::WithoutResponse => WriteOp::Command,
            },
            ..CharacteristicWriteRequest::default()
        };
        characteristic
            .write_ext(value, &request)
            .await
            .map_err(|error| map_error(error, "characteristic write"))
    }

    async fn subscribe(&mut self, uuid: &str) -> Result<NotificationStream, TransportError> {
        let device = self.device_ref()?;
        let characteristic = characteristic(device, uuid).await?;
        let mut stream = Box::pin(
            characteristic
                .notify()
                .await
                .map_err(|error| map_error(error, "notification subscribe"))?,
        );
        let (sender, receiver) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(value) = stream.next().await {
                if sender.send(value).is_err() {
                    break;
                }
            }
        });
        Ok(receiver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bluer::gatt::CharacteristicFlags;

    #[test]
    fn flag_mapping_lists_only_supported_properties() {
        let flags = CharacteristicFlags {
            read: true,
            write: true,
            notify: true,
            ..CharacteristicFlags::default()
        };
        assert_eq!(
            properties_from_flags(&flags),
            vec!["read", "write", "notify"]
        );
        assert!(properties_from_flags(&CharacteristicFlags::default()).is_empty());
    }

    #[test]
    fn address_formatting_is_uppercase_colon_separated() {
        let address = Address::from_str("aa:bb:cc:dd:ee:ff").expect("address");
        assert_eq!(format_address(address), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn raw_advertising_reconstruction_skips_empty_and_oversized_types() {
        let data = HashMap::from([
            (0x09, b"Buds".to_vec()),
            (0xff, vec![0x4c, 0x00, 0x01, 0x02]),
            (0x00, vec![1]),
        ]);
        let raw = raw_from_advertising_data(&data);
        let parsed = crate::ble::adv::parse_ad_structures(&raw).expect("parse reconstructed");
        assert_eq!(parsed.local_name.as_deref(), Some("Buds"));
        assert_eq!(parsed.manufacturer_data.get(&0x004c), Some(&vec![1, 2]));
    }
}

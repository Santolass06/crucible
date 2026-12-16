use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot};

use crate::ble::adv::normalize_uuid;
use crate::ble::engine::{ACCOUNT_KEY_UUID, KBP_UUID, PASSKEY_UUID};

const TRANSPORT_PATIENCE: Duration = Duration::from_secs(15);
const MAX_LINE_BYTES: usize = 64 * 1024;

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, TransportError>>>>>;
type SenderMap = Arc<Mutex<HashMap<String, mpsc::UnboundedSender<Vec<u8>>>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    NotConnected,
    Disconnected,
    Rejected {
        att_error: Option<u8>,
        message: String,
    },
    PermissionDenied(String),
    Unsupported(String),
    Protocol(String),
    Timeout(String),
    Io(String),
}

impl TransportError {
    pub fn is_att_rejection(&self) -> bool {
        matches!(self, TransportError::Rejected { .. })
    }

    pub fn att_error(&self) -> Option<u8> {
        match self {
            TransportError::Rejected { att_error, .. } => *att_error,
            _ => None,
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::NotConnected => formatter.write_str("GATT transport is not connected"),
            TransportError::Disconnected => formatter.write_str("GATT transport disconnected"),
            TransportError::Rejected { att_error, message } => {
                if let Some(code) = att_error {
                    write!(
                        formatter,
                        "GATT write rejected (ATT 0x{code:02X}): {message}"
                    )
                } else {
                    write!(formatter, "GATT operation rejected: {message}")
                }
            }
            TransportError::PermissionDenied(message) => {
                write!(formatter, "write blocked by scope guard: {message}")
            }
            TransportError::Unsupported(message) => {
                write!(formatter, "unsupported by transport: {message}")
            }
            TransportError::Protocol(message) => {
                write!(formatter, "GATT protocol error: {message}")
            }
            TransportError::Timeout(message) => {
                write!(formatter, "GATT operation timed out: {message}")
            }
            TransportError::Io(message) => write!(formatter, "GATT transport error: {message}"),
        }
    }
}

impl std::error::Error for TransportError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteKind {
    WithResponse,
    WithoutResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharacteristicInfo {
    pub uuid: String,
    pub properties: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInfo {
    pub uuid: String,
    pub primary: bool,
    pub characteristics: Vec<CharacteristicInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingPrompt {
    pub passkey: u32,
}

pub type NotificationStream = mpsc::UnboundedReceiver<Vec<u8>>;

#[async_trait]
pub trait GattTransport: Send {
    fn transport_name(&self) -> &'static str;
    async fn connect(&mut self) -> Result<(), TransportError>;
    async fn disconnect(&mut self) -> Result<(), TransportError>;
    async fn services(&mut self) -> Result<Vec<ServiceInfo>, TransportError>;
    async fn read(&mut self, uuid: &str) -> Result<Vec<u8>, TransportError>;
    async fn write(
        &mut self,
        uuid: &str,
        value: &[u8],
        kind: WriteKind,
    ) -> Result<(), TransportError>;
    async fn subscribe(&mut self, uuid: &str) -> Result<NotificationStream, TransportError>;
    async fn pair(&mut self) -> Result<PairingPrompt, TransportError> {
        Err(TransportError::Unsupported(
            "pairing is not available on this transport".to_string(),
        ))
    }
    async fn confirm_pairing(&mut self, _accept: bool) -> Result<(), TransportError> {
        Err(TransportError::Unsupported(
            "pairing confirmation is not available on this transport".to_string(),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LabScope {
    pub verify_probe: bool,
    pub bond: bool,
    pub account_key_write: bool,
}

impl LabScope {
    pub fn passive() -> Self {
        Self::default()
    }

    pub fn verify_only() -> Self {
        Self {
            verify_probe: true,
            bond: false,
            account_key_write: false,
        }
    }

    pub fn lab_chain() -> Self {
        Self {
            verify_probe: true,
            bond: true,
            account_key_write: true,
        }
    }

    pub fn allows_write(&self, uuid: &str) -> bool {
        let uuid = normalize_uuid(uuid);
        if uuid == KBP_UUID {
            self.verify_probe || self.bond
        } else if uuid == PASSKEY_UUID {
            self.bond
        } else if uuid == ACCOUNT_KEY_UUID {
            self.account_key_write
        } else {
            false
        }
    }
}

pub async fn guarded_write(
    transport: &mut dyn GattTransport,
    scope: LabScope,
    uuid: &str,
    value: &[u8],
    kind: WriteKind,
) -> Result<(), TransportError> {
    let normalized = normalize_uuid(uuid);
    if !scope.allows_write(&normalized) {
        return Err(TransportError::PermissionDenied(format!(
            "the current scope does not allow writes to {normalized}"
        )));
    }
    if normalized == ACCOUNT_KEY_UUID && value.len() != 16 {
        return Err(TransportError::Protocol(
            "account key block must be exactly 16 bytes".to_string(),
        ));
    }
    transport.write(&normalized, value, kind).await
}

struct TcpClient {
    writer: OwnedWriteHalf,
    reader_task: tokio::task::JoinHandle<()>,
    next_id: u64,
    pending: PendingMap,
    senders: SenderMap,
}

async fn reader_loop(
    mut reader: BufReader<OwnedReadHalf>,
    pending: PendingMap,
    senders: SenderMap,
) {
    let failure = loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => break TransportError::Disconnected,
            Ok(_) => {}
            Err(error) => break TransportError::Io(error.to_string()),
        }
        if line.len() > MAX_LINE_BYTES {
            break TransportError::Protocol("simulator reply is too large".to_string());
        }
        let value: Value = match serde_json::from_str(line.trim()) {
            Ok(value) => value,
            Err(error) => break TransportError::Protocol(format!("invalid reply JSON: {error}")),
        };
        if value.get("event").and_then(Value::as_str) == Some("notify") {
            let uuid = normalize_uuid(value.get("uuid").and_then(Value::as_str).unwrap_or(""));
            let value_hex = value.get("value").and_then(Value::as_str).unwrap_or("");
            if let Ok(bytes) = crate::ble::adv::hex_decode(value_hex) {
                let sender = senders
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&uuid)
                    .cloned();
                if let Some(sender) = sender {
                    let _ = sender.send(bytes);
                }
            }
            continue;
        }
        let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
        let waiter = pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id);
        if let Some(waiter) = waiter {
            let _ = waiter.send(Ok(value));
        }
    };
    let waiters: Vec<_> = pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .drain()
        .map(|(_, waiter)| waiter)
        .collect();
    for waiter in waiters {
        let _ = waiter.send(Err(failure.clone()));
    }
}

impl TcpClient {
    async fn send_request(&mut self, mut request: Value) -> Result<Value, TransportError> {
        self.next_id += 1;
        let id = self.next_id;
        request["id"] = json!(id);
        let mut line = serde_json::to_string(&request)
            .map_err(|error| TransportError::Protocol(error.to_string()))?;
        line.push('\n');
        let (sender, receiver) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id, sender);
        let write = async {
            self.writer
                .write_all(line.as_bytes())
                .await
                .map_err(|error| TransportError::Io(error.to_string()))?;
            self.writer
                .flush()
                .await
                .map_err(|error| TransportError::Io(error.to_string()))
        };
        if let Err(error) = tokio::time::timeout(TRANSPORT_PATIENCE, write)
            .await
            .map_err(|_| TransportError::Timeout("request write".to_string()))
            .and_then(|result| result)
        {
            self.pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&id);
            return Err(error);
        }
        match tokio::time::timeout(TRANSPORT_PATIENCE, receiver).await {
            Ok(Ok(Ok(value))) => Ok(value),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(TransportError::Disconnected),
            Err(_) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .remove(&id);
                Err(TransportError::Timeout(format!("request {id}")))
            }
        }
    }
}

fn reply_error(value: &Value) -> TransportError {
    let kind = value
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("protocol");
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("simulator rejected the request")
        .to_string();
    match kind {
        "rejected" => TransportError::Rejected {
            att_error: value
                .get("attError")
                .and_then(Value::as_u64)
                .and_then(|code| u8::try_from(code).ok()),
            message,
        },
        "unsupported" => TransportError::Unsupported(message),
        "permission_denied" => TransportError::PermissionDenied(message),
        _ => TransportError::Protocol(message),
    }
}

fn expect_ok(value: Value) -> Result<Value, TransportError> {
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(value)
    } else {
        Err(reply_error(&value))
    }
}

pub struct TcpGattTransport {
    address: SocketAddr,
    client: Option<TcpClient>,
}

impl TcpGattTransport {
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            client: None,
        }
    }

    async fn request(&mut self, request: Value) -> Result<Value, TransportError> {
        let client = self.client.as_mut().ok_or(TransportError::NotConnected)?;
        let value = client.send_request(request).await?;
        expect_ok(value)
    }
}

#[async_trait]
impl GattTransport for TcpGattTransport {
    fn transport_name(&self) -> &'static str {
        "simulator"
    }

    async fn connect(&mut self) -> Result<(), TransportError> {
        if self.client.is_some() {
            return Ok(());
        }
        let stream = tokio::time::timeout(TRANSPORT_PATIENCE, TcpStream::connect(self.address))
            .await
            .map_err(|_| TransportError::Timeout("TCP connect".to_string()))?
            .map_err(|error| TransportError::Io(error.to_string()))?;
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let senders: SenderMap = Arc::new(Mutex::new(HashMap::new()));
        let reader_task = tokio::spawn(reader_loop(
            BufReader::new(read_half),
            pending.clone(),
            senders.clone(),
        ));
        self.client = Some(TcpClient {
            writer: write_half,
            reader_task,
            next_id: 0,
            pending,
            senders,
        });
        let result = self.request(json!({"op": "connect"})).await;
        if result.is_err()
            && let Some(client) = self.client.take()
        {
            client.reader_task.abort();
        }
        result.map(|_| ())
    }

    async fn disconnect(&mut self) -> Result<(), TransportError> {
        if let Some(mut client) = self.client.take() {
            let request = json!({"id": 0, "op": "disconnect"});
            if let Ok(mut line) = serde_json::to_string(&request) {
                line.push('\n');
                let _ = tokio::time::timeout(TRANSPORT_PATIENCE, async {
                    let _ = client.writer.write_all(line.as_bytes()).await;
                    let _ = client.writer.flush().await;
                })
                .await;
            }
            client.reader_task.abort();
        }
        Ok(())
    }

    async fn services(&mut self) -> Result<Vec<ServiceInfo>, TransportError> {
        let value = self.request(json!({"op": "services"})).await?;
        let services = value
            .get("services")
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let mut parsed: Vec<ServiceInfo> = serde_json::from_value(services)
            .map_err(|error| TransportError::Protocol(format!("service list: {error}")))?;
        for service in &mut parsed {
            service.uuid = normalize_uuid(&service.uuid);
            for characteristic in &mut service.characteristics {
                characteristic.uuid = normalize_uuid(&characteristic.uuid);
            }
        }
        Ok(parsed)
    }

    async fn read(&mut self, uuid: &str) -> Result<Vec<u8>, TransportError> {
        let value = self
            .request(json!({"op": "read", "uuid": normalize_uuid(uuid)}))
            .await?;
        let hex = value
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| TransportError::Protocol("read reply has no value".to_string()))?;
        crate::ble::adv::hex_decode(hex)
            .map_err(|error| TransportError::Protocol(format!("read value: {error}")))
    }

    async fn write(
        &mut self,
        uuid: &str,
        value: &[u8],
        kind: WriteKind,
    ) -> Result<(), TransportError> {
        let kind_text = match kind {
            WriteKind::WithResponse => "with_response",
            WriteKind::WithoutResponse => "without_response",
        };
        self.request(json!({
            "op": "write",
            "uuid": normalize_uuid(uuid),
            "value": crate::ble::adv::hex_encode(value),
            "kind": kind_text,
        }))
        .await
        .map(|_| ())
    }

    async fn subscribe(&mut self, uuid: &str) -> Result<NotificationStream, TransportError> {
        let normalized = normalize_uuid(uuid);
        self.request(json!({"op": "subscribe", "uuid": normalized}))
            .await?;
        let (sender, receiver) = mpsc::unbounded_channel();
        let client = self.client.as_ref().ok_or(TransportError::NotConnected)?;
        client
            .senders
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(normalized, sender);
        Ok(receiver)
    }

    async fn pair(&mut self) -> Result<PairingPrompt, TransportError> {
        let value = self.request(json!({"op": "pair"})).await?;
        let passkey = value
            .get("pairing")
            .and_then(|pairing| pairing.get("passkey"))
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| TransportError::Protocol("pair reply has no passkey".to_string()))?;
        Ok(PairingPrompt { passkey })
    }

    async fn confirm_pairing(&mut self, accept: bool) -> Result<(), TransportError> {
        self.request(json!({"op": "confirm_pairing", "accept": accept}))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::adv::{FAST_PAIR_SERVICE_UUID, uuid16};

    #[test]
    fn scope_guard_is_the_single_write_gateway() {
        let passive = LabScope::passive();
        let verify = LabScope::verify_only();
        let lab = LabScope::lab_chain();
        assert!(!passive.allows_write(KBP_UUID));
        assert!(verify.allows_write(KBP_UUID));
        assert!(!verify.allows_write(PASSKEY_UUID));
        assert!(!verify.allows_write(ACCOUNT_KEY_UUID));
        assert!(lab.allows_write(KBP_UUID));
        assert!(lab.allows_write(PASSKEY_UUID));
        assert!(lab.allows_write(ACCOUNT_KEY_UUID));
        assert!(!lab.allows_write(&uuid16(0x2a26)));
        assert!(!lab.allows_write(FAST_PAIR_SERVICE_UUID));
    }
}

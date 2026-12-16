use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use p256::SecretKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::ble::adv::{FAST_PAIR_SERVICE_UUID, hex_decode, hex_encode};
use crate::ble::crypto::{
    AccountKeyBlockKind, PASSKEY_PROVIDER, PASSKEY_SEEKER, build_passkey_block,
    decrypt_passkey_block, encrypt_kbp_basic_response, encrypt_kbp_extended_response,
    open_account_key_block, open_initial_kbp_request, public_xy, random_bytes,
};
use crate::ble::engine::{
    ACCOUNT_KEY_UUID, DIS_SERVICE_UUID, FIRMWARE_REVISION_UUID, KBP_UUID, MODEL_ID_UUID,
    PASSKEY_UUID,
};
use crate::error::AppError;

pub const SIMULATOR_DEVICE_ADDRESS: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
pub const SIMULATOR_BREDR_ADDRESS: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
pub const SIMULATOR_MODEL_ID: u32 = 0x00f0_fffe;
const SIMULATOR_FIRMWARE: &str = "1.2.3-sim";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimMode {
    Vulnerable,
    Patched,
    WriteAckOnly,
    NoModelId,
    AccountOnly,
    ExtendedResponse,
    RequiresBond,
}

impl SimMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SimMode::Vulnerable => "vulnerable",
            SimMode::Patched => "patched",
            SimMode::WriteAckOnly => "write_ack_only",
            SimMode::NoModelId => "no_model_id",
            SimMode::AccountOnly => "account_only",
            SimMode::ExtendedResponse => "extended_response",
            SimMode::RequiresBond => "requires_bond",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "vulnerable" => Some(SimMode::Vulnerable),
            "patched" => Some(SimMode::Patched),
            "write_ack_only" => Some(SimMode::WriteAckOnly),
            "no_model_id" => Some(SimMode::NoModelId),
            "account_only" => Some(SimMode::AccountOnly),
            "extended_response" => Some(SimMode::ExtendedResponse),
            "requires_bond" => Some(SimMode::RequiresBond),
            _ => None,
        }
    }
}

pub struct SimulatorHandle {
    pub socket_addr: SocketAddr,
    pub device_address: String,
    pub model_id: u32,
    pub public_key_xy: [u8; 64],
    pub mode: SimMode,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl SimulatorHandle {
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

struct LinkState {
    session_key: Option<crate::ble::crypto::SessionKey>,
    expected_passkey: Option<u32>,
    passkey_verified: bool,
    bonded: bool,
    notifying: HashSet<String>,
    seen_salts: HashSet<[u8; 8]>,
}

impl LinkState {
    fn new() -> Self {
        Self {
            session_key: None,
            expected_passkey: None,
            passkey_verified: false,
            bonded: false,
            notifying: HashSet::new(),
            seen_salts: HashSet::new(),
        }
    }
}

struct ServerState {
    mode: SimMode,
    provider_secret: SecretKey,
    provider_le_address: [u8; 6],
    provider_bredr_address: [u8; 6],
    model_id: u32,
    link: LinkState,
}

fn ok_reply(id: u64, mut body: Value) -> Value {
    body["id"] = json!(id);
    body["ok"] = json!(true);
    body
}

fn error_reply(id: u64, kind: &str, message: &str, att_error: Option<u8>) -> Value {
    let mut body = json!({
        "id": id,
        "ok": false,
        "error": kind,
        "message": message,
    });
    if let Some(code) = att_error {
        body["attError"] = json!(code);
    }
    body
}

enum OpOutcome {
    Reply(Value),
    ReplyWithNotifications(Value, Vec<(String, Vec<u8>)>),
}

fn handle_services(state: &ServerState, id: u64) -> OpOutcome {
    let mut models = Vec::new();
    if state.mode != SimMode::NoModelId {
        models.push(json!({"uuid": MODEL_ID_UUID, "properties": ["read"]}));
    }
    models.push(json!({"uuid": KBP_UUID, "properties": ["write", "notify"]}));
    models.push(json!({"uuid": PASSKEY_UUID, "properties": ["write", "notify"]}));
    models.push(json!({"uuid": ACCOUNT_KEY_UUID, "properties": ["write"]}));
    let services = json!([
        {"uuid": FAST_PAIR_SERVICE_UUID, "primary": true, "characteristics": models},
        {
            "uuid": DIS_SERVICE_UUID,
            "primary": true,
            "characteristics": [{"uuid": FIRMWARE_REVISION_UUID, "properties": ["read"]}],
        }
    ]);
    OpOutcome::Reply(ok_reply(id, json!({"services": services})))
}

fn handle_read(state: &ServerState, id: u64, uuid: &str) -> OpOutcome {
    match uuid {
        MODEL_ID_UUID if state.mode != SimMode::NoModelId => {
            let bytes = [
                ((state.model_id >> 16) & 0xff) as u8,
                ((state.model_id >> 8) & 0xff) as u8,
                (state.model_id & 0xff) as u8,
            ];
            OpOutcome::Reply(ok_reply(id, json!({"value": hex_encode(&bytes)})))
        }
        FIRMWARE_REVISION_UUID => OpOutcome::Reply(ok_reply(
            id,
            json!({"value": hex_encode(SIMULATOR_FIRMWARE.as_bytes())}),
        )),
        _ => OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "read is not permitted",
            Some(0x02),
        )),
    }
}

fn handle_kbp_write(state: &mut ServerState, id: u64, value: &[u8]) -> OpOutcome {
    if value.len() != 80 {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "KBP request must be 80 bytes",
            Some(0x0d),
        ));
    }
    if state.mode == SimMode::Patched {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "provider only accepts KBP in pairing mode",
            Some(0x0f),
        ));
    }
    if matches!(state.mode, SimMode::WriteAckOnly | SimMode::AccountOnly) {
        return OpOutcome::Reply(ok_reply(id, json!({})));
    }
    let mut seeker_public = [0_u8; 64];
    seeker_public.copy_from_slice(&value[16..80]);
    let session_key =
        match crate::ble::crypto::derive_session_key(&state.provider_secret, &seeker_public) {
            Ok(key) => key,
            Err(error) => {
                return OpOutcome::Reply(error_reply(
                    id,
                    "rejected",
                    &format!("seeker public key rejected: {error}"),
                    Some(0x03),
                ));
            }
        };
    let request = match open_initial_kbp_request(&session_key, &value[..16]) {
        Ok(request) => request,
        Err(_) => {
            return OpOutcome::Reply(ok_reply(id, json!({})));
        }
    };
    if request.provider_address != state.provider_le_address {
        return OpOutcome::Reply(ok_reply(id, json!({})));
    }
    if state.link.seen_salts.contains(&request.salt) {
        return OpOutcome::Reply(ok_reply(id, json!({})));
    }
    state.link.seen_salts.insert(request.salt);
    let response = if state.mode == SimMode::ExtendedResponse {
        let second = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        match encrypt_kbp_extended_response(
            &session_key,
            0x02,
            &[state.provider_bredr_address, second],
            &[0x7a],
        ) {
            Ok(encrypted) => encrypted.to_vec(),
            Err(error) => {
                return OpOutcome::Reply(error_reply(id, "protocol", &error.to_string(), None));
            }
        }
    } else {
        let salt = random_bytes::<9>();
        encrypt_kbp_basic_response(&session_key, state.provider_bredr_address, salt).to_vec()
    };
    state.link.session_key = Some(session_key);
    state.link.expected_passkey = None;
    state.link.passkey_verified = false;
    state.link.bonded = false;
    let notifications = if state.link.notifying.contains(KBP_UUID) {
        vec![(KBP_UUID.to_string(), response)]
    } else {
        Vec::new()
    };
    OpOutcome::ReplyWithNotifications(ok_reply(id, json!({})), notifications)
}

fn handle_passkey_write(state: &mut ServerState, id: u64, value: &[u8]) -> OpOutcome {
    if value.len() != 16 {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "passkey block must be 16 bytes",
            Some(0x0d),
        ));
    }
    let Some(session_key) = state.link.session_key.as_ref() else {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "no active KBP session key",
            Some(0x05),
        ));
    };
    let Some(expected) = state.link.expected_passkey else {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "pairing has not started",
            Some(0x05),
        ));
    };
    let (block_type, passkey, _salt) = match decrypt_passkey_block(session_key, value) {
        Ok(parsed) => parsed,
        Err(_) => {
            return OpOutcome::Reply(error_reply(
                id,
                "rejected",
                "passkey block did not decrypt",
                Some(0x0f),
            ));
        }
    };
    if block_type != PASSKEY_SEEKER {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "passkey block type is not seeker passkey",
            Some(0x05),
        ));
    }
    state.link.passkey_verified = passkey == expected;
    let provider_salt = random_bytes::<12>();
    let provider_block =
        match build_passkey_block(session_key, PASSKEY_PROVIDER, expected, provider_salt) {
            Ok(block) => block.to_vec(),
            Err(error) => {
                return OpOutcome::Reply(error_reply(id, "protocol", &error.to_string(), None));
            }
        };
    let notifications = if state.link.notifying.contains(PASSKEY_UUID) {
        vec![(PASSKEY_UUID.to_string(), provider_block)]
    } else {
        Vec::new()
    };
    OpOutcome::ReplyWithNotifications(ok_reply(id, json!({})), notifications)
}

fn handle_account_key_write(state: &mut ServerState, id: u64, value: &[u8]) -> OpOutcome {
    if value.len() != 16 {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "account key block must be 16 bytes",
            Some(0x0d),
        ));
    }
    if !(state.link.bonded && state.link.passkey_verified) {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "account key requires a completed bond and verified passkey",
            Some(0x05),
        ));
    }
    let Some(session_key) = state.link.session_key.as_ref() else {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "no active session key",
            Some(0x05),
        ));
    };
    match open_account_key_block(session_key, value) {
        Ok(AccountKeyBlockKind::Stored | AccountKeyBlockKind::Temporary) => {
            OpOutcome::Reply(ok_reply(id, json!({"accountKey": "accepted"})))
        }
        Err(_) => OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "account key block did not decrypt",
            Some(0x05),
        )),
    }
}

fn handle_write(state: &mut ServerState, id: u64, request: &Value) -> OpOutcome {
    let uuid = request.get("uuid").and_then(Value::as_str).unwrap_or("");
    let value_hex = request.get("value").and_then(Value::as_str).unwrap_or("");
    let Ok(value) = hex_decode(value_hex) else {
        return OpOutcome::Reply(error_reply(id, "protocol", "write value is not hex", None));
    };
    if value.len() > 512 {
        return OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "write value is too large",
            Some(0x0d),
        ));
    }
    match uuid {
        KBP_UUID => handle_kbp_write(state, id, &value),
        PASSKEY_UUID => handle_passkey_write(state, id, &value),
        ACCOUNT_KEY_UUID => handle_account_key_write(state, id, &value),
        _ => OpOutcome::Reply(error_reply(
            id,
            "rejected",
            "characteristic write is not permitted",
            Some(0x05),
        )),
    }
}

fn handle_request(state: &mut ServerState, request: &Value) -> OpOutcome {
    let id = request.get("id").and_then(Value::as_u64).unwrap_or(0);
    let op = request.get("op").and_then(Value::as_str).unwrap_or("");
    match op {
        "connect" => {
            state.link = LinkState::new();
            OpOutcome::Reply(ok_reply(id, json!({})))
        }
        "disconnect" => {
            state.link = LinkState::new();
            OpOutcome::Reply(ok_reply(id, json!({})))
        }
        "services" => handle_services(state, id),
        "read" => handle_read(
            state,
            id,
            request.get("uuid").and_then(Value::as_str).unwrap_or(""),
        ),
        "write" => handle_write(state, id, request),
        "subscribe" => {
            let uuid = request.get("uuid").and_then(Value::as_str).unwrap_or("");
            if uuid == KBP_UUID || uuid == PASSKEY_UUID {
                state.link.notifying.insert(uuid.to_string());
                OpOutcome::Reply(ok_reply(id, json!({})))
            } else {
                OpOutcome::Reply(error_reply(
                    id,
                    "unsupported",
                    "characteristic does not notify",
                    None,
                ))
            }
        }
        "pair" => {
            if state.link.session_key.is_none() {
                return OpOutcome::Reply(error_reply(
                    id,
                    "protocol",
                    "pairing requires an active KBP session",
                    None,
                ));
            }
            let passkey = OsRng.next_u32() % 1_000_000;
            state.link.expected_passkey = Some(passkey);
            state.link.passkey_verified = false;
            OpOutcome::Reply(ok_reply(id, json!({"pairing": {"passkey": passkey}})))
        }
        "confirm_pairing" => {
            let accept = request
                .get("accept")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if accept {
                if state.link.passkey_verified && state.link.expected_passkey.is_some() {
                    state.link.bonded = true;
                    OpOutcome::Reply(ok_reply(id, json!({"bonded": true})))
                } else {
                    OpOutcome::Reply(error_reply(
                        id,
                        "rejected",
                        "passkey has not been verified",
                        Some(0x05),
                    ))
                }
            } else {
                state.link.expected_passkey = None;
                state.link.passkey_verified = false;
                state.link.bonded = false;
                OpOutcome::Reply(ok_reply(id, json!({"bonded": false})))
            }
        }
        _ => OpOutcome::Reply(error_reply(
            id,
            "unsupported",
            "unknown simulator operation",
            None,
        )),
    }
}

async fn write_line(
    writer: &mut BufWriter<tokio::net::tcp::OwnedWriteHalf>,
    value: &Value,
) -> Result<(), std::io::Error> {
    let mut line = serde_json::to_string(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await
}

async fn handle_client(
    stream: TcpStream,
    state: &mut ServerState,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let (read_half, write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut writer = BufWriter::new(write_half);
    loop {
        if *shutdown.borrow() {
            break;
        }
        let mut line = String::new();
        let read = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            result = reader.read_line(&mut line) => result,
        };
        match read {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        if line.len() > 64 * 1024 {
            let reply = error_reply(0, "protocol", "request line is too large", None);
            let _ = write_line(&mut writer, &reply).await;
            break;
        }
        let request: Value = match serde_json::from_str(line.trim()) {
            Ok(value) => value,
            Err(_) => {
                let reply = error_reply(0, "protocol", "request is not valid JSON", None);
                let _ = write_line(&mut writer, &reply).await;
                continue;
            }
        };
        match handle_request(state, &request) {
            OpOutcome::Reply(reply) => {
                if write_line(&mut writer, &reply).await.is_err() {
                    break;
                }
            }
            OpOutcome::ReplyWithNotifications(reply, notifications) => {
                if write_line(&mut writer, &reply).await.is_err() {
                    break;
                }
                let mut failed = false;
                for (uuid, value) in notifications {
                    let event =
                        json!({"event": "notify", "uuid": uuid, "value": hex_encode(&value)});
                    if write_line(&mut writer, &event).await.is_err() {
                        failed = true;
                        break;
                    }
                }
                if failed {
                    break;
                }
            }
        }
    }
}

pub async fn start_simulator(mode: SimMode) -> Result<SimulatorHandle, AppError> {
    let provider_secret = SecretKey::random(&mut OsRng);
    let public_key_xy =
        public_xy(&provider_secret).map_err(|error| AppError::new(error.to_string()))?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| AppError::new(format!("failed to bind Fast Pair simulator: {error}")))?;
    let socket_addr = listener
        .local_addr()
        .map_err(|error| AppError::new(format!("simulator address unavailable: {error}")))?;
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut state = ServerState {
            mode,
            provider_secret,
            provider_le_address: SIMULATOR_DEVICE_ADDRESS,
            provider_bredr_address: SIMULATOR_BREDR_ADDRESS,
            model_id: SIMULATOR_MODEL_ID,
            link: LinkState::new(),
        };
        let mut shutdown_rx = shutdown_rx;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let accepted = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                result = listener.accept() => result,
            };
            let Ok((stream, _peer)) = accepted else {
                continue;
            };
            handle_client(stream, &mut state, shutdown_rx.clone()).await;
        }
    });
    Ok(SimulatorHandle {
        socket_addr,
        device_address: crate::ble::crypto::bytes_to_mac(&SIMULATOR_DEVICE_ADDRESS),
        model_id: SIMULATOR_MODEL_ID,
        public_key_xy,
        mode,
        shutdown,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::adv::uuid16;
    use crate::ble::engine::{
        CancelFlag, EngineInput, EngineTimeouts, RunKind, TargetInfo, Verdict, run_engine,
        simulated_model_material,
    };
    use crate::ble::transport::{GattTransport, TcpGattTransport};
    use std::time::Duration;

    #[tokio::test]
    async fn simulator_serves_services_and_rejects_unknown_characteristics() {
        let simulator = start_simulator(SimMode::Vulnerable)
            .await
            .expect("simulator");
        let mut transport = TcpGattTransport::new(simulator.socket_addr);
        transport.connect().await.expect("connect");
        let services = transport.services().await.expect("services");
        assert!(
            services
                .iter()
                .any(|service| service.uuid == FAST_PAIR_SERVICE_UUID)
        );
        let fast_pair = services
            .iter()
            .find(|service| service.uuid == FAST_PAIR_SERVICE_UUID)
            .expect("service");
        assert!(
            fast_pair
                .characteristics
                .iter()
                .any(|characteristic| characteristic.uuid == MODEL_ID_UUID)
        );
        let firmware = transport
            .read(FIRMWARE_REVISION_UUID)
            .await
            .expect("firmware");
        assert_eq!(
            String::from_utf8(firmware).expect("utf8"),
            SIMULATOR_FIRMWARE
        );
        let model = transport.read(MODEL_ID_UUID).await.expect("model");
        assert_eq!(model, vec![0xf0, 0xff, 0xfe]);
        let error = transport
            .write(
                &uuid16(0x2a26),
                &[1, 2, 3],
                crate::ble::transport::WriteKind::WithResponse,
            )
            .await
            .expect_err("write must be rejected");
        assert!(error.is_att_rejection());
        transport.disconnect().await.expect("disconnect");
        simulator.shutdown().await;
    }

    #[tokio::test]
    async fn no_model_id_mode_hides_the_characteristic() {
        let simulator = start_simulator(SimMode::NoModelId)
            .await
            .expect("simulator");
        let mut transport = TcpGattTransport::new(simulator.socket_addr);
        transport.connect().await.expect("connect");
        let services = transport.services().await.expect("services");
        let fast_pair = services
            .iter()
            .find(|service| service.uuid == FAST_PAIR_SERVICE_UUID)
            .expect("service");
        assert!(
            !fast_pair
                .characteristics
                .iter()
                .any(|characteristic| characteristic.uuid == MODEL_ID_UUID)
        );
        assert!(transport.read(MODEL_ID_UUID).await.is_err());
        transport.disconnect().await.expect("disconnect");
        simulator.shutdown().await;
    }

    #[tokio::test]
    async fn simulator_modes_drive_verdicts_and_reject_reused_salts() {
        let simulator = start_simulator(SimMode::Vulnerable)
            .await
            .expect("simulator");
        let target = TargetInfo::new(&simulator.device_address, "public").expect("target");
        let model = simulated_model_material(simulator.model_id, simulator.public_key_xy);
        let input = EngineInput {
            kind: RunKind::Probe,
            target,
            model: Some(model),
            advertised_model_id: Some(simulator.model_id),
            advertised_pairing_mode: false,
        };
        let timeouts = EngineTimeouts {
            connect: Duration::from_secs(2),
            op: Duration::from_secs(2),
            notify: Duration::from_millis(150),
            pair: Duration::from_secs(2),
        };
        let mut transport = TcpGattTransport::new(simulator.socket_addr);
        let outcome = run_engine(
            &mut transport,
            &input,
            crate::ble::transport::LabScope::verify_only(),
            &timeouts,
            &CancelFlag::new(),
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Vulnerable);
        simulator.shutdown().await;

        let patched = start_simulator(SimMode::Patched).await.expect("simulator");
        let target = TargetInfo::new(&patched.device_address, "public").expect("target");
        let model = simulated_model_material(patched.model_id, patched.public_key_xy);
        let input = EngineInput {
            kind: RunKind::Probe,
            target,
            model: Some(model),
            advertised_model_id: Some(patched.model_id),
            advertised_pairing_mode: false,
        };
        let mut transport = TcpGattTransport::new(patched.socket_addr);
        let outcome = run_engine(
            &mut transport,
            &input,
            crate::ble::transport::LabScope::verify_only(),
            &timeouts,
            &CancelFlag::new(),
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Patched);
        patched.shutdown().await;
    }
}

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::ble::adv::{FAST_PAIR_SERVICE_UUID, hex_encode};
use crate::ble::crypto::{
    AccountKey, EphemeralKey, PASSKEY_PROVIDER, PASSKEY_SEEKER, build_account_key_block,
    build_initial_kbp_request, build_passkey_block, bytes_to_mac, decrypt_kbp_response,
    decrypt_passkey_block, encrypt_kbp_basic_response, encrypt_kbp_extended_response, mac_to_bytes,
    random_bytes,
};
use crate::ble::transport::{
    GattTransport, LabScope, PairingPrompt, ServiceInfo, TransportError, WriteKind, guarded_write,
};

pub const MODEL_ID_UUID: &str = "fe2c1233-8366-4814-8eb0-01de32100bea";
pub const KBP_UUID: &str = "fe2c1234-8366-4814-8eb0-01de32100bea";
pub const PASSKEY_UUID: &str = "fe2c1235-8366-4814-8eb0-01de32100bea";
pub const ACCOUNT_KEY_UUID: &str = "fe2c1236-8366-4814-8eb0-01de32100bea";
pub const DIS_SERVICE_UUID: &str = "0000180a-0000-1000-8000-00805f9b34fb";
pub const FIRMWARE_REVISION_UUID: &str = "00002a26-0000-1000-8000-00805f9b34fb";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunKind {
    Passive,
    Probe,
    LabChain,
}

impl RunKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RunKind::Passive => "passive",
            RunKind::Probe => "probe",
            RunKind::LabChain => "lab_chain",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "passive" => Some(RunKind::Passive),
            "probe" => Some(RunKind::Probe),
            "lab_chain" => Some(RunKind::LabChain),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Vulnerable,
    Patched,
    Inconclusive,
    NotApplicable,
    Evidence,
    Error,
    Cancelled,
    Completed,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Vulnerable => "vulnerable",
            Verdict::Patched => "patched",
            Verdict::Inconclusive => "inconclusive",
            Verdict::NotApplicable => "not_applicable",
            Verdict::Evidence => "evidence",
            Verdict::Error => "error",
            Verdict::Cancelled => "cancelled",
            Verdict::Completed => "completed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetInfo {
    pub address: String,
    pub address_type: String,
}

impl TargetInfo {
    pub fn new(address: &str, address_type: &str) -> Result<Self, String> {
        let bytes = mac_to_bytes(address).map_err(|error| error.to_string())?;
        let normalized_type = match address_type {
            "public" | "random" | "identity" => address_type,
            _ => return Err("address type must be public, random or identity".to_string()),
        };
        Ok(Self {
            address: bytes_to_mac(&bytes),
            address_type: normalized_type.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelMaterial {
    pub model_id: u32,
    pub name: Option<String>,
    pub public_key_xy: [u8; 64],
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct EngineInput {
    pub kind: RunKind,
    pub target: TargetInfo,
    pub model: Option<ModelMaterial>,
    pub advertised_model_id: Option<u32>,
    pub advertised_pairing_mode: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineTimeouts {
    pub connect: Duration,
    pub op: Duration,
    pub notify: Duration,
    pub pair: Duration,
}

impl Default for EngineTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            op: Duration::from_secs(5),
            notify: Duration::from_secs(10),
            pair: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancelFlag {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancelFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.notify.notified().await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StageLog {
    pub stage: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RunEvidence {
    pub transport: String,
    pub stages: Vec<StageLog>,
    pub model_id: Option<u32>,
    pub model_name: Option<String>,
    pub model_key_source: Option<String>,
    pub firmware: Option<String>,
    pub service_uuids: Vec<String>,
    pub advertised_pairing_mode: bool,
    pub pairing_mode_warning: bool,
    pub kbp_request_bytes: Option<usize>,
    pub kbp_request_hex: Option<String>,
    pub kbp_response_hex: Option<String>,
    pub response_kind: Option<String>,
    pub provider_br_edr_address: Option<String>,
    pub provider_br_edr_masked: Option<String>,
    pub provider_second_address_masked: Option<String>,
    pub att_error: Option<u8>,
    pub bonded: Option<bool>,
    pub passkey_confirmed: Option<bool>,
    pub account_key_write: Option<String>,
    pub account_key_persisted: bool,
    pub no_key_material_recorded: bool,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineOutcome {
    pub verdict: Verdict,
    pub reason: String,
    pub evidence: RunEvidence,
}

impl EngineOutcome {
    fn new(verdict: Verdict, reason: impl Into<String>, evidence: RunEvidence) -> Self {
        Self {
            verdict,
            reason: reason.into(),
            evidence,
        }
    }
}

pub fn mask_mac(value: &str) -> String {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return "**:**:**:**:**:**".to_string();
    }
    format!("{}:{}:{}:**:**:**", parts[0], parts[1], parts[2])
}

enum EngineError {
    Cancelled,
    Timeout(&'static str),
    Transport(TransportError),
}

async fn bounded<T, F>(
    cancel: &CancelFlag,
    patience: Duration,
    stage: &'static str,
    future: F,
) -> Result<T, EngineError>
where
    F: Future<Output = Result<T, TransportError>>,
{
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(EngineError::Cancelled),
        result = tokio::time::timeout(patience, future) => match result {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(EngineError::Transport(error)),
            Err(_) => Err(EngineError::Timeout(stage)),
        }
    }
}

async fn bounded_notification<T, F>(
    cancel: &CancelFlag,
    patience: Duration,
    future: F,
) -> Result<T, EngineError>
where
    F: Future<Output = T>,
{
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(EngineError::Cancelled),
        result = tokio::time::timeout(patience, future) => match result {
            Ok(value) => Ok(value),
            Err(_) => Err(EngineError::Timeout("notification")),
        },
    }
}

fn stage(evidence: &mut RunEvidence, name: &str, detail: impl Into<String>) {
    evidence.stages.push(StageLog {
        stage: name.to_string(),
        detail: detail.into(),
    });
}

fn finish(
    mut outcome: EngineOutcome,
    started: Instant,
    evidence: &mut RunEvidence,
) -> EngineOutcome {
    evidence.elapsed_ms = started.elapsed().as_millis() as u64;
    outcome.evidence = evidence.clone();
    outcome
}

async fn disconnect_quietly(transport: &mut dyn GattTransport) {
    let _ = tokio::time::timeout(Duration::from_secs(2), transport.disconnect()).await;
}

fn model_id_from_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 3 {
        return None;
    }
    Some((u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]))
}

fn find_service<'a>(services: &'a [ServiceInfo], uuid: &str) -> Option<&'a ServiceInfo> {
    services.iter().find(|service| service.uuid == uuid)
}

fn has_characteristic(services: &[ServiceInfo], service_uuid: &str, char_uuid: &str) -> bool {
    services
        .iter()
        .filter(|service| service_uuid.is_empty() || service.uuid == service_uuid)
        .flat_map(|service| service.characteristics.iter())
        .any(|characteristic| characteristic.uuid == char_uuid)
}

pub async fn run_engine(
    transport: &mut dyn GattTransport,
    input: &EngineInput,
    scope: LabScope,
    timeouts: &EngineTimeouts,
    cancel: &CancelFlag,
) -> EngineOutcome {
    let started = Instant::now();
    let mut evidence = RunEvidence {
        transport: transport.transport_name().to_string(),
        advertised_pairing_mode: input.advertised_pairing_mode,
        no_key_material_recorded: true,
        account_key_persisted: false,
        ..RunEvidence::default()
    };
    if input.kind != RunKind::Passive && input.model.is_none() {
        stage(
            &mut evidence,
            "resolve",
            "model public key is unavailable; probe not started",
        );
        return finish(
            EngineOutcome::new(
                Verdict::NotApplicable,
                "model public key unavailable; the probe fails closed without sending a write",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }
    if input.kind == RunKind::Passive {
        evidence.model_id = input.advertised_model_id;
    }
    let provider_address = match mac_to_bytes(&input.target.address) {
        Ok(bytes) => bytes,
        Err(error) => {
            stage(&mut evidence, "target", error.to_string());
            return finish(
                EngineOutcome::new(Verdict::Error, error.to_string(), evidence.clone()),
                started,
                &mut evidence,
            );
        }
    };

    if let Err(error) = bounded(cancel, timeouts.connect, "connect", transport.connect()).await {
        let (verdict, reason) = engine_error_outcome(error, "connect");
        stage(&mut evidence, "connect", reason.clone());
        return finish(
            EngineOutcome::new(verdict, reason, evidence.clone()),
            started,
            &mut evidence,
        );
    }
    let transport_label = evidence.transport.clone();
    stage(
        &mut evidence,
        "connect",
        format!(
            "connected to {} via {}",
            input.target.address, transport_label
        ),
    );

    let services = match bounded(cancel, timeouts.op, "services", transport.services()).await {
        Ok(services) => services,
        Err(error) => {
            let (verdict, reason) = engine_error_outcome(error, "service discovery");
            stage(&mut evidence, "services", reason.clone());
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    };
    evidence.service_uuids = services
        .iter()
        .map(|service| service.uuid.clone())
        .collect();
    stage(
        &mut evidence,
        "services",
        format!("{} GATT services discovered", services.len()),
    );

    if has_characteristic(&services, "", MODEL_ID_UUID) {
        match bounded(
            cancel,
            timeouts.op,
            "read model id",
            transport.read(MODEL_ID_UUID),
        )
        .await
        {
            Ok(bytes) => match model_id_from_bytes(&bytes) {
                Some(model_id) => {
                    evidence.model_id = Some(model_id);
                    stage(
                        &mut evidence,
                        "model",
                        format!("GATT model ID 0x{model_id:06X}"),
                    );
                    if let Some(model) = &input.model
                        && model.model_id != model_id
                    {
                        let reason = format!(
                            "GATT model ID 0x{model_id:06X} does not match resolved model 0x{:06X}",
                            model.model_id
                        );
                        stage(&mut evidence, "model", reason.clone());
                        disconnect_quietly(transport).await;
                        return finish(
                            EngineOutcome::new(Verdict::NotApplicable, reason, evidence.clone()),
                            started,
                            &mut evidence,
                        );
                    }
                }
                None => stage(
                    &mut evidence,
                    "model",
                    "GATT model ID characteristic did not return three bytes",
                ),
            },
            Err(EngineError::Cancelled) => {
                disconnect_quietly(transport).await;
                return finish(
                    EngineOutcome::new(Verdict::Cancelled, "cancelled", evidence.clone()),
                    started,
                    &mut evidence,
                );
            }
            Err(error) => {
                stage(
                    &mut evidence,
                    "model",
                    format!("GATT model ID read skipped: {}", engine_error_reason(error)),
                );
            }
        }
    }

    if has_characteristic(&services, DIS_SERVICE_UUID, FIRMWARE_REVISION_UUID) {
        match bounded(
            cancel,
            timeouts.op,
            "read firmware",
            transport.read(FIRMWARE_REVISION_UUID),
        )
        .await
        {
            Ok(bytes) => {
                let text: String = String::from_utf8_lossy(&bytes)
                    .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(128)
                    .collect();
                if !text.is_empty() {
                    let detail = format!("firmware revision {text}");
                    evidence.firmware = Some(text);
                    stage(&mut evidence, "firmware", detail);
                } else {
                    stage(&mut evidence, "firmware", "empty firmware revision");
                }
            }
            Err(EngineError::Cancelled) => {
                disconnect_quietly(transport).await;
                return finish(
                    EngineOutcome::new(Verdict::Cancelled, "cancelled", evidence.clone()),
                    started,
                    &mut evidence,
                );
            }
            Err(error) => {
                stage(
                    &mut evidence,
                    "firmware",
                    format!("firmware read skipped: {}", engine_error_reason(error)),
                );
            }
        }
    }

    if find_service(&services, FAST_PAIR_SERVICE_UUID).is_none() {
        stage(
            &mut evidence,
            "fastpair",
            "Fast Pair service 0xFE2C is not exposed",
        );
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::NotApplicable,
                "device does not expose the Fast Pair GATT service",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }

    if input.kind == RunKind::Passive {
        if let Some(model_id) = evidence.model_id
            && let Ok(view) = crate::ble::models::lookup_model(model_id)
        {
            evidence.model_name = view.name;
        }
        stage(
            &mut evidence,
            "passive",
            "read-only evidence collected; no writes, bond or account key",
        );
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::Evidence,
                "passive advertisement, model ID and firmware evidence collected; no KBP write was sent",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }

    let Some(model) = &input.model else {
        return finish(
            EngineOutcome::new(
                Verdict::NotApplicable,
                "model public key unavailable",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    };
    evidence.model_id = Some(model.model_id);
    evidence.model_name = model.name.clone();
    evidence.model_key_source = Some(model.source.clone());

    if !has_characteristic(&services, FAST_PAIR_SERVICE_UUID, KBP_UUID) {
        stage(
            &mut evidence,
            "fastpair",
            "Key-based Pairing characteristic is missing",
        );
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::NotApplicable,
                "device does not expose the Key-based Pairing characteristic",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }

    let seeker = EphemeralKey::generate();
    let (session_key, seeker_public) = match seeker.derive_session_key(&model.public_key_xy) {
        Ok(pair) => pair,
        Err(error) => {
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(
                    Verdict::Error,
                    format!("model public key is invalid: {error}"),
                    evidence.clone(),
                ),
                started,
                &mut evidence,
            );
        }
    };
    let salt: [u8; 8] = random_bytes();
    let request = build_initial_kbp_request(&session_key, provider_address, salt, &seeker_public);
    evidence.kbp_request_bytes = Some(request.len());
    evidence.kbp_request_hex = Some(hex_encode(&request));

    let mut kbp_notifications = match bounded(
        cancel,
        timeouts.op,
        "subscribe KBP",
        transport.subscribe(KBP_UUID),
    )
    .await
    {
        Ok(stream) => stream,
        Err(error) => {
            let (verdict, reason) = engine_error_outcome(error, "KBP subscribe");
            stage(&mut evidence, "subscribe", reason.clone());
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    };
    stage(
        &mut evidence,
        "subscribe",
        "notifications enabled on Key-based Pairing",
    );

    let write_result = bounded(
        cancel,
        timeouts.op,
        "write KBP",
        guarded_write(
            transport,
            scope,
            KBP_UUID,
            &request,
            WriteKind::WithResponse,
        ),
    )
    .await;
    match write_result {
        Ok(()) => stage(
            &mut evidence,
            "kbp_write",
            "80-byte initial KBP request written (flags 0x00, ephemeral public key)",
        ),
        Err(EngineError::Transport(TransportError::Rejected { att_error, message })) => {
            evidence.att_error = att_error;
            let reason = match att_error {
                Some(code) => format!(
                    "provider rejected the initial KBP write with ATT error 0x{code:02X}: {message}"
                ),
                None => format!("provider rejected the initial KBP write: {message}"),
            };
            stage(&mut evidence, "kbp_write", reason.clone());
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(Verdict::Patched, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
        Err(error) => {
            let (verdict, reason) = engine_error_outcome(error, "KBP write");
            stage(&mut evidence, "kbp_write", reason.clone());
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    }

    let notification =
        bounded_notification(cancel, timeouts.notify, kbp_notifications.recv()).await;
    let Some(notification) = (match notification {
        Ok(Some(bytes)) => Some(bytes),
        Ok(None) => {
            stage(
                &mut evidence,
                "kbp_notify",
                "notification channel closed by transport",
            );
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(
                    Verdict::Inconclusive,
                    "KBP write was accepted but the notification channel closed without a response",
                    evidence.clone(),
                ),
                started,
                &mut evidence,
            );
        }
        Err(EngineError::Cancelled) => {
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(
                    Verdict::Cancelled,
                    "cancelled while waiting for the KBP response",
                    evidence.clone(),
                ),
                started,
                &mut evidence,
            );
        }
        Err(EngineError::Timeout(_)) => {
            stage(
                &mut evidence,
                "kbp_notify",
                "no notification before the deadline; write acknowledged only",
            );
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(
                    Verdict::Inconclusive,
                    "KBP write was acknowledged but no notification arrived; consistent with patched firmware, a silent provider, or a write-ACK-only device",
                    evidence.clone(),
                ),
                started,
                &mut evidence,
            );
        }
        Err(EngineError::Transport(error)) => {
            let (verdict, reason) =
                engine_error_outcome(EngineError::Transport(error), "KBP notification");
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    }) else {
        stage(&mut evidence, "kbp_notify", "notification channel ended");
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::Inconclusive,
                "no KBP notification was received",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    };
    evidence.kbp_response_hex = Some(hex_encode(&notification));
    let response = match decrypt_kbp_response(&session_key, &notification) {
        Ok(response) => response,
        Err(error) => {
            if notification.len() != 16 {
                stage(
                    &mut evidence,
                    "kbp_notify",
                    format!("notification length {} is not 16 bytes", notification.len()),
                );
            } else {
                stage(
                    &mut evidence,
                    "kbp_notify",
                    format!("notification did not decrypt or validate: {error}"),
                );
            }
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(
                    Verdict::Inconclusive,
                    "notification did not decrypt to a valid KBP response; not treated as vulnerable",
                    evidence.clone(),
                ),
                started,
                &mut evidence,
            );
        }
    };
    let primary = *response.primary_address();
    let primary_text = bytes_to_mac(&primary);
    evidence.provider_br_edr_address = Some(primary_text.clone());
    evidence.provider_br_edr_masked = Some(mask_mac(&primary_text));
    evidence.response_kind = Some(match &response {
        crate::ble::crypto::KbpResponse::Basic { .. } => "basic".to_string(),
        crate::ble::crypto::KbpResponse::Extended { addresses, .. } => {
            if addresses.len() > 1 {
                let second = bytes_to_mac(&addresses[1]);
                evidence.provider_second_address_masked = Some(mask_mac(&second));
            }
            "extended".to_string()
        }
    });
    let response_kind_label = evidence
        .response_kind
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    stage(
        &mut evidence,
        "kbp_notify",
        format!(
            "decrypted {response_kind_label} response with provider address {}",
            mask_mac(&primary_text)
        ),
    );

    if input.advertised_pairing_mode {
        evidence.pairing_mode_warning = true;
        stage(
            &mut evidence,
            "state_predicate",
            "device advertised pairing mode; valid response is not a state-predicate finding",
        );
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::Inconclusive,
                "device advertised pairing mode; a valid KBP response is not evidence of the pairing-state defect outside pairing mode",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }

    if input.kind == RunKind::Probe {
        stage(
            &mut evidence,
            "verdict",
            "public-key KBP accepted outside pairing mode",
        );
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::Vulnerable,
                "provider accepted a public-key initial KBP request outside pairing mode and returned a decryptable response; no bond or account key was attempted",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }

    if !scope.bond || !scope.account_key_write {
        let reason = "lab chain requires bond and account-key-write scope; no pairing or account key step was attempted".to_string();
        stage(&mut evidence, "lab_scope", reason.clone());
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(Verdict::Error, reason, evidence.clone()),
            started,
            &mut evidence,
        );
    }
    if !has_characteristic(&services, FAST_PAIR_SERVICE_UUID, PASSKEY_UUID) {
        stage(
            &mut evidence,
            "passkey",
            "Passkey characteristic is missing",
        );
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::NotApplicable,
                "device does not expose the Passkey characteristic required for the lab chain",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }
    let mut passkey_notifications = match bounded(
        cancel,
        timeouts.op,
        "subscribe passkey",
        transport.subscribe(PASSKEY_UUID),
    )
    .await
    {
        Ok(stream) => stream,
        Err(error) => {
            let (verdict, reason) = engine_error_outcome(error, "passkey subscribe");
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    };
    let prompt: PairingPrompt = match bounded(cancel, timeouts.pair, "pair", transport.pair()).await
    {
        Ok(prompt) => prompt,
        Err(error) => {
            let (verdict, reason) = engine_error_outcome(error, "pairing");
            stage(&mut evidence, "pair", reason.clone());
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    };
    if prompt.passkey > 999_999 {
        stage(
            &mut evidence,
            "pair",
            "pairing prompt returned an invalid passkey",
        );
        let _ = transport.confirm_pairing(false).await;
        disconnect_quietly(transport).await;
        return finish(
            EngineOutcome::new(
                Verdict::Error,
                "pairing prompt returned an invalid passkey",
                evidence.clone(),
            ),
            started,
            &mut evidence,
        );
    }
    evidence.bonded = Some(false);
    let passkey_salt: [u8; 12] = random_bytes();
    let passkey_block =
        match build_passkey_block(&session_key, PASSKEY_SEEKER, prompt.passkey, passkey_salt) {
            Ok(block) => block,
            Err(error) => {
                disconnect_quietly(transport).await;
                return finish(
                    EngineOutcome::new(Verdict::Error, error.to_string(), evidence.clone()),
                    started,
                    &mut evidence,
                );
            }
        };
    match bounded(
        cancel,
        timeouts.op,
        "write passkey",
        guarded_write(
            transport,
            scope,
            PASSKEY_UUID,
            &passkey_block,
            WriteKind::WithResponse,
        ),
    )
    .await
    {
        Ok(()) => stage(
            &mut evidence,
            "passkey_write",
            "seeker passkey block written",
        ),
        Err(error) => {
            let (verdict, reason) = engine_error_outcome(error, "passkey write");
            let _ = transport.confirm_pairing(false).await;
            stage(&mut evidence, "passkey_write", reason.clone());
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    }
    let provider_passkey =
        match bounded_notification(cancel, timeouts.notify, passkey_notifications.recv()).await {
            Ok(Some(bytes)) => match decrypt_passkey_block(&session_key, &bytes) {
                Ok((PASSKEY_PROVIDER, passkey, _salt)) => Ok(passkey),
                Ok(_) => {
                    Err("provider passkey notification had an unexpected block type".to_string())
                }
                Err(error) => Err(format!(
                    "provider passkey notification did not decrypt: {error}"
                )),
            },
            Ok(None) => Err("passkey notification channel closed".to_string()),
            Err(EngineError::Cancelled) => {
                let _ = transport.confirm_pairing(false).await;
                disconnect_quietly(transport).await;
                return finish(
                    EngineOutcome::new(
                        Verdict::Cancelled,
                        "cancelled while waiting for the provider passkey",
                        evidence.clone(),
                    ),
                    started,
                    &mut evidence,
                );
            }
            Err(_) => Err("provider passkey notification timed out".to_string()),
        };
    match provider_passkey {
        Ok(passkey) if passkey == prompt.passkey => {
            evidence.passkey_confirmed = Some(false);
            match bounded(
                cancel,
                timeouts.op,
                "confirm pairing",
                transport.confirm_pairing(true),
            )
            .await
            {
                Ok(()) => {
                    evidence.passkey_confirmed = Some(true);
                    evidence.bonded = Some(true);
                    stage(
                        &mut evidence,
                        "pair",
                        "numeric-comparison passkey matched; pairing confirmed",
                    );
                }
                Err(error) => {
                    let (verdict, reason) = engine_error_outcome(error, "pairing confirmation");
                    disconnect_quietly(transport).await;
                    return finish(
                        EngineOutcome::new(verdict, reason, evidence.clone()),
                        started,
                        &mut evidence,
                    );
                }
            }
        }
        Ok(_) | Err(_) => {
            evidence.passkey_confirmed = Some(false);
            let reason = match provider_passkey {
                Ok(_) => {
                    "provider passkey did not match the agent passkey; pairing rejected".to_string()
                }
                Err(detail) => format!("passkey verification failed: {detail}; pairing rejected"),
            };
            let _ = transport.confirm_pairing(false).await;
            stage(&mut evidence, "pair", reason.clone());
            disconnect_quietly(transport).await;
            return finish(
                EngineOutcome::new(Verdict::Error, reason, evidence.clone()),
                started,
                &mut evidence,
            );
        }
    }

    let account_key = AccountKey::generate();
    let account_block = build_account_key_block(&session_key, &account_key);
    match bounded(
        cancel,
        timeouts.op,
        "write account key",
        guarded_write(
            transport,
            scope,
            ACCOUNT_KEY_UUID,
            &account_block,
            WriteKind::WithResponse,
        ),
    )
    .await
    {
        Ok(()) => {
            evidence.account_key_write = Some("accepted".to_string());
            stage(
                &mut evidence,
                "account_key",
                "one account-key write accepted; key discarded in memory, never stored or logged",
            );
            disconnect_quietly(transport).await;
            finish(
                EngineOutcome::new(
                    Verdict::Completed,
                    "public-key KBP accepted outside pairing mode; numeric-comparison passkey matched; one account-key write accepted (key discarded, never stored or logged)",
                    evidence.clone(),
                ),
                started,
                &mut evidence,
            )
        }
        Err(error) => {
            evidence.account_key_write = Some("failed".to_string());
            let (verdict, reason) = engine_error_outcome(error, "account key write");
            stage(&mut evidence, "account_key", reason.clone());
            disconnect_quietly(transport).await;
            finish(
                EngineOutcome::new(verdict, reason, evidence.clone()),
                started,
                &mut evidence,
            )
        }
    }
}

fn engine_error_reason(error: EngineError) -> String {
    match error {
        EngineError::Cancelled => "cancelled".to_string(),
        EngineError::Timeout(stage) => format!("{stage} timed out"),
        EngineError::Transport(error) => error.to_string(),
    }
}

fn engine_error_outcome(error: EngineError, context: &str) -> (Verdict, String) {
    match error {
        EngineError::Cancelled => (Verdict::Cancelled, format!("{context} cancelled")),
        EngineError::Timeout(stage) => (
            Verdict::Error,
            format!("{context} timed out at stage {stage}"),
        ),
        EngineError::Transport(TransportError::PermissionDenied(message)) => (
            Verdict::Error,
            format!("{context} blocked by scope guard: {message}"),
        ),
        EngineError::Transport(TransportError::Unsupported(message)) => {
            (Verdict::Error, format!("{context} unsupported: {message}"))
        }
        EngineError::Transport(TransportError::Rejected { att_error, message }) => (
            Verdict::Patched,
            match att_error {
                Some(code) => format!("{context} rejected with ATT error 0x{code:02X}: {message}"),
                None => format!("{context} rejected: {message}"),
            },
        ),
        EngineError::Transport(error) => (Verdict::Error, format!("{context} failed: {error}")),
    }
}

pub fn simulated_model_material(model_id: u32, public_key_xy: [u8; 64]) -> ModelMaterial {
    ModelMaterial {
        model_id,
        name: Some("Crucible Fast Pair Simulator".to_string()),
        public_key_xy,
        source: "simulator test key".to_string(),
    }
}

pub fn encrypt_simulator_response(
    key: &crate::ble::crypto::SessionKey,
    provider_address: [u8; 6],
    extended: bool,
) -> Result<Vec<u8>, String> {
    if extended {
        let second = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let encrypted =
            encrypt_kbp_extended_response(key, 0x02, &[provider_address, second], &[0x7a])
                .map_err(|error| error.to_string())?;
        Ok(encrypted.to_vec())
    } else {
        let salt = random_bytes::<9>();
        Ok(encrypt_kbp_basic_response(key, provider_address, salt).to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::adv::{FAST_PAIR_SERVICE_UUID, uuid16};
    use crate::ble::sim::{SimMode, start_simulator};
    use crate::ble::transport::{
        NotificationStream, PairingPrompt, ServiceInfo, TcpGattTransport, TransportError, WriteKind,
    };
    use async_trait::async_trait;
    use std::time::Duration;

    struct RecordingTransport {
        inner: TcpGattTransport,
        writes: Vec<(String, usize)>,
        pairs: usize,
        confirmations: Vec<bool>,
    }

    impl RecordingTransport {
        fn new(inner: TcpGattTransport) -> Self {
            Self {
                inner,
                writes: Vec::new(),
                pairs: 0,
                confirmations: Vec::new(),
            }
        }
    }

    #[async_trait]
    impl GattTransport for RecordingTransport {
        fn transport_name(&self) -> &'static str {
            self.inner.transport_name()
        }

        async fn connect(&mut self) -> Result<(), TransportError> {
            self.inner.connect().await
        }

        async fn disconnect(&mut self) -> Result<(), TransportError> {
            self.inner.disconnect().await
        }

        async fn services(&mut self) -> Result<Vec<ServiceInfo>, TransportError> {
            self.inner.services().await
        }

        async fn read(&mut self, uuid: &str) -> Result<Vec<u8>, TransportError> {
            self.inner.read(uuid).await
        }

        async fn write(
            &mut self,
            uuid: &str,
            value: &[u8],
            kind: WriteKind,
        ) -> Result<(), TransportError> {
            self.writes.push((uuid.to_string(), value.len()));
            self.inner.write(uuid, value, kind).await
        }

        async fn subscribe(&mut self, uuid: &str) -> Result<NotificationStream, TransportError> {
            self.inner.subscribe(uuid).await
        }

        async fn pair(&mut self) -> Result<PairingPrompt, TransportError> {
            self.pairs += 1;
            self.inner.pair().await
        }

        async fn confirm_pairing(&mut self, accept: bool) -> Result<(), TransportError> {
            self.confirmations.push(accept);
            self.inner.confirm_pairing(accept).await
        }
    }

    fn fast_timeouts() -> EngineTimeouts {
        EngineTimeouts {
            connect: Duration::from_secs(2),
            op: Duration::from_secs(2),
            notify: Duration::from_millis(180),
            pair: Duration::from_secs(2),
        }
    }

    async fn simulate(
        mode: SimMode,
        kind: RunKind,
        scope: LabScope,
        pairing_mode: bool,
    ) -> EngineOutcome {
        let simulator = start_simulator(mode).await.expect("simulator");
        let target = TargetInfo::new(&simulator.device_address, "public").expect("target");
        let model = simulated_model_material(simulator.model_id, simulator.public_key_xy);
        let input = EngineInput {
            kind,
            target,
            model: Some(model),
            advertised_model_id: Some(simulator.model_id),
            advertised_pairing_mode: pairing_mode,
        };
        let mut transport = TcpGattTransport::new(simulator.socket_addr);
        let outcome = run_engine(
            &mut transport,
            &input,
            scope,
            &fast_timeouts(),
            &CancelFlag::new(),
        )
        .await;
        simulator.shutdown().await;
        outcome
    }

    #[tokio::test]
    async fn probe_verdicts_match_simulator_modes_and_never_store_key_material() {
        let outcome = simulate(
            SimMode::Vulnerable,
            RunKind::Probe,
            LabScope::verify_only(),
            false,
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Vulnerable);
        assert_eq!(outcome.evidence.transport, "simulator");
        assert_eq!(outcome.evidence.response_kind.as_deref(), Some("basic"));
        assert_eq!(
            outcome.evidence.provider_br_edr_address.as_deref(),
            Some("02:00:00:00:00:02")
        );
        assert!(
            outcome
                .evidence
                .provider_br_edr_masked
                .as_deref()
                .unwrap()
                .ends_with(":**:**:**")
        );
        assert!(outcome.evidence.kbp_request_hex.as_deref().unwrap().len() == 160);
        assert!(outcome.evidence.kbp_response_hex.as_deref().unwrap().len() == 32);
        assert!(outcome.evidence.no_key_material_recorded);
        assert!(!outcome.evidence.account_key_persisted);
        assert_eq!(outcome.evidence.account_key_write, None);
        assert_eq!(outcome.evidence.bonded, None);
        let json = serde_json::to_string(&outcome).expect("json");
        assert!(!json.contains("accountKeyHex"));
        assert!(!json.contains("sessionKey"));

        let extended = simulate(
            SimMode::ExtendedResponse,
            RunKind::Probe,
            LabScope::verify_only(),
            false,
        )
        .await;
        assert_eq!(extended.verdict, Verdict::Vulnerable);
        assert_eq!(extended.evidence.response_kind.as_deref(), Some("extended"));
        assert!(extended.evidence.provider_second_address_masked.is_some());

        let patched = simulate(
            SimMode::Patched,
            RunKind::Probe,
            LabScope::verify_only(),
            false,
        )
        .await;
        assert_eq!(patched.verdict, Verdict::Patched);
        assert!(patched.evidence.att_error.is_some());

        let ack_only = simulate(
            SimMode::WriteAckOnly,
            RunKind::Probe,
            LabScope::verify_only(),
            false,
        )
        .await;
        assert_eq!(ack_only.verdict, Verdict::Inconclusive);
        assert!(ack_only.reason.contains("acknowledged but no notification"));

        let account_only = simulate(
            SimMode::AccountOnly,
            RunKind::Probe,
            LabScope::verify_only(),
            false,
        )
        .await;
        assert_eq!(account_only.verdict, Verdict::Inconclusive);

        let no_model = simulate(
            SimMode::NoModelId,
            RunKind::Probe,
            LabScope::verify_only(),
            false,
        )
        .await;
        assert_eq!(no_model.verdict, Verdict::Vulnerable);
    }

    #[tokio::test]
    async fn pairing_mode_advertisement_blocks_vulnerable_verdict() {
        let outcome = simulate(
            SimMode::Vulnerable,
            RunKind::Probe,
            LabScope::verify_only(),
            true,
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Inconclusive);
        assert!(outcome.evidence.pairing_mode_warning);
        assert!(outcome.reason.contains("pairing mode"));
    }

    #[tokio::test]
    async fn passive_run_reads_model_and_firmware_without_writing() {
        let outcome = simulate(
            SimMode::Vulnerable,
            RunKind::Passive,
            LabScope::passive(),
            false,
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Evidence);
        assert_eq!(outcome.evidence.firmware.as_deref(), Some("1.2.3-sim"));
        assert_eq!(outcome.evidence.kbp_request_hex, None);
        assert_eq!(outcome.evidence.bonded, None);
        assert!(outcome.evidence.model_id.is_some());
    }

    #[tokio::test]
    async fn lab_chain_completes_bond_passkey_and_single_account_key_write() {
        let outcome = simulate(
            SimMode::RequiresBond,
            RunKind::LabChain,
            LabScope::lab_chain(),
            false,
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Completed);
        assert_eq!(outcome.evidence.bonded, Some(true));
        assert_eq!(outcome.evidence.passkey_confirmed, Some(true));
        assert_eq!(
            outcome.evidence.account_key_write.as_deref(),
            Some("accepted")
        );
        assert!(!outcome.evidence.account_key_persisted);
        let stages: Vec<&str> = outcome
            .evidence
            .stages
            .iter()
            .map(|stage| stage.stage.as_str())
            .collect();
        assert!(stages.contains(&"passkey_write"));
        assert!(stages.contains(&"account_key"));
        assert_eq!(
            stages
                .iter()
                .filter(|stage| **stage == "account_key")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn lab_chain_requires_destructive_scope_and_blocks_unbonded_account_key() {
        let probe_scope = simulate(
            SimMode::Vulnerable,
            RunKind::LabChain,
            LabScope::verify_only(),
            false,
        )
        .await;
        assert_eq!(probe_scope.verdict, Verdict::Error);
        assert!(probe_scope.reason.contains("scope"));

        let patched = simulate(
            SimMode::Patched,
            RunKind::LabChain,
            LabScope::lab_chain(),
            false,
        )
        .await;
        assert_eq!(patched.verdict, Verdict::Patched);
        assert_eq!(patched.evidence.bonded, None);
    }

    #[tokio::test]
    async fn missing_model_key_fails_closed_before_connect() {
        let simulator = start_simulator(SimMode::Vulnerable)
            .await
            .expect("simulator");
        let target = TargetInfo::new(&simulator.device_address, "public").expect("target");
        let input = EngineInput {
            kind: RunKind::Probe,
            target,
            model: None,
            advertised_model_id: Some(simulator.model_id),
            advertised_pairing_mode: false,
        };
        let mut transport = TcpGattTransport::new(simulator.socket_addr);
        let outcome = run_engine(
            &mut transport,
            &input,
            LabScope::verify_only(),
            &fast_timeouts(),
            &CancelFlag::new(),
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::NotApplicable);
        assert!(outcome.reason.contains("public key unavailable"));
        assert!(
            outcome
                .evidence
                .stages
                .iter()
                .any(|stage| stage.stage == "resolve")
        );
        assert!(
            !outcome
                .evidence
                .stages
                .iter()
                .any(|stage| stage.stage == "connect")
        );
        simulator.shutdown().await;
    }

    #[tokio::test]
    async fn cancellation_stops_a_silent_probe_promptly() {
        let simulator = start_simulator(SimMode::WriteAckOnly)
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
        let cancel = CancelFlag::new();
        let cancel_clone = cancel.clone();
        let long = EngineTimeouts {
            connect: Duration::from_secs(2),
            op: Duration::from_secs(2),
            notify: Duration::from_secs(30),
            pair: Duration::from_secs(2),
        };
        let mut transport = TcpGattTransport::new(simulator.socket_addr);
        let started = Instant::now();
        let task = tokio::spawn(async move {
            run_engine(
                &mut transport,
                &input,
                LabScope::verify_only(),
                &long,
                &cancel_clone,
            )
            .await
        });
        let mut cancelled = false;
        loop {
            if task.is_finished() {
                break;
            }
            if !cancelled {
                cancel.cancel();
                cancelled = true;
            }
            tokio::task::yield_now().await;
        }
        let outcome = task.await.expect("task");
        assert_eq!(outcome.verdict, Verdict::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(5));
        simulator.shutdown().await;
    }

    #[tokio::test]
    async fn unknown_service_mode_is_not_applicable() {
        let simulator = start_simulator(SimMode::AccountOnly)
            .await
            .expect("simulator");
        let target = TargetInfo::new(&simulator.device_address, "public").expect("target");
        let model = simulated_model_material(simulator.model_id, simulator.public_key_xy);
        let input = EngineInput {
            kind: RunKind::Passive,
            target,
            model: Some(model),
            advertised_model_id: Some(simulator.model_id),
            advertised_pairing_mode: false,
        };
        let mut transport = TcpGattTransport::new(simulator.socket_addr);
        let outcome = run_engine(
            &mut transport,
            &input,
            LabScope::passive(),
            &fast_timeouts(),
            &CancelFlag::new(),
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Evidence);
        simulator.shutdown().await;

        let _ = uuid16(0xfe2c);
        let _ = FAST_PAIR_SERVICE_UUID;
    }
    #[tokio::test]
    async fn probe_scope_writes_only_kbp_and_never_pairs_or_writes_account_key() {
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
        let mut transport = RecordingTransport::new(TcpGattTransport::new(simulator.socket_addr));
        let outcome = run_engine(
            &mut transport,
            &input,
            LabScope::verify_only(),
            &fast_timeouts(),
            &CancelFlag::new(),
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Vulnerable);
        assert_eq!(transport.writes.len(), 1);
        assert_eq!(transport.writes[0].0, KBP_UUID);
        assert_eq!(transport.writes[0].1, 80);
        assert_eq!(transport.pairs, 0);
        assert!(transport.confirmations.is_empty());

        let blocked = guarded_write(
            &mut transport,
            LabScope::verify_only(),
            ACCOUNT_KEY_UUID,
            &[0_u8; 16],
            WriteKind::WithResponse,
        )
        .await
        .expect_err("verify scope must block account key writes");
        assert!(matches!(blocked, TransportError::PermissionDenied(_)));
        assert_eq!(transport.writes.len(), 1);
        let blocked_passkey = guarded_write(
            &mut transport,
            LabScope::verify_only(),
            PASSKEY_UUID,
            &[0_u8; 16],
            WriteKind::WithResponse,
        )
        .await
        .expect_err("verify scope must block passkey writes");
        assert!(matches!(
            blocked_passkey,
            TransportError::PermissionDenied(_)
        ));
        assert_eq!(transport.writes.len(), 1);
        simulator.shutdown().await;
    }

    #[tokio::test]
    async fn lab_chain_scope_writes_kbp_passkey_and_one_account_key_block() {
        let simulator = start_simulator(SimMode::RequiresBond)
            .await
            .expect("simulator");
        let target = TargetInfo::new(&simulator.device_address, "public").expect("target");
        let model = simulated_model_material(simulator.model_id, simulator.public_key_xy);
        let input = EngineInput {
            kind: RunKind::LabChain,
            target,
            model: Some(model),
            advertised_model_id: Some(simulator.model_id),
            advertised_pairing_mode: false,
        };
        let mut transport = RecordingTransport::new(TcpGattTransport::new(simulator.socket_addr));
        let outcome = run_engine(
            &mut transport,
            &input,
            LabScope::lab_chain(),
            &fast_timeouts(),
            &CancelFlag::new(),
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Completed);
        let uuids: Vec<&str> = transport
            .writes
            .iter()
            .map(|(uuid, _)| uuid.as_str())
            .collect();
        assert_eq!(uuids, vec![KBP_UUID, PASSKEY_UUID, ACCOUNT_KEY_UUID]);
        assert_eq!(transport.writes[1].1, 16);
        assert_eq!(transport.writes[2].1, 16);
        assert_eq!(transport.pairs, 1);
        assert_eq!(transport.confirmations, vec![true]);
        simulator.shutdown().await;
    }
}

use serde::Serialize;

use crate::ble::crypto::bytes_to_mac;
use crate::ble::engine::mask_mac;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingRejection {
    WrongDevice,
    InvalidPasskey,
}

impl PairingRejection {
    pub fn as_str(self) -> &'static str {
        match self {
            PairingRejection::WrongDevice => {
                "agent rejected pairing for a device other than the lab target"
            }
            PairingRejection::InvalidPasskey => "agent rejected an invalid six-digit passkey",
        }
    }
}

pub fn normalize_device_address(value: &str) -> Option<String> {
    let cleaned: String = value
        .chars()
        .filter(|character| !matches!(character, ':' | '-' | '_' | ' '))
        .collect();
    if cleaned.len() != 12
        || !cleaned
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    let mut bytes = [0_u8; 6];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&cleaned[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes_to_mac(&bytes))
}

pub fn validate_pairing_confirmation(
    target: &str,
    requested_device: &str,
    passkey: u32,
) -> Result<(), PairingRejection> {
    let Some(target) = normalize_device_address(target) else {
        return Err(PairingRejection::WrongDevice);
    };
    let Some(requested) = normalize_device_address(requested_device) else {
        return Err(PairingRejection::WrongDevice);
    };
    if target != requested {
        return Err(PairingRejection::WrongDevice);
    }
    if passkey > 999_999 {
        return Err(PairingRejection::InvalidPasskey);
    }
    Ok(())
}

pub fn same_device(target: &str, candidate: &str) -> bool {
    match (
        normalize_device_address(target),
        normalize_device_address(candidate),
    ) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

pub fn masked_target(target: &str) -> String {
    normalize_device_address(target)
        .map(|value| mask_mac(&value))
        .unwrap_or_else(|| "**:**:**:**:**:**".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PairingState {
    target: String,
    passkey: Option<u32>,
    confirmed: bool,
    rejected: usize,
}

impl PairingState {
    pub fn new(target: &str) -> Self {
        Self {
            target: normalize_device_address(target).unwrap_or_default(),
            ..Self::default()
        }
    }

    pub fn on_confirmation(
        &mut self,
        requested_device: &str,
        passkey: u32,
    ) -> Result<u32, PairingRejection> {
        validate_pairing_confirmation(&self.target, requested_device, passkey)?;
        self.passkey = Some(passkey);
        Ok(passkey)
    }

    pub fn on_confirmation_decision(&mut self, accept: bool) {
        if self.passkey.is_some() {
            self.confirmed = accept;
            if !accept {
                self.passkey = None;
            }
        }
    }

    pub fn on_non_confirmation_request(&mut self) {
        self.rejected += 1;
        self.passkey = None;
        self.confirmed = false;
    }

    pub fn confirmed(&self) -> bool {
        self.confirmed
    }

    pub fn rejected_count(&self) -> usize {
        self.rejected
    }

    pub fn clear(&mut self) {
        self.passkey = None;
        self.confirmed = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_agent_only_confirms_the_lab_target_with_a_six_digit_passkey() {
        let mut state = PairingState::new("aa:bb:cc:dd:ee:ff");
        assert_eq!(
            state.on_confirmation("AA:BB:CC:DD:EE:FF", 123_456),
            Ok(123_456)
        );
        state.on_confirmation_decision(true);
        assert!(state.confirmed());
        assert_eq!(
            state.on_confirmation("11:22:33:44:55:66", 123_456),
            Err(PairingRejection::WrongDevice)
        );
        assert_eq!(
            state.on_confirmation("AA:BB:CC:DD:EE:FF", 1_000_000),
            Err(PairingRejection::InvalidPasskey)
        );
        state.on_non_confirmation_request();
        assert_eq!(state.rejected_count(), 1);
        assert!(!state.confirmed());
        assert!(validate_pairing_confirmation("bad", "AA:BB:CC:DD:EE:FF", 1).is_err());
        assert!(same_device("AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff"));
        assert!(!same_device("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:00"));
        assert_eq!(masked_target("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:**:**:**");
    }
}

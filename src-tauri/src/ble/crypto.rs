use std::fmt;

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoError(pub String);

impl CryptoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl std::error::Error for CryptoError {}

pub struct SessionKey([u8; 16]);

impl SessionKey {
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionKey(redacted)")
    }
}

pub struct AccountKey([u8; 16]);

impl AccountKey {
    pub fn generate() -> Self {
        let mut bytes = [0_u8; 16];
        OsRng.fill_bytes(&mut bytes[1..]);
        bytes[0] = 0x04;
        Self(bytes)
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, CryptoError> {
        if bytes[0] != 0x04 && bytes[0] != 0xff {
            return Err(CryptoError::new(
                "account key plaintext must start with 0x04 or 0xFF",
            ));
        }
        Ok(Self(bytes))
    }

    fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Drop for AccountKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for AccountKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccountKey(redacted)")
    }
}

pub struct EphemeralKey {
    secret: SecretKey,
}

impl EphemeralKey {
    pub fn generate() -> Self {
        Self {
            secret: SecretKey::random(&mut OsRng),
        }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let secret = SecretKey::from_slice(bytes)
            .map_err(|_| CryptoError::new("ephemeral P-256 private key is invalid"))?;
        Ok(Self { secret })
    }

    pub fn public_xy(&self) -> Result<[u8; 64], CryptoError> {
        public_xy(&self.secret)
    }

    pub fn derive_session_key(
        &self,
        peer_public_xy: &[u8; 64],
    ) -> Result<(SessionKey, [u8; 64]), CryptoError> {
        let shared = shared_secret_x(&self.secret, peer_public_xy)?;
        let key = kdf_session_key(&shared);
        let own_public = public_xy(&self.secret)?;
        Ok((key, own_public))
    }
}

impl fmt::Debug for EphemeralKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EphemeralKey(redacted)")
    }
}

pub(crate) fn public_key_from_xy(peer_xy: &[u8; 64]) -> Result<PublicKey, CryptoError> {
    let mut sec1 = [0_u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(peer_xy);
    PublicKey::from_sec1_bytes(&sec1)
        .map_err(|_| CryptoError::new("public key is not a valid P-256 point"))
}

pub(crate) fn public_xy(secret: &SecretKey) -> Result<[u8; 64], CryptoError> {
    let encoded = secret.public_key().to_encoded_point(false);
    let bytes = encoded.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(CryptoError::new("failed to encode P-256 public key"));
    }
    let mut out = [0_u8; 64];
    out.copy_from_slice(&bytes[1..]);
    Ok(out)
}

pub(crate) fn shared_secret_x(
    secret: &SecretKey,
    peer_xy: &[u8; 64],
) -> Result<[u8; 32], CryptoError> {
    let peer = public_key_from_xy(peer_xy)?;
    let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let mut out = [0_u8; 32];
    out.copy_from_slice(shared.raw_secret_bytes().as_slice());
    Ok(out)
}

pub(crate) fn kdf_session_key(shared_secret: &[u8; 32]) -> SessionKey {
    let digest = Sha256::digest(shared_secret);
    let mut key = [0_u8; 16];
    key.copy_from_slice(&digest[..16]);
    SessionKey(key)
}

pub(crate) fn derive_session_key(
    secret: &SecretKey,
    peer_public_xy: &[u8; 64],
) -> Result<SessionKey, CryptoError> {
    let mut shared = shared_secret_x(secret, peer_public_xy)?;
    let key = kdf_session_key(&shared);
    shared.zeroize();
    Ok(key)
}

fn aes_cipher(key: &SessionKey) -> Aes128 {
    let key_bytes = aes::cipher::Key::<Aes128>::clone_from_slice(key.as_bytes());
    Aes128::new(&key_bytes)
}

pub(crate) fn aes_encrypt_block(key: &SessionKey, block: &[u8; 16]) -> [u8; 16] {
    let cipher = aes_cipher(key);
    let mut buffer = aes::Block::clone_from_slice(block);
    cipher.encrypt_block(&mut buffer);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&buffer);
    out
}

pub(crate) fn aes_decrypt_block(key: &SessionKey, block: &[u8; 16]) -> [u8; 16] {
    let cipher = aes_cipher(key);
    let mut buffer = aes::Block::clone_from_slice(block);
    cipher.decrypt_block(&mut buffer);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&buffer);
    out
}

pub fn mac_to_bytes(address: &str) -> Result<[u8; 6], CryptoError> {
    let parts: Vec<&str> = address.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(CryptoError::new(
            "address must have six colon-separated octets",
        ));
    }
    let mut out = [0_u8; 6];
    for (index, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(CryptoError::new("address octet must have two hex digits"));
        }
        out[index] = u8::from_str_radix(part, 16)
            .map_err(|_| CryptoError::new("address contains a non-hex octet"))?;
    }
    Ok(out)
}

pub fn bytes_to_mac(bytes: &[u8; 6]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn address_is_valid(bytes: &[u8; 6]) -> bool {
    *bytes != [0_u8; 6] && *bytes != [0xff_u8; 6]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbpRequestPlain {
    pub flags: u8,
    pub provider_address: [u8; 6],
    pub salt: [u8; 8],
}

pub fn build_initial_kbp_request(
    key: &SessionKey,
    provider_address: [u8; 6],
    salt: [u8; 8],
    seeker_public_xy: &[u8; 64],
) -> Vec<u8> {
    let mut plaintext = [0_u8; 16];
    plaintext[0] = 0x00;
    plaintext[1] = 0x00;
    plaintext[2..8].copy_from_slice(&provider_address);
    plaintext[8..16].copy_from_slice(&salt);
    let encrypted = aes_encrypt_block(key, &plaintext);
    plaintext.zeroize();
    let mut request = Vec::with_capacity(80);
    request.extend_from_slice(&encrypted);
    request.extend_from_slice(seeker_public_xy);
    request
}

pub fn open_initial_kbp_request(
    key: &SessionKey,
    encrypted: &[u8],
) -> Result<KbpRequestPlain, CryptoError> {
    if encrypted.len() != 16 {
        return Err(CryptoError::new("KBP request block must be 16 bytes"));
    }
    let mut block = [0_u8; 16];
    block.copy_from_slice(encrypted);
    let mut plaintext = aes_decrypt_block(key, &block);
    block.zeroize();
    let result = if plaintext[0] != 0x00 {
        Err(CryptoError::new("KBP request message type is not 0x00"))
    } else if plaintext[1] != 0x00 {
        Err(CryptoError::new(
            "KBP request flags with a seeker address are not accepted by this probe",
        ))
    } else {
        let mut provider_address = [0_u8; 6];
        provider_address.copy_from_slice(&plaintext[2..8]);
        if !address_is_valid(&provider_address) {
            return Err(CryptoError::new("KBP request provider address is invalid"));
        }
        let mut salt = [0_u8; 8];
        salt.copy_from_slice(&plaintext[8..16]);
        Ok(KbpRequestPlain {
            flags: plaintext[1],
            provider_address,
            salt,
        })
    };
    plaintext.zeroize();
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KbpResponse {
    Basic {
        provider_address: [u8; 6],
        salt: [u8; 9],
    },
    Extended {
        flags: u8,
        addresses: Vec<[u8; 6]>,
        salt: Vec<u8>,
    },
}

impl KbpResponse {
    pub fn primary_address(&self) -> &[u8; 6] {
        match self {
            KbpResponse::Basic {
                provider_address, ..
            } => provider_address,
            KbpResponse::Extended { addresses, .. } => &addresses[0],
        }
    }
}

pub fn decrypt_kbp_response(
    key: &SessionKey,
    encrypted: &[u8],
) -> Result<KbpResponse, CryptoError> {
    if encrypted.len() != 16 {
        return Err(CryptoError::new("KBP response block must be 16 bytes"));
    }
    let mut block = [0_u8; 16];
    block.copy_from_slice(encrypted);
    let mut plaintext = aes_decrypt_block(key, &block);
    block.zeroize();
    let outcome = match plaintext[0] {
        0x01 => {
            let mut provider_address = [0_u8; 6];
            provider_address.copy_from_slice(&plaintext[1..7]);
            if !address_is_valid(&provider_address) {
                Err(CryptoError::new(
                    "KBP response address is all zero or all FF",
                ))
            } else {
                let mut salt = [0_u8; 9];
                salt.copy_from_slice(&plaintext[7..16]);
                Ok(KbpResponse::Basic {
                    provider_address,
                    salt,
                })
            }
        }
        0x02 => {
            let flags = plaintext[1];
            let count = plaintext[2];
            match count {
                1 => {
                    let mut address = [0_u8; 6];
                    address.copy_from_slice(&plaintext[3..9]);
                    if !address_is_valid(&address) {
                        Err(CryptoError::new(
                            "KBP extended response address is all zero or all FF",
                        ))
                    } else {
                        let mut salt = [0_u8; 7];
                        salt.copy_from_slice(&plaintext[9..16]);
                        Ok(KbpResponse::Extended {
                            flags,
                            addresses: vec![address],
                            salt: salt.to_vec(),
                        })
                    }
                }
                2 => {
                    let mut first = [0_u8; 6];
                    first.copy_from_slice(&plaintext[3..9]);
                    let mut second = [0_u8; 6];
                    second.copy_from_slice(&plaintext[9..15]);
                    if !address_is_valid(&first) || !address_is_valid(&second) {
                        Err(CryptoError::new(
                            "KBP extended response address is all zero or all FF",
                        ))
                    } else {
                        Ok(KbpResponse::Extended {
                            flags,
                            addresses: vec![first, second],
                            salt: vec![plaintext[15]],
                        })
                    }
                }
                _ => Err(CryptoError::new(
                    "KBP extended response address count must be 1 or 2",
                )),
            }
        }
        _ => Err(CryptoError::new(
            "KBP response message type is not 0x01 or 0x02",
        )),
    };
    plaintext.zeroize();
    outcome
}

pub fn encrypt_kbp_basic_response(
    key: &SessionKey,
    provider_address: [u8; 6],
    salt: [u8; 9],
) -> [u8; 16] {
    let mut plaintext = [0_u8; 16];
    plaintext[0] = 0x01;
    plaintext[1..7].copy_from_slice(&provider_address);
    plaintext[7..16].copy_from_slice(&salt);
    let encrypted = aes_encrypt_block(key, &plaintext);
    plaintext.zeroize();
    encrypted
}

pub fn encrypt_kbp_extended_response(
    key: &SessionKey,
    flags: u8,
    addresses: &[[u8; 6]],
    salt: &[u8],
) -> Result<[u8; 16], CryptoError> {
    if addresses.is_empty() || addresses.len() > 2 {
        return Err(CryptoError::new(
            "extended response needs one or two addresses",
        ));
    }
    let salt_length = if addresses.len() == 1 { 7 } else { 1 };
    if salt.len() != salt_length {
        return Err(CryptoError::new("extended response salt length is invalid"));
    }
    if addresses.iter().any(|address| !address_is_valid(address)) {
        return Err(CryptoError::new(
            "extended response address is all zero or all FF",
        ));
    }
    let mut plaintext = [0_u8; 16];
    plaintext[0] = 0x02;
    plaintext[1] = flags;
    plaintext[2] = addresses.len() as u8;
    plaintext[3..9].copy_from_slice(&addresses[0]);
    if addresses.len() == 2 {
        plaintext[9..15].copy_from_slice(&addresses[1]);
        plaintext[15] = salt[0];
    } else {
        plaintext[9..16].copy_from_slice(salt);
    }
    let encrypted = aes_encrypt_block(key, &plaintext);
    plaintext.zeroize();
    Ok(encrypted)
}

pub const PASSKEY_SEEKER: u8 = 0x02;
pub const PASSKEY_PROVIDER: u8 = 0x03;

pub fn build_passkey_block(
    key: &SessionKey,
    block_type: u8,
    passkey: u32,
    salt: [u8; 12],
) -> Result<[u8; 16], CryptoError> {
    if block_type != PASSKEY_SEEKER && block_type != PASSKEY_PROVIDER {
        return Err(CryptoError::new("passkey block type must be 0x02 or 0x03"));
    }
    if passkey > 999_999 {
        return Err(CryptoError::new("passkey must be a six-digit code"));
    }
    let mut plaintext = [0_u8; 16];
    plaintext[0] = block_type;
    plaintext[1] = ((passkey >> 16) & 0xff) as u8;
    plaintext[2] = ((passkey >> 8) & 0xff) as u8;
    plaintext[3] = (passkey & 0xff) as u8;
    plaintext[4..16].copy_from_slice(&salt);
    let encrypted = aes_encrypt_block(key, &plaintext);
    plaintext.zeroize();
    Ok(encrypted)
}

pub fn decrypt_passkey_block(
    key: &SessionKey,
    encrypted: &[u8],
) -> Result<(u8, u32, [u8; 12]), CryptoError> {
    if encrypted.len() != 16 {
        return Err(CryptoError::new("passkey block must be 16 bytes"));
    }
    let mut block = [0_u8; 16];
    block.copy_from_slice(encrypted);
    let mut plaintext = aes_decrypt_block(key, &block);
    block.zeroize();
    let outcome = if plaintext[0] != PASSKEY_SEEKER && plaintext[0] != PASSKEY_PROVIDER {
        Err(CryptoError::new("passkey block type must be 0x02 or 0x03"))
    } else {
        let passkey = (u32::from(plaintext[1]) << 16)
            | (u32::from(plaintext[2]) << 8)
            | u32::from(plaintext[3]);
        if passkey > 999_999 {
            Err(CryptoError::new("passkey is not a six-digit code"))
        } else {
            let mut salt = [0_u8; 12];
            salt.copy_from_slice(&plaintext[4..16]);
            Ok((plaintext[0], passkey, salt))
        }
    };
    plaintext.zeroize();
    outcome
}

pub fn build_account_key_block(key: &SessionKey, account_key: &AccountKey) -> [u8; 16] {
    aes_encrypt_block(key, account_key.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountKeyBlockKind {
    Stored,
    Temporary,
}

pub fn open_account_key_block(
    key: &SessionKey,
    encrypted: &[u8],
) -> Result<AccountKeyBlockKind, CryptoError> {
    if encrypted.len() != 16 {
        return Err(CryptoError::new("account key block must be 16 bytes"));
    }
    let mut block = [0_u8; 16];
    block.copy_from_slice(encrypted);
    let mut plaintext = aes_decrypt_block(key, &block);
    block.zeroize();
    let kind = match plaintext[0] {
        0x04 => Ok(AccountKeyBlockKind::Stored),
        0xff => Ok(AccountKeyBlockKind::Temporary),
        _ => Err(CryptoError::new(
            "account key plaintext does not start with 0x04 or 0xFF",
        )),
    };
    plaintext.zeroize();
    kind
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::adv::hex_decode;

    fn hex32(text: &str) -> [u8; 32] {
        let bytes = hex_decode(text).expect("hex");
        let mut out = [0_u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    fn hex16(text: &str) -> [u8; 16] {
        let bytes = hex_decode(text).expect("hex");
        let mut out = [0_u8; 16];
        out.copy_from_slice(&bytes);
        out
    }

    #[test]
    fn google_sha256_aes_and_ecdh_vectors_match() {
        let digest = Sha256::digest([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "bb000ddd92a0a2a346f0b531f278af06e370f86932ccafccc892d68d350f80f8"
        );

        let key = SessionKey::from_bytes(hex16("a0baf0bb951ff7b6cf5e3f4561c3321d"));
        let plaintext = hex16("f30f4e786c59a7bbf3873b5a49ba97ea");
        assert_eq!(
            aes_encrypt_block(&key, &plaintext),
            hex16("ac9a16f0953a3f223dd10cf536e09e9c")
        );
        assert_eq!(
            aes_decrypt_block(&key, &hex16("ac9a16f0953a3f223dd10cf536e09e9c")),
            plaintext
        );

        let bob_private = hex32("02b437b0edd6bbd429064a4e529fcbf1c48d0d624924d592274b7ed81193d763");
        let alice_private =
            hex32("d75e54c77d762489e57cfa923743f16777a4283d99800bac5558483893e5b06d");
        let expected_shared =
            hex32("9dade4f86ac3488bbac2ac34b5fe68a0ee5a6706f543d9061ad57889498ae6ba");
        let bob_public_full = hex_decode("f7d496a62eca416351540aa343bc690a6109f551500666b83b1251fb84fa2860795ebd63d3b8836f44a9a3e28bb34017e015f5979305d849fdf8de10123b61d2").expect("bob pub");
        let alice_public_full = hex_decode("36ac682c508215668fbefe247d01d5eb96e6318e855b2d64b5195d38ee7e37be1838c0b948c3f75520e07e70f07291419ace2d28143c5adb2dbd98ee3c8e4fbf").expect("alice pub");
        let mut bob_xy = [0_u8; 64];
        bob_xy.copy_from_slice(&bob_public_full);
        let mut alice_xy = [0_u8; 64];
        alice_xy.copy_from_slice(&alice_public_full);
        let bob_secret = SecretKey::from_slice(&bob_private).expect("bob key");
        let alice_secret = SecretKey::from_slice(&alice_private).expect("alice key");
        let shared_alice = shared_secret_x(&alice_secret, &bob_xy).expect("alice shared");
        let shared_bob = shared_secret_x(&bob_secret, &alice_xy).expect("bob shared");
        assert_eq!(shared_alice, expected_shared);
        assert_eq!(shared_bob, expected_shared);
        let session_key = kdf_session_key(&expected_shared);
        assert_eq!(
            session_key.as_bytes(),
            &hex16("b07f1f17c236cbd33523c515f350ae57")
        );
        let ephemeral = EphemeralKey::from_bytes(&alice_private).expect("ephemeral");
        assert_eq!(ephemeral.public_xy().expect("public"), alice_xy);
        let (derived, public) = ephemeral.derive_session_key(&bob_xy).expect("derive");
        assert_eq!(derived.as_bytes(), session_key.as_bytes());
        assert_eq!(public, alice_xy);
    }

    #[test]
    fn kbp_initial_request_round_trips_and_validates_provider_address() {
        let seeker = EphemeralKey::generate();
        let provider = EphemeralKey::generate();
        let provider_public = provider.public_xy().expect("provider public");
        let (seeker_key, seeker_public) = seeker
            .derive_session_key(&provider_public)
            .expect("seeker key");
        let provider_key = {
            let provider_secret =
                SecretKey::from_slice(&provider.secret.to_bytes()).expect("secret");
            derive_session_key(&provider_secret, &seeker_public).expect("provider key")
        };
        assert_eq!(seeker_key.as_bytes(), provider_key.as_bytes());

        let address = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let request = build_initial_kbp_request(&seeker_key, address, salt, &seeker_public);
        assert_eq!(request.len(), 80);
        let opened = open_initial_kbp_request(&provider_key, &request[..16]).expect("open");
        assert_eq!(opened.flags, 0);
        assert_eq!(opened.provider_address, address);
        assert_eq!(opened.salt, salt);

        let wrong = SessionKey::from_bytes([9_u8; 16]);
        assert!(open_initial_kbp_request(&wrong, &request[..16]).is_err());
        assert!(open_initial_kbp_request(&provider_key, &request[..15]).is_err());
    }

    #[test]
    fn kbp_basic_and_extended_responses_round_trip_and_reject_invalid_shapes() {
        let key = SessionKey::from_bytes([7_u8; 16]);
        let address = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let basic = encrypt_kbp_basic_response(&key, address, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let parsed = decrypt_kbp_response(&key, &basic).expect("basic response");
        assert_eq!(
            parsed,
            KbpResponse::Basic {
                provider_address: address,
                salt: [1, 2, 3, 4, 5, 6, 7, 8, 9],
            }
        );
        assert_eq!(parsed.primary_address(), &address);

        let second = [0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc];
        let extended = encrypt_kbp_extended_response(&key, 0x02, &[address, second], &[0x55])
            .expect("extended two");
        let parsed = decrypt_kbp_response(&key, &extended).expect("extended parse");
        assert_eq!(
            parsed,
            KbpResponse::Extended {
                flags: 0x02,
                addresses: vec![address, second],
                salt: vec![0x55],
            }
        );
        let one = encrypt_kbp_extended_response(&key, 0x00, &[address], &[1, 2, 3, 4, 5, 6, 7])
            .expect("extended one");
        assert!(matches!(
            decrypt_kbp_response(&key, &one).expect("parse one"),
            KbpResponse::Extended { addresses, .. } if addresses == vec![address]
        ));
        assert!(encrypt_kbp_extended_response(&key, 0, &[], &[]).is_err());
        assert!(encrypt_kbp_extended_response(&key, 0, &[address], &[1, 2]).is_err());
        assert!(encrypt_kbp_extended_response(&key, 0, &[[0_u8; 6]], &[0; 7]).is_err());

        let mut plaintext = [0_u8; 16];
        plaintext[0] = 0x01;
        plaintext[1..7].copy_from_slice(&[0_u8; 6]);
        let encrypted_zero = aes_encrypt_block(&key, &plaintext);
        assert!(decrypt_kbp_response(&key, &encrypted_zero).is_err());

        let mut bad_count = [0_u8; 16];
        bad_count[0] = 0x02;
        bad_count[2] = 3;
        let encrypted_bad = aes_encrypt_block(&key, &bad_count);
        assert!(decrypt_kbp_response(&key, &encrypted_bad).is_err());
        assert!(decrypt_kbp_response(&key, &[0_u8; 15]).is_err());
        let wrong = SessionKey::from_bytes([8_u8; 16]);
        assert!(decrypt_kbp_response(&wrong, &basic).is_err());
    }

    #[test]
    fn passkey_and_account_key_blocks_validate_type_and_lengths() {
        let key = SessionKey::from_bytes([0x33_u8; 16]);
        let salt = [9_u8; 12];
        let block = build_passkey_block(&key, PASSKEY_SEEKER, 123456, salt).expect("passkey");
        assert_eq!(
            decrypt_passkey_block(&key, &block).expect("decrypt"),
            (PASSKEY_SEEKER, 123456, salt)
        );
        let provider_block =
            build_passkey_block(&key, PASSKEY_PROVIDER, 654321, salt).expect("provider");
        assert_eq!(
            decrypt_passkey_block(&key, &provider_block)
                .expect("decrypt provider")
                .1,
            654321
        );
        assert!(build_passkey_block(&key, 0x01, 123456, salt).is_err());
        assert!(build_passkey_block(&key, PASSKEY_SEEKER, 1_000_000, salt).is_err());
        assert!(decrypt_passkey_block(&key, &[0_u8; 8]).is_err());

        let account_key = AccountKey::from_bytes([
            0x04, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e,
        ])
        .expect("fixed account key");
        let encrypted = build_account_key_block(&key, &account_key);
        assert_eq!(
            open_account_key_block(&key, &encrypted).expect("open account"),
            AccountKeyBlockKind::Stored
        );
        let temporary = AccountKey::from_bytes([0xff; 16]).expect("temporary");
        let encrypted_temp = build_account_key_block(&key, &temporary);
        assert_eq!(
            open_account_key_block(&key, &encrypted_temp).expect("open temp"),
            AccountKeyBlockKind::Temporary
        );
        assert!(AccountKey::from_bytes([0x01; 16]).is_err());
        assert!(open_account_key_block(&SessionKey::from_bytes([0x44; 16]), &encrypted).is_err());
        assert!(open_account_key_block(&key, &encrypted[..15]).is_err());
        assert!(format!("{key:?}").contains("redacted"));
        assert!(format!("{account_key:?}").contains("redacted"));
    }

    #[test]
    fn invalid_curve_points_and_malformed_addresses_are_rejected() {
        let invalid_xy = [0_u8; 64];
        assert!(public_key_from_xy(&invalid_xy).is_err());
        assert!(mac_to_bytes("AA:BB:CC").is_err());
        assert!(mac_to_bytes("AA:BB:CC:DD:EE:GG").is_err());
        let parsed = mac_to_bytes("aa:bb:cc:dd:ee:ff").expect("mac");
        assert_eq!(bytes_to_mac(&parsed), "AA:BB:CC:DD:EE:FF");
    }
}

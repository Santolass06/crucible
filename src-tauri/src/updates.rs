use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AppError;
use crate::storage::now_millis;

pub const UPDATE_ENVELOPE_SCHEMA: &str = "crucible.signed-update/v1";
pub const RELEASE_MANIFEST_SCHEMA: &str = "crucible.release/v1";
pub const CVE_PACK_UPDATE_SCHEMA: &str = "crucible.cve-pack-update/v1";
pub const UPDATE_PUBLIC_KEY_HEX: &str =
    "19f2e1f68d653eb7007eeaa5133fc5c5558e148e3b9fdd2bc2073166ce8a93b2";
pub const RELEASE_MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/Santolass06/crucible/main/packaging/update/release.json";
pub const RELEASE_ASSET_PREFIX: &str = "https://github.com/Santolass06/crucible/releases/download/";
pub const MAX_CVE_UPDATE_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CVE_UPDATE_PAYLOAD_BYTES: usize = 1024 * 1024;
pub const MAX_RELEASE_ENVELOPE_BYTES: usize = 128 * 1024;
pub const MAX_RELEASE_MANIFEST_BYTES: usize = 32 * 1024;
const MAX_NOTES_CHARS: usize = 8000;
const MAX_ASSETS: usize = 8;
const MAX_URL_CHARS: usize = 2048;
const MAX_ASSET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const RELEASE_CURL_PATIENCE: Duration = Duration::from_secs(25);
const RELEASE_CURL_OUTPUT_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignedEnvelope {
    schema: String,
    payload: String,
    payload_sha256: String,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    pub payload: Vec<u8>,
    pub payload_sha256: String,
    pub signature: String,
    pub signer_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReleaseManifest {
    schema: String,
    version: String,
    published_at: String,
    notes: String,
    assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReleaseAsset {
    name: String,
    url: String,
    sha256: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateAsset {
    pub name: String,
    pub url: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateView {
    pub current_version: String,
    pub latest_version: String,
    pub newer: bool,
    pub published_at: String,
    pub notes: String,
    pub assets: Vec<AppUpdateAsset>,
    pub signer_fingerprint: String,
    pub manifest_sha256: String,
    pub checked_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CveUpdateSigner {
    pub public_key: String,
    pub fingerprint: String,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn hex_decode_32(value: &str) -> Result<[u8; 32], AppError> {
    if value.len() != 64 {
        return Err(AppError::invalid("expected 32 hex-encoded bytes"));
    }
    let mut output = [0u8; 32];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text =
            std::str::from_utf8(chunk).map_err(|_| AppError::invalid("invalid hex string"))?;
        output[index] =
            u8::from_str_radix(text, 16).map_err(|_| AppError::invalid("invalid hex string"))?;
    }
    Ok(output)
}

pub fn hex_decode_64(value: &str) -> Result<[u8; 64], AppError> {
    if value.len() != 128 {
        return Err(AppError::invalid("expected 64 hex-encoded bytes"));
    }
    let mut output = [0u8; 64];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text =
            std::str::from_utf8(chunk).map_err(|_| AppError::invalid("invalid hex string"))?;
        output[index] =
            u8::from_str_radix(text, 16).map_err(|_| AppError::invalid("invalid hex string"))?;
    }
    Ok(output)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

pub fn signer_fingerprint(public_key_hex: &str) -> Result<String, AppError> {
    let bytes = hex_decode_32(public_key_hex)?;
    Ok(sha256_hex(&bytes)[..16].to_string())
}

pub fn update_signer() -> Result<CveUpdateSigner, AppError> {
    Ok(CveUpdateSigner {
        public_key: UPDATE_PUBLIC_KEY_HEX.to_string(),
        fingerprint: signer_fingerprint(UPDATE_PUBLIC_KEY_HEX)?,
    })
}

pub fn verify_signed_payload(
    envelope_bytes: &[u8],
    expected_schema: &str,
    verifying_key_hex: &str,
    max_envelope_bytes: usize,
    max_payload_bytes: usize,
) -> Result<VerifiedEnvelope, AppError> {
    if envelope_bytes.is_empty() || envelope_bytes.len() > max_envelope_bytes {
        return Err(AppError::invalid(format!(
            "signed update envelope must be 1 to {max_envelope_bytes} bytes"
        )));
    }
    let text = std::str::from_utf8(envelope_bytes)
        .map_err(|_| AppError::invalid("signed update envelope is not UTF-8"))?;
    let envelope: SignedEnvelope = serde_json::from_str(text)
        .map_err(|error| AppError::invalid(format!("invalid signed update envelope: {error}")))?;
    if envelope.schema != expected_schema {
        return Err(AppError::invalid(format!(
            "signed update schema must be {expected_schema}"
        )));
    }
    let payload = STANDARD
        .decode(envelope.payload.as_bytes())
        .map_err(|_| AppError::invalid("signed update payload is not valid base64"))?;
    if payload.is_empty() || payload.len() > max_payload_bytes {
        return Err(AppError::invalid(format!(
            "signed update payload must be 1 to {max_payload_bytes} bytes"
        )));
    }
    let computed_digest = sha256_hex(&payload);
    if !envelope
        .payload_sha256
        .eq_ignore_ascii_case(&computed_digest)
    {
        return Err(AppError::invalid(
            "signed update payload digest does not match",
        ));
    }
    let key_bytes = hex_decode_32(verifying_key_hex)
        .map_err(|_| AppError::invalid("update verifying key is invalid"))?;
    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| AppError::invalid("update verifying key is invalid"))?;
    let signature_bytes = hex_decode_64(&envelope.signature)
        .map_err(|_| AppError::invalid("update signature must be 64 hex-encoded bytes"))?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key
        .verify(&payload, &signature)
        .map_err(|_| AppError::invalid("signed update signature is invalid"))?;
    Ok(VerifiedEnvelope {
        payload_sha256: computed_digest,
        payload,
        signature: hex_encode(&signature_bytes),
        signer_fingerprint: signer_fingerprint(verifying_key_hex)?,
    })
}

pub fn verify_pinned_payload_signature(
    payload: &[u8],
    signature_hex: &str,
) -> Result<String, AppError> {
    verify_payload_signature(payload, signature_hex, UPDATE_PUBLIC_KEY_HEX)
}

pub(crate) fn verify_payload_signature(
    payload: &[u8],
    signature_hex: &str,
    verifying_key_hex: &str,
) -> Result<String, AppError> {
    let key_bytes = hex_decode_32(verifying_key_hex)
        .map_err(|_| AppError::invalid("update verifying key is invalid"))?;
    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| AppError::invalid("update verifying key is invalid"))?;
    let signature_bytes = hex_decode_64(signature_hex)
        .map_err(|_| AppError::invalid("update signature must be 64 hex-encoded bytes"))?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key
        .verify(payload, &signature)
        .map_err(|_| AppError::invalid("signed update signature is invalid"))?;
    signer_fingerprint(verifying_key_hex)
}

pub fn verify_pinned_payload(
    envelope_bytes: &[u8],
    expected_schema: &str,
    max_envelope_bytes: usize,
    max_payload_bytes: usize,
) -> Result<VerifiedEnvelope, AppError> {
    verify_signed_payload(
        envelope_bytes,
        expected_schema,
        UPDATE_PUBLIC_KEY_HEX,
        max_envelope_bytes,
        max_payload_bytes,
    )
}

fn validate_release_manifest(
    manifest: &ReleaseManifest,
    current_version: &str,
) -> Result<(), AppError> {
    if manifest.schema != RELEASE_MANIFEST_SCHEMA {
        return Err(AppError::invalid(format!(
            "release manifest schema must be {RELEASE_MANIFEST_SCHEMA}"
        )));
    }
    validate_version("release version", &manifest.version)?;
    validate_date("release date", &manifest.published_at)?;
    if manifest.notes.trim().is_empty()
        || manifest.notes.chars().count() > MAX_NOTES_CHARS
        || manifest
            .notes
            .chars()
            .any(|character| character != '\n' && character.is_control())
    {
        return Err(AppError::invalid("release notes are invalid"));
    }
    if manifest.assets.is_empty() || manifest.assets.len() > MAX_ASSETS {
        return Err(AppError::invalid(format!(
            "release assets must contain 1 to {MAX_ASSETS} items"
        )));
    }
    let mut names = std::collections::HashSet::new();
    for asset in &manifest.assets {
        if asset.name.is_empty()
            || asset.name.len() > 128
            || asset.name.starts_with('.')
            || asset.name.contains("..")
            || !asset.name.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
            })
        {
            return Err(AppError::invalid("release asset name is invalid"));
        }
        if !names.insert(asset.name.as_str()) {
            return Err(AppError::invalid(format!(
                "duplicate release asset name {}",
                asset.name
            )));
        }
        if asset.url.len() > MAX_URL_CHARS
            || asset
                .url
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
            || !asset.url.starts_with(RELEASE_ASSET_PREFIX)
            || asset.url.contains('@')
            || asset.url.contains('?')
            || asset.url.contains('#')
        {
            return Err(AppError::invalid(format!(
                "release asset URL is invalid: {}",
                asset.name
            )));
        }
        if asset.sha256.len() != 64
            || !asset
                .sha256
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(AppError::invalid(format!(
                "release asset checksum is invalid: {}",
                asset.name
            )));
        }
        if asset.size_bytes == 0 || asset.size_bytes > MAX_ASSET_BYTES {
            return Err(AppError::invalid(format!(
                "release asset size is invalid: {}",
                asset.name
            )));
        }
    }
    if compare_versions(current_version, &manifest.version).is_err() {
        return Err(AppError::invalid(
            "current application version is not comparable",
        ));
    }
    Ok(())
}

pub fn parse_release_envelope(
    envelope_bytes: &[u8],
    verifying_key_hex: &str,
    current_version: &str,
    checked_at: i64,
) -> Result<AppUpdateView, AppError> {
    let verified = verify_signed_payload(
        envelope_bytes,
        RELEASE_MANIFEST_SCHEMA,
        verifying_key_hex,
        MAX_RELEASE_ENVELOPE_BYTES,
        MAX_RELEASE_MANIFEST_BYTES,
    )?;
    let manifest: ReleaseManifest = serde_json::from_slice(&verified.payload)
        .map_err(|error| AppError::invalid(format!("invalid release manifest: {error}")))?;
    validate_release_manifest(&manifest, current_version)?;
    let newer = compare_versions(current_version, &manifest.version)? == std::cmp::Ordering::Less;
    Ok(AppUpdateView {
        current_version: current_version.to_string(),
        latest_version: manifest.version.clone(),
        newer,
        published_at: manifest.published_at.clone(),
        notes: manifest.notes.clone(),
        assets: manifest
            .assets
            .iter()
            .map(|asset| AppUpdateAsset {
                name: asset.name.clone(),
                url: asset.url.clone(),
                sha256: asset.sha256.to_ascii_lowercase(),
                size_bytes: asset.size_bytes,
            })
            .collect(),
        signer_fingerprint: verified.signer_fingerprint,
        manifest_sha256: verified.payload_sha256,
        checked_at,
    })
}

fn validate_version(label: &str, version: &str) -> Result<(), AppError> {
    if version.is_empty()
        || version.len() > 20
        || !version
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
        || version.starts_with('.')
        || version.ends_with('.')
        || version.contains("..")
        || !version.split('.').all(|part| part.parse::<u64>().is_ok())
    {
        return Err(AppError::invalid(format!("{label} is invalid")));
    }
    Ok(())
}

fn validate_date(label: &str, value: &str) -> Result<(), AppError> {
    let bytes = value.as_bytes();
    let shape_ok = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit());
    if !shape_ok {
        return Err(AppError::invalid(format!("{label} must be YYYY-MM-DD")));
    }
    let year: u32 = value[0..4]
        .parse()
        .map_err(|_| AppError::invalid(format!("{label} has an invalid year")))?;
    let month: u32 = value[5..7]
        .parse()
        .map_err(|_| AppError::invalid(format!("{label} has an invalid month")))?;
    let day: u32 = value[8..10]
        .parse()
        .map_err(|_| AppError::invalid(format!("{label} has an invalid day")))?;
    if !(2000..=2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(AppError::invalid(format!("{label} is out of range")));
    }
    Ok(())
}

pub fn compare_versions(left: &str, right: &str) -> Result<std::cmp::Ordering, AppError> {
    validate_version("version", left)?;
    validate_version("version", right)?;
    let parse = |value: &str| -> Vec<u64> {
        value
            .split('.')
            .filter_map(|part| part.parse::<u64>().ok())
            .collect()
    };
    let left_parts = parse(left);
    let right_parts = parse(right);
    for index in 0..left_parts.len().max(right_parts.len()) {
        match left_parts
            .get(index)
            .copied()
            .unwrap_or(0)
            .cmp(&right_parts.get(index).copied().unwrap_or(0))
        {
            std::cmp::Ordering::Equal => {}
            ordering => return Ok(ordering),
        }
    }
    Ok(std::cmp::Ordering::Equal)
}

pub fn release_curl_args() -> Vec<String> {
    vec![
        "--silent".to_string(),
        "--show-error".to_string(),
        "--fail".to_string(),
        "--proto".to_string(),
        "=https".to_string(),
        "--tlsv1.2".to_string(),
        "--max-time".to_string(),
        "20".to_string(),
        "--max-filesize".to_string(),
        MAX_RELEASE_ENVELOPE_BYTES.to_string(),
        "--header".to_string(),
        "Accept: application/json".to_string(),
        RELEASE_MANIFEST_URL.to_string(),
    ]
}

async fn fetch_release_envelope() -> Result<Vec<u8>, AppError> {
    let curl = crate::tools::locate_binary("curl")
        .ok_or_else(|| AppError::new("curl is not installed; the release check is unavailable"))?;
    let args = release_curl_args();
    let captured = crate::command::capture_argv(
        &curl,
        &args,
        RELEASE_CURL_PATIENCE,
        RELEASE_CURL_OUTPUT_LIMIT,
    )
    .await?;
    if captured.timed_out {
        return Err(AppError::new("the release check timed out"));
    }
    if captured.exit_code != Some(0) {
        let detail = String::from_utf8_lossy(&captured.stderr);
        let detail = detail.trim();
        return Err(AppError::new(if detail.is_empty() {
            format!(
                "the release check failed with exit code {:?}",
                captured.exit_code
            )
        } else {
            format!("the release check failed: {detail}")
        }));
    }
    if captured.stdout.is_empty() || captured.stdout.len() > MAX_RELEASE_ENVELOPE_BYTES {
        return Err(AppError::new(
            "the release manifest response was empty or too large",
        ));
    }
    Ok(captured.stdout)
}

pub async fn app_update_check_inner() -> Result<AppUpdateView, AppError> {
    let envelope = fetch_release_envelope().await?;
    parse_release_envelope(
        &envelope,
        UPDATE_PUBLIC_KEY_HEX,
        env!("CARGO_PKG_VERSION"),
        now_millis(),
    )
}

#[tauri::command]
pub async fn app_update_check() -> Result<AppUpdateView, AppError> {
    app_update_check_inner().await
}

#[tauri::command]
pub fn update_signing_key() -> Result<CveUpdateSigner, AppError> {
    update_signer()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const TEST_KEY_BYTES: [u8; 32] = [7u8; 32];

    fn test_key() -> (SigningKey, String) {
        let key = SigningKey::from_bytes(&TEST_KEY_BYTES);
        let public = hex_encode(&key.verifying_key().to_bytes());
        (key, public)
    }

    fn sign_envelope(schema: &str, payload: &[u8]) -> Vec<u8> {
        let (key, _) = test_key();
        let signature = key.sign(payload);
        let envelope = serde_json::json!({
            "schema": schema,
            "payload": STANDARD.encode(payload),
            "payloadSha256": sha256_hex(payload),
            "signature": hex_encode(&signature.to_bytes()),
        });
        serde_json::to_vec(&envelope).expect("envelope")
    }

    fn release_manifest(version: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "version": version,
            "publishedAt": "2026-12-17",
            "notes": "Release notes\nwith two lines.",
            "assets": [{
                "name": "crucible-0.2.0-1-x86_64.pkg.tar.zst",
                "url": "https://github.com/Santolass06/crucible/releases/download/v0.2.0/crucible-0.2.0-1-x86_64.pkg.tar.zst",
                "sha256": "a".repeat(64),
                "sizeBytes": 1234,
            }],
        }))
        .expect("manifest")
    }

    #[test]
    fn pinned_update_key_is_valid_and_stable() {
        let signer = update_signer().expect("signer");
        assert_eq!(signer.public_key, UPDATE_PUBLIC_KEY_HEX);
        assert_eq!(signer.fingerprint, "bd26765bad87c30b");
        assert!(hex_decode_32(UPDATE_PUBLIC_KEY_HEX).is_ok());
    }

    #[test]
    fn signed_envelopes_verify_and_reject_tampering_and_bad_schema() {
        let (_, public) = test_key();
        let payload = b"signed payload bytes";
        let envelope = sign_envelope(UPDATE_ENVELOPE_SCHEMA, payload);
        let verified = verify_signed_payload(
            &envelope,
            UPDATE_ENVELOPE_SCHEMA,
            &public,
            1024 * 1024,
            1024,
        )
        .expect("verify");
        assert_eq!(verified.payload, payload);
        assert_eq!(verified.payload_sha256, sha256_hex(payload));

        let mut tampered = envelope.clone();
        let text = String::from_utf8(tampered).expect("utf8");
        tampered = text
            .replace("c2lnbmVkIHBheWxvYWQgYnl0ZXM=", "dGFtcGVyZWQ=")
            .into_bytes();
        assert!(
            verify_signed_payload(
                &tampered,
                UPDATE_ENVELOPE_SCHEMA,
                &public,
                1024 * 1024,
                1024
            )
            .is_err()
        );
        assert!(
            verify_signed_payload(&envelope, "wrong.schema", &public, 1024 * 1024, 1024).is_err()
        );
        let wrong_key = hex_encode(&[9u8; 32]);
        assert!(
            verify_signed_payload(
                &envelope,
                UPDATE_ENVELOPE_SCHEMA,
                &wrong_key,
                1024 * 1024,
                1024
            )
            .is_err()
        );

        let mut parsed: serde_json::Value =
            serde_json::from_slice(&envelope).expect("json envelope");
        parsed["payloadSha256"] = serde_json::Value::String("0".repeat(64));
        let bad_digest = serde_json::to_vec(&parsed).expect("bad digest");
        assert!(
            verify_signed_payload(
                &bad_digest,
                UPDATE_ENVELOPE_SCHEMA,
                &public,
                1024 * 1024,
                1024
            )
            .is_err()
        );

        parsed = serde_json::from_slice(&envelope).expect("json envelope");
        parsed["extra"] = serde_json::Value::Bool(true);
        let extra = serde_json::to_vec(&parsed).expect("extra");
        assert!(
            verify_signed_payload(&extra, UPDATE_ENVELOPE_SCHEMA, &public, 1024 * 1024, 1024)
                .is_err()
        );

        let oversized = vec![b' '; 2048];
        assert!(
            verify_signed_payload(&oversized, UPDATE_ENVELOPE_SCHEMA, &public, 1024, 1024).is_err()
        );
    }

    #[test]
    fn release_envelope_parses_newer_current_and_older_versions() {
        let (_, public) = test_key();
        let newer = parse_release_envelope(
            &sign_envelope(RELEASE_MANIFEST_SCHEMA, &release_manifest("0.2.0")),
            &public,
            "0.1.0",
            42,
        )
        .expect("newer");
        assert!(newer.newer);
        assert_eq!(newer.latest_version, "0.2.0");
        assert_eq!(newer.current_version, "0.1.0");
        assert_eq!(newer.assets.len(), 1);
        assert_eq!(newer.assets[0].sha256, "a".repeat(64));
        assert_eq!(newer.checked_at, 42);

        let current = parse_release_envelope(
            &sign_envelope(RELEASE_MANIFEST_SCHEMA, &release_manifest("0.1.0")),
            &public,
            "0.1.0",
            42,
        )
        .expect("current");
        assert!(!current.newer);

        let older = parse_release_envelope(
            &sign_envelope(RELEASE_MANIFEST_SCHEMA, &release_manifest("0.0.9")),
            &public,
            "0.1.0",
            42,
        )
        .expect("older");
        assert!(!older.newer);
    }

    #[test]
    fn release_manifest_rejects_bad_urls_checksums_sizes_notes_and_duplicates() {
        let (_, public) = test_key();
        for mutate in [
            |value: &mut serde_json::Value| {
                value["assets"][0]["url"] =
                    serde_json::Value::String("http://example.test/pkg.tar.zst".to_string());
            },
            |value: &mut serde_json::Value| {
                value["assets"][0]["url"] = serde_json::Value::String(
                    "https://github.com/Santolass06/crucible/releases/download/v0.2.0/pkg?token=1"
                        .to_string(),
                );
            },
            |value: &mut serde_json::Value| {
                value["assets"][0]["sha256"] = serde_json::Value::String("xyz".to_string());
            },
            |value: &mut serde_json::Value| {
                value["assets"][0]["sizeBytes"] = serde_json::Value::from(0);
            },
            |value: &mut serde_json::Value| {
                value["notes"] = serde_json::Value::String(String::new());
            },
            |value: &mut serde_json::Value| {
                value["version"] = serde_json::Value::String("0.2".to_string() + "x");
            },
            |value: &mut serde_json::Value| {
                let clone = value["assets"][0].clone();
                value["assets"].as_array_mut().expect("assets").push(clone);
            },
            |value: &mut serde_json::Value| {
                value["assets"] = serde_json::Value::Array(Vec::new());
            },
        ] {
            let mut manifest: serde_json::Value =
                serde_json::from_slice(&release_manifest("0.2.0")).expect("manifest");
            mutate(&mut manifest);
            let payload = serde_json::to_vec(&manifest).expect("mutated");
            let result = parse_release_envelope(
                &sign_envelope(RELEASE_MANIFEST_SCHEMA, &payload),
                &public,
                "0.1.0",
                42,
            );
            assert!(result.is_err());
        }
    }

    #[test]
    fn release_check_uses_fixed_https_url_and_hardened_curl_arguments() {
        let args = release_curl_args();
        assert!(args.iter().any(|arg| arg == RELEASE_MANIFEST_URL));
        assert!(args.iter().any(|arg| arg == "=https"));
        assert!(args.iter().any(|arg| arg == "--fail"));
        assert!(args.iter().any(|arg| arg == "--max-time"));
        assert!(args.iter().any(|arg| arg == "--max-filesize"));
        assert!(!args.iter().any(|arg| arg == "-k" || arg == "--insecure"));
        assert!(!args.iter().any(|arg| arg.contains("http://")));
    }

    #[test]
    fn version_comparison_is_numeric() {
        assert_eq!(
            compare_versions("0.1.10", "0.1.9").expect("compare"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_versions("0.1", "0.1.0").expect("compare"),
            std::cmp::Ordering::Equal
        );
        assert_eq!(
            compare_versions("1.0.0", "0.9.9").expect("compare"),
            std::cmp::Ordering::Greater
        );
        assert!(compare_versions("0.1.0", "v0.2.0").is_err());
    }
}

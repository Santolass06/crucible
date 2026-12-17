use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::State;

use crate::error::AppError;
use crate::lab_content::{
    LabAttackerSpec, LabContent, LabContentSpec, LabExpected, LabExpectedLimits,
    LabExpectedPatched, LabExpectedReset, LabExpectedVulnerable, LabFile, LabHealthSpec,
    LabLicenses, LabLimitsSpec, LabManifest, LabNetworkSpec, LabRequires, LabResetSpec,
    LabTargetSpec, validate_lab_files, validate_target_file_name,
};
use crate::settings::SettingsStore;
use crate::storage::{
    LabPackageRecord, LabTrustedKeyRecord, Store, create_private_dir, now_millis,
    validate_lab_public_key, validate_lab_version,
};

pub const PACKAGE_SCHEMA: &str = "crucible.lab-package/v1";
const MAX_PACKAGE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 512;
const MAX_LABS: usize = 16;
const MAX_SINGLE_FILE_BYTES: usize = 256 * 1024;
const PYTHON_REF: &str = "docker.io/library/python@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabPackageManifest {
    pub schema: String,
    pub version: String,
    pub title: String,
    pub author: String,
    pub license: String,
    pub min_app_version: String,
    pub runtime: String,
    pub labs: Vec<LabPackageLabRef>,
    #[serde(default)]
    pub signer_public_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabPackageLabRef {
    pub id: String,
    pub version: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabPackageLabView {
    pub id: String,
    pub version: String,
    pub title: String,
    pub concept_id: String,
    pub track: String,
    pub tier: String,
    pub destructive: String,
    pub user_supplied_media: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabPackagePreview {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub manifest: LabPackageManifest,
    pub labs: Vec<LabPackageLabView>,
    pub files: Vec<String>,
    pub signature_status: String,
    pub signer_public_key: Option<String>,
    pub signer_fingerprint: Option<String>,
    pub key_pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabPackageInstallResult {
    pub installed: Vec<LabPackageRecord>,
    pub signature_status: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabPackageExportResult {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub signed: bool,
    pub signer_public_key: Option<String>,
    pub signer_fingerprint: Option<String>,
    pub manifest: LabPackageManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabSigningIdentity {
    pub public_key: String,
    pub fingerprint: String,
}

pub struct ParsedLab {
    pub manifest: LabManifest,
    pub expected: LabExpected,
    pub files: Vec<LabFile>,
}

pub struct ParsedPackage {
    pub manifest: LabPackageManifest,
    pub labs: Vec<ParsedLab>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub signature_status: String,
    pub signer_public_key: Option<String>,
}

fn invalid(message: impl Into<String>) -> AppError {
    AppError::invalid(message)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode_32(value: &str) -> Result<[u8; 32], AppError> {
    if value.len() != 64 {
        return Err(invalid("expected 32 hex-encoded bytes"));
    }
    let mut output = [0u8; 32];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| invalid("invalid hex"))?;
        output[index] = u8::from_str_radix(text, 16).map_err(|_| invalid("invalid hex"))?;
    }
    Ok(output)
}

fn hex_decode_64(value: &str) -> Result<[u8; 64], AppError> {
    if value.len() != 128 {
        return Err(invalid("expected 64 hex-encoded bytes"));
    }
    let mut output = [0u8; 64];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| invalid("invalid hex"))?;
        output[index] = u8::from_str_radix(text, 16).map_err(|_| invalid("invalid hex"))?;
    }
    Ok(output)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

pub fn fingerprint(public_key_hex: &str) -> Result<String, AppError> {
    let bytes = hex_decode_32(public_key_hex)?;
    Ok(sha256_hex(&bytes)[..16].to_string())
}

fn is_printable(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|character| !character.is_control())
}

fn is_slug(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    value.len() >= 2
        && value.len() <= 40
        && chars.all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
}

fn version_parts(version: &str) -> Result<Vec<u64>, AppError> {
    validate_lab_version(version)?;
    let mut parts = Vec::new();
    for part in version.split('.') {
        parts.push(
            part.parse::<u64>()
                .map_err(|_| invalid("lab package version is invalid"))?,
        );
    }
    while parts.len() < 3 {
        parts.push(0);
    }
    Ok(parts)
}

fn version_at_most(value: &str, ceiling: &str) -> Result<bool, AppError> {
    let value_parts = version_parts(value)?;
    let ceiling_parts = version_parts(ceiling)?;
    Ok(value_parts <= ceiling_parts)
}

fn validate_package_manifest(manifest: &LabPackageManifest) -> Result<(), AppError> {
    if manifest.schema != PACKAGE_SCHEMA {
        return Err(invalid(format!(
            "package manifest schema must be {PACKAGE_SCHEMA}"
        )));
    }
    validate_lab_version(&manifest.version)?;
    if !is_printable(&manifest.title) || manifest.title.len() > 160 {
        return Err(invalid("package title is invalid"));
    }
    if !is_printable(&manifest.author) || manifest.author.len() > 100 {
        return Err(invalid("package author is invalid"));
    }
    if !is_printable(&manifest.license) || manifest.license.len() > 200 {
        return Err(invalid("package license is invalid"));
    }
    if !version_at_most(&manifest.min_app_version, env!("CARGO_PKG_VERSION"))? {
        return Err(invalid(format!(
            "package requires Crucible {} or newer",
            manifest.min_app_version
        )));
    }
    if manifest.runtime != "podman" {
        return Err(invalid("package runtime must be rootless podman"));
    }
    if manifest.labs.is_empty() || manifest.labs.len() > MAX_LABS {
        return Err(invalid(format!("package must contain 1..{MAX_LABS} labs")));
    }
    let mut seen = BTreeSet::new();
    for lab in &manifest.labs {
        if !is_slug(&lab.id) || !seen.insert(lab.id.clone()) {
            return Err(invalid(format!(
                "package lab id is invalid or duplicated: {}",
                lab.id
            )));
        }
        validate_lab_version(&lab.version)?;
        if !is_printable(&lab.title) || lab.title.len() > 160 {
            return Err(invalid(format!("package lab title is invalid: {}", lab.id)));
        }
    }
    if let Some(key) = &manifest.signer_public_key {
        validate_lab_public_key(key)?;
    }
    Ok(())
}

fn package_zip_entries(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, AppError> {
    let cursor = Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|error| invalid(format!("package is not a valid zip: {error}")))?;
    if archive.is_empty() || archive.len() > MAX_ENTRIES {
        return Err(invalid(format!(
            "package must contain 1..{MAX_ENTRIES} entries"
        )));
    }
    let mut entries = BTreeMap::new();
    let mut total = 0usize;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|error| invalid(format!("package entry is unreadable: {error}")))?;
        let name = entry.name().to_string();
        if name.starts_with('/')
            || name.contains('\\')
            || name.contains('\0')
            || name.chars().any(char::is_control)
        {
            return Err(invalid("package entry path is unsafe"));
        }
        let raw_components: Vec<&str> = name.split('/').collect();
        if raw_components
            .iter()
            .any(|component| *component == ".." || *component == ".")
        {
            return Err(invalid("package entry path is unsafe"));
        }
        if let Some(mode) = entry.unix_mode()
            && mode & 0o170000 == 0o120000
        {
            return Err(invalid("package must not contain symlinks"));
        }
        if entry.is_dir() || name.ends_with('/') {
            continue;
        }
        if name.is_empty() || name.len() > 256 {
            return Err(invalid("package entry name is invalid"));
        }
        if entries.contains_key(&name) {
            return Err(invalid(format!("duplicate package entry: {name}")));
        }
        if entry.size() as usize > MAX_ENTRY_BYTES {
            return Err(invalid(format!("package entry is too large: {name}")));
        }
        let mut content = Vec::new();
        entry
            .by_ref()
            .take((MAX_ENTRY_BYTES + 1) as u64)
            .read_to_end(&mut content)?;
        if content.len() > MAX_ENTRY_BYTES {
            return Err(invalid(format!("package entry is too large: {name}")));
        }
        total = total.saturating_add(content.len());
        if total > MAX_TOTAL_BYTES {
            return Err(invalid("package expands beyond the size limit"));
        }
        entries.insert(name, content);
    }
    Ok(entries)
}

fn parse_checksums(bytes: &[u8], files: &BTreeMap<String, Vec<u8>>) -> Result<(), AppError> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("checksums.sha256 is not UTF-8"))?;
    let mut listed = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((digest, path)) = line.split_once("  ") else {
            return Err(invalid("checksums.sha256 line is malformed"));
        };
        if digest.len() != 64
            || !digest
                .chars()
                .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
        {
            return Err(invalid("checksums.sha256 digest is malformed"));
        }
        if path.is_empty()
            || path.starts_with('/')
            || path.contains('\\')
            || path.contains('\0')
            || path.chars().any(char::is_control)
            || path
                .split('/')
                .any(|component| component.is_empty() || component == "." || component == "..")
        {
            return Err(invalid("checksums.sha256 path is unsafe"));
        }
        if listed
            .insert(path.to_string(), digest.to_string())
            .is_some()
        {
            return Err(invalid(format!(
                "checksums.sha256 lists a duplicate path: {path}"
            )));
        }
    }
    let expected: BTreeSet<String> = files
        .keys()
        .filter(|name| name.as_str() != "checksums.sha256" && name.as_str() != "signature.ed25519")
        .cloned()
        .collect();
    let listed_paths: BTreeSet<String> = listed.keys().cloned().collect();
    if expected != listed_paths {
        return Err(invalid(
            "checksums.sha256 does not list exactly the package files",
        ));
    }
    for (path, digest) in listed {
        let content = files
            .get(&path)
            .ok_or_else(|| invalid("checksum path is missing from the package"))?;
        if sha256_hex(content) != digest {
            return Err(invalid(format!("checksum mismatch for {path}")));
        }
    }
    Ok(())
}

fn verify_package_signature(
    manifest: &LabPackageManifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(String, Option<String>), AppError> {
    let signature_file = files.get("signature.ed25519");
    match (signature_file, manifest.signer_public_key.as_deref()) {
        (None, None) => Ok(("unsigned".to_string(), None)),
        (None, Some(_)) => Err(invalid(
            "package manifest names a signer key but signature.ed25519 is missing",
        )),
        (Some(_), None) => Err(invalid(
            "package has signature.ed25519 without a signerPublicKey",
        )),
        (Some(signature_bytes), Some(public_key_hex)) => {
            let signature_text = std::str::from_utf8(signature_bytes)
                .map_err(|_| invalid("signature.ed25519 is not UTF-8 hex"))?;
            let signature_hex = signature_text.trim();
            let public_key_bytes = hex_decode_32(public_key_hex)?;
            let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)
                .map_err(|_| invalid("package signer key is not a valid Ed25519 key"))?;
            let signature_bytes = hex_decode_64(signature_hex)?;
            let signature = Signature::from_bytes(&signature_bytes);
            let checksums = files
                .get("checksums.sha256")
                .ok_or_else(|| invalid("signed package is missing checksums.sha256"))?;
            verifying_key
                .verify(checksums, &signature)
                .map_err(|_| invalid("package signature is invalid"))?;
            Ok(("signed".to_string(), Some(public_key_hex.to_string())))
        }
    }
}

fn parse_lab_entries(
    manifest: &LabPackageManifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<ParsedLab>, AppError> {
    let allowed_roots: BTreeSet<String> = manifest
        .labs
        .iter()
        .map(|lab| format!("labs/{}/", lab.id))
        .collect();
    for name in files.keys() {
        let allowed = matches!(
            name.as_str(),
            "manifest.json" | "checksums.sha256" | "signature.ed25519"
        ) || allowed_roots.iter().any(|prefix| name.starts_with(prefix));
        if !allowed {
            return Err(invalid(format!(
                "package contains an unexpected file: {name}"
            )));
        }
    }
    let mut parsed = Vec::new();
    for lab in &manifest.labs {
        let prefix = format!("labs/{}/", lab.id);
        let mut lab_files = Vec::new();
        for (name, content) in files {
            let Some(relative) = name.strip_prefix(&prefix) else {
                continue;
            };
            let allowed = matches!(
                relative,
                "lab.json"
                    | "README.md"
                    | "patch.md"
                    | "detect.md"
                    | "expected.json"
                    | "exploit/exploit.py"
            ) || relative
                .strip_prefix("target/")
                .is_some_and(validate_target_file_name);
            if !allowed {
                return Err(invalid(format!(
                    "package lab {} has an unsafe file {}",
                    lab.id, relative
                )));
            }
            if content.len() > MAX_SINGLE_FILE_BYTES {
                return Err(invalid(format!("package lab file is too large: {name}")));
            }
            let text = String::from_utf8(content.clone())
                .map_err(|_| invalid(format!("package lab file is not UTF-8: {name}")))?;
            lab_files.push(LabFile {
                name: relative.to_string(),
                content: text,
            });
        }
        let map: BTreeMap<&str, &str> = lab_files
            .iter()
            .map(|file| (file.name.as_str(), file.content.as_str()))
            .collect();
        let manifest_text = map
            .get("lab.json")
            .ok_or_else(|| invalid(format!("package lab {} is missing lab.json", lab.id)))?;
        let expected_text = map
            .get("expected.json")
            .ok_or_else(|| invalid(format!("package lab {} is missing expected.json", lab.id)))?;
        let lab_manifest: LabManifest = serde_json::from_str(manifest_text).map_err(|error| {
            invalid(format!(
                "package lab {} lab.json is invalid: {error}",
                lab.id
            ))
        })?;
        let lab_expected: LabExpected = serde_json::from_str(expected_text).map_err(|error| {
            invalid(format!(
                "package lab {} expected.json is invalid: {error}",
                lab.id
            ))
        })?;
        validate_lab_files(&lab_manifest, &lab_expected, &lab_files, &lab.id)?;
        if lab_manifest.title != lab.title {
            return Err(invalid(format!(
                "package lab {} title does not match lab.json",
                lab.id
            )));
        }
        parsed.push(ParsedLab {
            manifest: lab_manifest,
            expected: lab_expected,
            files: lab_files,
        });
    }
    Ok(parsed)
}

pub fn parse_package(bytes: &[u8]) -> Result<ParsedPackage, AppError> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_PACKAGE_BYTES {
        return Err(invalid("package size is outside the allowed range"));
    }
    let files = package_zip_entries(bytes)?;
    let manifest_bytes = files
        .get("manifest.json")
        .ok_or_else(|| invalid("package is missing manifest.json"))?;
    let manifest: LabPackageManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|error| invalid(format!("package manifest.json is invalid: {error}")))?;
    validate_package_manifest(&manifest)?;
    let checksums = files
        .get("checksums.sha256")
        .ok_or_else(|| invalid("package is missing checksums.sha256"))?;
    parse_checksums(checksums, &files)?;
    let (signature_status, signer_public_key) = verify_package_signature(&manifest, &files)?;
    let labs = parse_lab_entries(&manifest, &files)?;
    Ok(ParsedPackage {
        manifest,
        labs,
        files,
        signature_status,
        signer_public_key,
    })
}

fn read_package_file(path: &str) -> Result<(String, Vec<u8>), AppError> {
    if path.is_empty() || path.len() > 4096 || !path.starts_with('/') || path.contains('\0') {
        return Err(invalid("package path must be an absolute path"));
    }
    let path_buf = PathBuf::from(path);
    let metadata = fs::symlink_metadata(&path_buf)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid("package path must be a regular file"));
    }
    if metadata.len() == 0 || metadata.len() > MAX_PACKAGE_BYTES {
        return Err(invalid("package file size is outside the allowed range"));
    }
    let bytes = fs::read(&path_buf)?;
    if bytes.len() as u64 > MAX_PACKAGE_BYTES {
        return Err(invalid("package file is too large"));
    }
    Ok((path.to_string(), bytes))
}

fn write_private_file_new(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn write_private_file_replace(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(invalid("authored lab file is not a regular file"));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn signing_key_path(store: &Store) -> PathBuf {
    store.data_dir().join("lab").join("signing.key")
}

fn load_or_create_signing_key(store: &Store) -> Result<SigningKey, AppError> {
    let path = signing_key_path(store);
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(invalid("lab signing key path is not a regular file"));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid("lab signing key must be private 0600"));
        }
        let text = fs::read_to_string(&path)?;
        let hex = text.trim();
        let bytes = hex_decode_32(hex)?;
        return Ok(SigningKey::from_bytes(&bytes));
    }
    let mut secret = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    let text = format!("{}\n", hex_encode(&secret));
    match write_private_file_new(&path, text.as_bytes()) {
        Ok(()) => {}
        Err(_) => {
            let existing = fs::read_to_string(&path)?;
            let bytes = hex_decode_32(existing.trim())?;
            return Ok(SigningKey::from_bytes(&bytes));
        }
    }
    Ok(SigningKey::from_bytes(&secret))
}

pub fn signing_identity(store: &Store) -> Result<LabSigningIdentity, AppError> {
    let key = load_or_create_signing_key(store)?;
    let public_key = hex_encode(&key.verifying_key().to_bytes());
    let fingerprint = fingerprint(&public_key)?;
    Ok(LabSigningIdentity {
        public_key,
        fingerprint,
    })
}

fn build_package_bytes(
    manifest: &LabPackageManifest,
    lab_entries: &[(String, Vec<u8>)],
    signing_key: Option<&SigningKey>,
) -> Result<Vec<u8>, AppError> {
    let mut manifest = manifest.clone();
    if let Some(key) = signing_key {
        manifest.signer_public_key = Some(hex_encode(&key.verifying_key().to_bytes()));
    } else {
        manifest.signer_public_key = None;
    }
    validate_package_manifest(&manifest)?;
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| AppError::new(format!("failed to serialize manifest: {error}")))?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert("manifest.json".to_string(), manifest_bytes);
    for (name, bytes) in lab_entries {
        files.insert(name.clone(), bytes.clone());
    }
    let mut checksum_lines = Vec::new();
    for (name, bytes) in &files {
        checksum_lines.push(format!("{}  {name}", sha256_hex(bytes)));
    }
    checksum_lines.sort();
    let checksums = format!("{}\n", checksum_lines.join("\n")).into_bytes();
    let signature_bytes = signing_key.map(|key| {
        let signature = key.sign(&checksums);
        format!("{}\n", hex_encode(&signature.to_bytes())).into_bytes()
    });
    files.insert("checksums.sha256".to_string(), checksums);
    if let Some(signature) = signature_bytes {
        files.insert("signature.ed25519".to_string(), signature);
    }
    let cursor = Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(cursor);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o600);
    for (name, bytes) in &files {
        writer
            .start_file(name.clone(), options)
            .map_err(|error| AppError::new(format!("failed to add package entry: {error}")))?;
        writer.write_all(bytes)?;
    }
    let cursor = writer
        .finish()
        .map_err(|error| AppError::new(format!("failed to finish package: {error}")))?;
    Ok(cursor.into_inner())
}

fn lab_entries_from_content(content: &LabContent) -> Vec<(String, Vec<u8>)> {
    let mut entries = Vec::new();
    for file in &content.files {
        entries.push((
            format!("labs/{}/{}", content.manifest.id, file.name),
            file.content.as_bytes().to_vec(),
        ));
    }
    entries
}

pub fn export_package(
    store: &Store,
    lab_id: &str,
    version: &str,
    author: &str,
    license: &str,
    signed: bool,
) -> Result<LabPackageExportResult, AppError> {
    validate_lab_version(version)?;
    let author = author.trim();
    let license = license.trim();
    if !is_printable(author) || author.len() > 100 {
        return Err(invalid(
            "package author must be 1..100 printable characters",
        ));
    }
    if !is_printable(license) || license.len() > 200 {
        return Err(invalid(
            "package license must be 1..200 printable characters",
        ));
    }
    let content = crate::lab::find_content(store, lab_id)?;
    let manifest = LabPackageManifest {
        schema: PACKAGE_SCHEMA.to_string(),
        version: version.to_string(),
        title: content.manifest.title.clone(),
        author: author.to_string(),
        license: license.to_string(),
        min_app_version: env!("CARGO_PKG_VERSION").to_string(),
        runtime: "podman".to_string(),
        labs: vec![LabPackageLabRef {
            id: content.manifest.id.clone(),
            version: version.to_string(),
            title: content.manifest.title.clone(),
        }],
        signer_public_key: None,
    };
    let key = if signed {
        Some(load_or_create_signing_key(store)?)
    } else {
        None
    };
    let bytes = build_package_bytes(&manifest, &lab_entries_from_content(&content), key.as_ref())?;
    let exports = store.data_dir().join("lab").join("exports");
    create_private_dir(&exports)?;
    let at = now_millis();
    let filename = format!("{}-{}-{at:x}.crucible", content.manifest.id, version);
    let path = exports.join(filename);
    write_private_file_new(&path, &bytes)?;
    let mut final_manifest = manifest;
    let (signer_public_key, signer_fingerprint) = if let Some(key) = key {
        let public_key = hex_encode(&key.verifying_key().to_bytes());
        final_manifest.signer_public_key = Some(public_key.clone());
        let fingerprint = fingerprint(&public_key)?;
        (Some(public_key), Some(fingerprint))
    } else {
        (None, None)
    };
    Ok(LabPackageExportResult {
        path: path.to_string_lossy().into_owned(),
        sha256: sha256_hex(&bytes),
        size_bytes: bytes.len() as u64,
        signed,
        signer_public_key,
        signer_fingerprint,
        manifest: final_manifest,
    })
}

fn preview_from_parsed(
    store: &Store,
    path: &str,
    bytes: &[u8],
    parsed: &ParsedPackage,
) -> Result<LabPackagePreview, AppError> {
    let key_pinned = match (&parsed.signature_status[..], &parsed.signer_public_key) {
        ("signed", Some(key)) => store.is_lab_key_pinned(&parsed.manifest.author, key)?,
        _ => false,
    };
    let signer_fingerprint = parsed
        .signer_public_key
        .as_deref()
        .map(fingerprint)
        .transpose()?;
    let labs = parsed
        .labs
        .iter()
        .map(|lab| LabPackageLabView {
            id: lab.manifest.id.clone(),
            version: parsed
                .manifest
                .labs
                .iter()
                .find(|entry| entry.id == lab.manifest.id)
                .map(|entry| entry.version.clone())
                .unwrap_or_default(),
            title: lab.manifest.title.clone(),
            concept_id: lab.manifest.concept_id.clone(),
            track: lab.manifest.track.clone(),
            tier: lab.manifest.tier.clone(),
            destructive: lab.manifest.destructive.clone(),
            user_supplied_media: lab.manifest.requires.user_supplied_media,
        })
        .collect();
    Ok(LabPackagePreview {
        path: path.to_string(),
        sha256: sha256_hex(bytes),
        size_bytes: bytes.len() as u64,
        manifest: parsed.manifest.clone(),
        labs,
        files: parsed.files.keys().cloned().collect(),
        signature_status: parsed.signature_status.clone(),
        signer_public_key: parsed.signer_public_key.clone(),
        signer_fingerprint,
        key_pinned,
    })
}

pub fn package_preview(store: &Store, path: &str) -> Result<LabPackagePreview, AppError> {
    let (path, bytes) = read_package_file(path)?;
    let parsed = parse_package(&bytes)?;
    preview_from_parsed(store, &path, &bytes, &parsed)
}

pub fn package_import(
    store: &Store,
    settings: &SettingsStore,
    path: &str,
    selected_labs: &[String],
    trust_unsigned: bool,
    pin_signer: bool,
) -> Result<LabPackageInstallResult, AppError> {
    let (_path, bytes) = read_package_file(path)?;
    let parsed = parse_package(&bytes)?;
    let package_sha256 = sha256_hex(&bytes);
    if selected_labs.is_empty() {
        return Err(invalid("select at least one lab from the package"));
    }
    let mut chosen = Vec::new();
    for selected in selected_labs {
        if chosen.iter().any(|id: &String| id == selected) {
            return Err(invalid(format!("duplicate selected lab: {selected}")));
        }
        let lab = parsed
            .labs
            .iter()
            .find(|lab| &lab.manifest.id == selected)
            .ok_or_else(|| invalid(format!("package does not contain lab {selected}")))?;
        chosen.push(lab.manifest.id.clone());
    }
    match (&parsed.signature_status[..], &parsed.signer_public_key) {
        ("signed", Some(key)) => {
            if !store.is_lab_key_pinned(&parsed.manifest.author, key)? {
                if !pin_signer {
                    return Err(invalid(
                        "signer key is not pinned; review the fingerprint and pin it explicitly to import",
                    ));
                }
                store.pin_lab_trusted_key(&parsed.manifest.author, key, now_millis())?;
            }
        }
        ("unsigned", _) => {
            if !settings.get()?.allow_unsigned_lab_packages && !trust_unsigned {
                return Err(invalid(
                    "unsigned lab packages are disabled; enable the global policy or trust this package once",
                ));
            }
        }
        _ => return Err(invalid("package signature state is invalid")),
    }
    let at = now_millis();
    let mut planned = Vec::new();
    for lab in parsed
        .labs
        .iter()
        .filter(|lab| chosen.contains(&lab.manifest.id))
    {
        let reference = parsed
            .manifest
            .labs
            .iter()
            .find(|entry| entry.id == lab.manifest.id)
            .ok_or_else(|| invalid("package lab reference is missing"))?;
        if crate::lab::find_embedded_content(&lab.manifest.id).is_ok()
            || store
                .get_lab_package(&lab.manifest.id, &reference.version)?
                .is_some()
        {
            return Err(invalid(format!(
                "lab {} version {} is already installed or bundled",
                lab.manifest.id, reference.version
            )));
        }
        let root = store
            .data_dir()
            .join("lab")
            .join("installed")
            .join(&lab.manifest.id)
            .join(&reference.version);
        if root.exists() {
            return Err(invalid(format!(
                "installed lab directory already exists for {} {}",
                lab.manifest.id, reference.version
            )));
        }
        planned.push((lab, reference.version.clone(), root));
    }
    let mut installed = Vec::new();
    let mut created_roots: Vec<PathBuf> = Vec::new();
    for (lab, version, root) in &planned {
        let install_result = (|| -> Result<(), AppError> {
            create_private_dir(root)?;
            created_roots.push(root.clone());
            for file in &lab.files {
                let path = root.join(&file.name);
                if let Some(parent) = path.parent() {
                    create_private_dir(parent)?;
                }
                write_private_file_new(&path, file.content.as_bytes())?;
            }
            let record = LabPackageRecord {
                lab_id: lab.manifest.id.clone(),
                version: version.clone(),
                title: lab.manifest.title.clone(),
                author: parsed.manifest.author.clone(),
                license: parsed.manifest.license.clone(),
                package_sha256: package_sha256.clone(),
                signer_public_key: parsed.signer_public_key.clone(),
                signature_status: parsed.signature_status.clone(),
                source: "imported".to_string(),
                installed_at: at,
            };
            store.insert_lab_package(&record)?;
            installed.push(record);
            Ok(())
        })();
        if let Err(error) = install_result {
            for root in &created_roots {
                let _ = fs::remove_dir_all(root);
            }
            for record in &installed {
                let _ = store.delete_lab_package(&record.lab_id, &record.version);
            }
            return Err(error);
        }
    }
    let message = format!(
        "installed {} lab package(s); nothing is started automatically",
        installed.len()
    );
    Ok(LabPackageInstallResult {
        installed,
        signature_status: parsed.signature_status,
        message,
    })
}

pub fn list_packages(store: &Store) -> Result<Vec<LabPackageRecord>, AppError> {
    store.list_lab_packages()
}

pub fn list_trusted_keys(store: &Store) -> Result<Vec<LabTrustedKeyRecord>, AppError> {
    store.list_lab_trusted_keys()
}

pub fn package_remove(store: &Store, lab_id: &str, version: &str) -> Result<(), AppError> {
    validate_lab_version(version)?;
    let Some(record) = store.get_lab_package(lab_id, version)? else {
        return Err(invalid(format!("unknown lab package: {lab_id} {version}")));
    };
    let root = store
        .data_dir()
        .join("lab")
        .join("installed")
        .join(lab_id)
        .join(version);
    if let Ok(metadata) = fs::symlink_metadata(&root)
        && !metadata.file_type().is_symlink()
        && metadata.is_dir()
    {
        fs::remove_dir_all(&root)?;
    }
    store.delete_lab_package(&record.lab_id, &record.version)?;
    Ok(())
}

fn template_manifest(id: &str, title: &str, summary: &str) -> LabManifest {
    let mut build_args = BTreeMap::new();
    build_args.insert("VARIANT".to_string(), "vulnerable".to_string());
    let mut patched_build_args = BTreeMap::new();
    patched_build_args.insert("VARIANT".to_string(), "patched".to_string());
    LabManifest {
        schema: "crucible.lab/v1".to_string(),
        id: id.to_string(),
        title: title.to_string(),
        concept_id: format!("web.authoring.{id}"),
        track: "Web & API".to_string(),
        tier: "T1".to_string(),
        catalog_tier: 1,
        difficulty: "beginner".to_string(),
        effort: "S".to_string(),
        time_minutes: 30,
        recommended: false,
        prerequisites: Vec::new(),
        cves: Vec::new(),
        cvss: None,
        kev: false,
        category: "web".to_string(),
        summary: summary.to_string(),
        destructive: "none".to_string(),
        crash_expected: false,
        warning: None,
        blast_radius: "Only the disposable target container on its internal lab network."
            .to_string(),
        license_policy: "original".to_string(),
        licenses: LabLicenses {
            target: "GPL-3.0-or-later (original Crucible code)".to_string(),
            exploit: "GPL-3.0-or-later (original Crucible code)".to_string(),
            redistributable: true,
            notes: "Original code and text authored in Crucible.".to_string(),
        },
        requires: LabRequires::default(),
        tests: vec![
            "T1".to_string(),
            "T2".to_string(),
            "T3".to_string(),
            "T4".to_string(),
            "T5".to_string(),
            "T7".to_string(),
        ],
        target: LabTargetSpec {
            target_type: "container".to_string(),
            runtime: "podman".to_string(),
            arch: vec!["amd64".to_string(), "arm64".to_string()],
            kind: "build".to_string(),
            image: None,
            patched_image: None,
            patched_recipe: None,
            base_image: Some(PYTHON_REF.to_string()),
            patched_base_image: None,
            containerfile: "target/Containerfile".to_string(),
            build_args: Some(build_args),
            patched_build_args: Some(patched_build_args),
            container_port: 8080,
            health: LabHealthSpec {
                health_type: "http".to_string(),
                path: "/".to_string(),
                expect_status: 200,
                timeout_sec: 60,
            },
            shell: vec!["/bin/sh".to_string()],
        },
        network: LabNetworkSpec {
            internal: true,
            egress: "deny".to_string(),
            publish: "loopback".to_string(),
            dns: false,
            subnet_pool: "10.42.0.0/16".to_string(),
        },
        limits: LabLimitsSpec {
            cpus: 0.5,
            min_cpus: 0.25,
            memory_mb: 192,
            min_memory_mb: 128,
            memory_swap_mb: 192,
            pids: 128,
            nofile: 1024,
            disk_mb: 64,
            runtime_max_sec: 600,
            stop_timeout_sec: 2,
        },
        attacker: LabAttackerSpec {
            image: PYTHON_REF.to_string(),
            command: vec!["python3".to_string(), "-".to_string()],
            cpus: 0.5,
            memory_mb: 192,
            pids: 128,
            timeout_sec: 60,
        },
        reset: LabResetSpec {
            strategy: "recreate".to_string(),
            wipe_volumes: true,
            verify: vec![
                "no_containers".to_string(),
                "no_network".to_string(),
                "no_ports".to_string(),
                "no_volumes".to_string(),
                "no_processes".to_string(),
            ],
        },
        content: LabContentSpec {
            briefing: "README.md".to_string(),
            walkthrough: "README.md".to_string(),
            exploit: "exploit/exploit.py".to_string(),
            patch: "patch.md".to_string(),
            detect: "detect.md".to_string(),
            expected: "expected.json".to_string(),
        },
    }
}

fn template_expected() -> LabExpected {
    LabExpected {
        vulnerable: LabExpectedVulnerable {
            marker: "CRUCIBLE_AUTHOR_MARKER".to_string(),
            max_attempts: 2,
            timeout_sec: 60,
        },
        patched: LabExpectedPatched {
            marker_absent: true,
            target_healthy: true,
        },
        reset: LabExpectedReset {
            ports_closed: true,
            containers_gone: true,
            network_gone: true,
            volumes_gone: true,
        },
        limits: LabExpectedLimits {
            memory_mb: 192,
            pids: 128,
            host_load_max: 4.0,
        },
    }
}

fn authored_files(id: &str, title: &str, summary: &str) -> Vec<LabFile> {
    let manifest = template_manifest(id, title, summary);
    let expected = template_expected();
    let readme = format!(
        "# {title}\n\n{summary}\n\nThis is an authored draft template built on a pinned Python base. Edit \
the target, exploit, patch and detection notes, test the vulnerable and patched variants on the \
internal lab network, then export the lab as a signed or unsigned .crucible package. Time: about \
30 minutes. Destructive: none by default; review any changes before sharing.\n"
    );
    let patch = "# Patch\n\nThe template target returns a marker only in the vulnerable variant. Replace \
this file with the vulnerability, the fix and the patched control verification notes before \
exporting the lab package.\n";
    let detect = "# Detection\n\nDescribe at least one log signature, one network signature and one host \
artifact for the vulnerability. Explain which signal is reliable and which is only a hint.\n";
    let exploit = r#"import http.client
import ipaddress
import os
import re
import socket
import sys


def assert_target_allowed():
    token = os.environ.get("CRUCIBLE_LAB_TOKEN", "")
    cidr_text = os.environ.get("CRUCIBLE_LAB_CIDR", "")
    target = os.environ.get("CRUCIBLE_LAB_TARGET_IP", "")
    port_text = os.environ.get("CRUCIBLE_LAB_TARGET_PORT", "")
    if not re.fullmatch(r"[0-9a-f]{32,64}", token):
        raise SystemExit("missing or malformed lab token")
    network = ipaddress.ip_network(cidr_text, strict=True)
    if not network.subnet_of(ipaddress.ip_network("10.42.0.0/16")):
        raise SystemExit("lab CIDR must stay inside 10.42.0.0/16")
    address = ipaddress.ip_address(target)
    if address not in network or address.is_global:
        raise SystemExit("target is outside the lab network")
    if address in (network.network_address, network.broadcast_address):
        raise SystemExit("network and broadcast addresses are not targets")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise SystemExit("invalid target port")
    return str(address), port


def main():
    target, port = assert_target_allowed()
    connection = http.client.HTTPConnection(target, port, timeout=5)
    connection.request("GET", "/probe")
    response = connection.getresponse()
    body = response.read(4096).decode("utf-8", "replace")
    connection.close()
    if response.status == 200 and "CRUCIBLE_AUTHOR_MARKER" in body:
        print("CRUCIBLE_AUTHOR_MARKER")
        return 0
    print(f"refused status={response.status}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
"#;
    let containerfile = format!(
        "FROM {PYTHON_REF}\nARG VARIANT=vulnerable\nENV VARIANT=${{VARIANT}}\nWORKDIR /app\n\
COPY app.py /app/app.py\nEXPOSE 8080\nCMD [\"python3\", \"/app/app.py\"]\n"
    );
    let app = r#"import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VARIANT = os.environ.get("VARIANT", "vulnerable")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/probe"):
            body = "CRUCIBLE_AUTHOR_MARKER" if VARIANT != "patched" else "patched control"
        else:
            body = "Authored lab target ready"
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"#;
    vec![
        LabFile {
            name: "lab.json".to_string(),
            content: serde_json::to_string_pretty(&manifest).unwrap_or_default(),
        },
        LabFile {
            name: "README.md".to_string(),
            content: readme,
        },
        LabFile {
            name: "patch.md".to_string(),
            content: patch.to_string(),
        },
        LabFile {
            name: "detect.md".to_string(),
            content: detect.to_string(),
        },
        LabFile {
            name: "expected.json".to_string(),
            content: serde_json::to_string_pretty(&expected).unwrap_or_default(),
        },
        LabFile {
            name: "exploit/exploit.py".to_string(),
            content: exploit.to_string(),
        },
        LabFile {
            name: "target/Containerfile".to_string(),
            content: containerfile,
        },
        LabFile {
            name: "target/app.py".to_string(),
            content: app.to_string(),
        },
    ]
}

fn files_digest(files: &[LabFile]) -> String {
    let mut lines = Vec::new();
    for file in files {
        lines.push(format!(
            "{}={}",
            file.name,
            sha256_hex(file.content.as_bytes())
        ));
    }
    lines.sort();
    sha256_hex(lines.join("\n").as_bytes())
}

pub fn author_create(
    store: &Store,
    id: &str,
    title: &str,
    summary: &str,
) -> Result<LabPackageRecord, AppError> {
    let id = id.trim();
    let title = title.trim();
    let summary = summary.trim();
    if !is_slug(id) {
        return Err(invalid(
            "lab id must be 2..40 lowercase letters, digits or dashes",
        ));
    }
    if !is_printable(title) || title.len() > 160 {
        return Err(invalid("lab title must be 1..160 printable characters"));
    }
    if !is_printable(summary) || summary.len() > 400 {
        return Err(invalid("lab summary must be 1..400 printable characters"));
    }
    if crate::lab::find_embedded_content(id).is_ok()
        || store
            .list_lab_packages()?
            .iter()
            .any(|record| record.lab_id == id)
    {
        return Err(invalid(format!("lab id is already used: {id}")));
    }
    let files = authored_files(id, title, summary);
    let manifest: LabManifest = serde_json::from_str(
        files
            .iter()
            .find(|file| file.name == "lab.json")
            .map(|file| file.content.as_str())
            .unwrap_or("{}"),
    )
    .map_err(|error| invalid(format!("template manifest is invalid: {error}")))?;
    let expected: LabExpected = serde_json::from_str(
        files
            .iter()
            .find(|file| file.name == "expected.json")
            .map(|file| file.content.as_str())
            .unwrap_or("{}"),
    )
    .map_err(|error| invalid(format!("template expected is invalid: {error}")))?;
    validate_lab_files(&manifest, &expected, &files, id)?;
    let version = "0.1.0".to_string();
    let root = store
        .data_dir()
        .join("lab")
        .join("installed")
        .join(id)
        .join(&version);
    if root.exists() {
        return Err(invalid("authored lab directory already exists"));
    }
    let write_result = (|| -> Result<(), AppError> {
        create_private_dir(&root)?;
        for file in &files {
            let path = root.join(&file.name);
            if let Some(parent) = path.parent() {
                create_private_dir(parent)?;
            }
            write_private_file_new(&path, file.content.as_bytes())?;
        }
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_dir_all(&root);
        return Err(error);
    }
    let record = LabPackageRecord {
        lab_id: id.to_string(),
        version,
        title: title.to_string(),
        author: "local author".to_string(),
        license: "GPL-3.0-or-later".to_string(),
        package_sha256: files_digest(&files),
        signer_public_key: None,
        signature_status: "unsigned".to_string(),
        source: "authored".to_string(),
        installed_at: now_millis(),
    };
    if let Err(error) = store.insert_lab_package(&record) {
        let _ = fs::remove_dir_all(&root);
        return Err(error);
    }
    Ok(record)
}

fn latest_authored(store: &Store, lab_id: &str) -> Result<LabPackageRecord, AppError> {
    store
        .list_lab_packages()?
        .into_iter()
        .find(|record| record.lab_id == lab_id && record.source == "authored")
        .ok_or_else(|| invalid(format!("lab {lab_id} is not an authored package")))
}

pub fn author_save_file(
    store: &Store,
    lab_id: &str,
    relative_path: &str,
    content: &str,
) -> Result<LabContent, AppError> {
    if relative_path.is_empty()
        || relative_path.len() > 160
        || relative_path.contains('\\')
        || relative_path.contains('\0')
    {
        return Err(invalid("authored lab file path is invalid"));
    }
    let allowed = matches!(
        relative_path,
        "lab.json"
            | "README.md"
            | "patch.md"
            | "detect.md"
            | "expected.json"
            | "exploit/exploit.py"
    ) || relative_path
        .strip_prefix("target/")
        .is_some_and(validate_target_file_name);
    if !allowed {
        return Err(invalid(format!(
            "authored lab file path is not editable: {relative_path}"
        )));
    }
    if content.len() > MAX_SINGLE_FILE_BYTES || content.contains('\0') {
        return Err(invalid("authored lab file is too large or contains NUL"));
    }
    let record = latest_authored(store, lab_id)?;
    let root = store
        .data_dir()
        .join("lab")
        .join("installed")
        .join(lab_id)
        .join(&record.version);
    let current = crate::lab_content::load_lab_content_dir(
        &root,
        lab_id,
        "authored",
        Some(record.version.clone()),
        Some(record.author.clone()),
        Some(record.signature_status.clone()),
    )?;
    let mut files = current.files.clone();
    match files.iter_mut().find(|file| file.name == relative_path) {
        Some(file) => file.content = content.to_string(),
        None => files.push(LabFile {
            name: relative_path.to_string(),
            content: content.to_string(),
        }),
    }
    let manifest_text = files
        .iter()
        .find(|file| file.name == "lab.json")
        .map(|file| file.content.as_str())
        .ok_or_else(|| invalid("authored lab.json is missing"))?;
    let expected_text = files
        .iter()
        .find(|file| file.name == "expected.json")
        .map(|file| file.content.as_str())
        .ok_or_else(|| invalid("authored expected.json is missing"))?;
    let manifest: LabManifest = serde_json::from_str(manifest_text)
        .map_err(|error| invalid(format!("authored lab.json is invalid: {error}")))?;
    let expected: LabExpected = serde_json::from_str(expected_text)
        .map_err(|error| invalid(format!("authored expected.json is invalid: {error}")))?;
    validate_lab_files(&manifest, &expected, &files, lab_id)?;
    write_private_file_replace(&root.join(relative_path), content.as_bytes())?;
    let digest = files_digest(&files);
    let mut updated = record.clone();
    updated.package_sha256 = digest;
    updated.title = manifest.title.clone();
    store.update_authored_lab_package(&updated)?;
    crate::lab_content::load_lab_content_dir(
        &root,
        lab_id,
        "authored",
        Some(updated.version.clone()),
        Some(updated.author.clone()),
        Some(updated.signature_status.clone()),
    )
}

#[tauri::command]
pub fn lab_packages(store: State<'_, Store>) -> Result<Vec<LabPackageRecord>, AppError> {
    list_packages(store.inner())
}

#[tauri::command]
pub fn lab_trusted_keys(store: State<'_, Store>) -> Result<Vec<LabTrustedKeyRecord>, AppError> {
    list_trusted_keys(store.inner())
}

#[tauri::command]
pub fn lab_signing_identity(store: State<'_, Store>) -> Result<LabSigningIdentity, AppError> {
    signing_identity(store.inner())
}

#[tauri::command]
pub fn lab_author_create(
    store: State<'_, Store>,
    id: String,
    title: String,
    summary: String,
) -> Result<LabPackageRecord, AppError> {
    author_create(store.inner(), &id, &title, &summary)
}

#[tauri::command]
pub fn lab_author_save_file(
    store: State<'_, Store>,
    lab_id: String,
    relative_path: String,
    content: String,
) -> Result<LabContent, AppError> {
    author_save_file(store.inner(), &lab_id, &relative_path, &content)
}

#[tauri::command]
pub fn lab_export_package(
    store: State<'_, Store>,
    lab_id: String,
    version: String,
    author: String,
    license: String,
    signed: bool,
) -> Result<LabPackageExportResult, AppError> {
    export_package(store.inner(), &lab_id, &version, &author, &license, signed)
}

#[tauri::command]
pub fn lab_package_preview(
    store: State<'_, Store>,
    path: String,
) -> Result<LabPackagePreview, AppError> {
    package_preview(store.inner(), &path)
}

#[tauri::command]
pub fn lab_package_import(
    store: State<'_, Store>,
    settings: State<'_, SettingsStore>,
    path: String,
    selected_labs: Vec<String>,
    trust_unsigned: bool,
    pin_signer: bool,
) -> Result<LabPackageInstallResult, AppError> {
    package_import(
        store.inner(),
        settings.inner(),
        &path,
        &selected_labs,
        trust_unsigned,
        pin_signer,
    )
}

#[tauri::command]
pub fn lab_package_remove(
    store: State<'_, Store>,
    lab_id: String,
    version: String,
) -> Result<(), AppError> {
    package_remove(store.inner(), &lab_id, &version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::SafetyMode;

    fn store() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().expect("tempdir");
        let store =
            Store::open(directory.path().join("data/crucible/crucible.sqlite3")).expect("store");
        (directory, store)
    }

    fn settings_store() -> SettingsStore {
        SettingsStore::for_test(SafetyMode::Safe)
    }

    fn exported_package(
        store: &Store,
        lab_id: &str,
        signed: bool,
    ) -> (String, Vec<u8>, LabPackageManifest) {
        let result = export_package(
            store,
            lab_id,
            "1.0.0",
            "Crucible Test Author",
            "GPL-3.0-or-later",
            signed,
        )
        .expect("export");
        let bytes = fs::read(&result.path).expect("read package");
        (result.path, bytes, result.manifest)
    }

    fn draft_package(
        store: &Store,
        id: &str,
        signed: bool,
    ) -> (String, Vec<u8>, LabPackageManifest) {
        author_create(store, id, "Draft lab", "A draft lab for package tests.").expect("create");
        let result = export_package(
            store,
            id,
            "1.0.0",
            "Crucible Test Author",
            "GPL-3.0-or-later",
            signed,
        )
        .expect("export");
        package_remove(store, id, "0.1.0").expect("remove draft");
        let bytes = fs::read(&result.path).expect("read package");
        (result.path, bytes, result.manifest)
    }

    fn rewrite_zip(bytes: &[u8], change: impl FnOnce(&mut BTreeMap<String, Vec<u8>>)) -> Vec<u8> {
        let mut files = package_zip_entries(bytes).expect("entries");
        change(&mut files);
        let cursor = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(0o600);
        for (name, content) in &files {
            writer.start_file(name.clone(), options).expect("start");
            writer.write_all(content).expect("write");
        }
        writer.finish().expect("finish").into_inner()
    }

    fn refresh_checksums(mut files: BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
        let mut lines = Vec::new();
        for (name, bytes) in &files {
            if name != "checksums.sha256" && name != "signature.ed25519" {
                lines.push(format!("{}  {name}", sha256_hex(bytes)));
            }
        }
        lines.sort();
        files.insert(
            "checksums.sha256".to_string(),
            format!("{}\n", lines.join("\n")).into_bytes(),
        );
        files.remove("signature.ed25519");
        files
    }

    #[test]
    fn export_and_preview_round_trip_without_auto_starting() {
        let (directory, store) = store();
        let _ = directory;
        let (path, bytes, manifest) = exported_package(&store, "stored-xss", false);
        assert_eq!(manifest.schema, PACKAGE_SCHEMA);
        let preview = package_preview(&store, &path).expect("preview");
        assert_eq!(preview.signature_status, "unsigned");
        assert_eq!(preview.labs.len(), 1);
        assert_eq!(preview.labs[0].id, "stored-xss");
        assert_eq!(preview.sha256, sha256_hex(&bytes));
        assert!(
            preview
                .files
                .iter()
                .any(|name| name == "labs/stored-xss/lab.json")
        );
        assert!(store.list_lab_packages().expect("packages").is_empty());
    }

    #[test]
    fn signed_package_requires_pinned_signer_key_and_rejects_tampering() {
        let (_directory, store) = store();
        let settings = settings_store();
        let (path, bytes, manifest) = draft_package(&store, "signed-draft", true);
        assert_eq!(
            manifest.signer_public_key.as_deref().map(str::len),
            Some(64)
        );
        let preview = package_preview(&store, &path).expect("preview");
        assert_eq!(preview.signature_status, "signed");
        assert!(!preview.key_pinned);
        let denied = package_import(
            &store,
            &settings,
            &path,
            &["signed-draft".to_string()],
            false,
            false,
        );
        assert!(denied.is_err());
        let unconfirmed = package_import(
            &store,
            &settings,
            &path,
            &["signed-draft".to_string()],
            false,
            false,
        );
        assert!(unconfirmed.is_err());
        let pinned = package_import(
            &store,
            &settings,
            &path,
            &["signed-draft".to_string()],
            false,
            true,
        )
        .expect("signed import with pinned key");
        assert_eq!(pinned.installed.len(), 1);
        assert_eq!(pinned.signature_status, "signed");
        package_remove(&store, "signed-draft", "1.0.0").expect("remove imported");
        let tampered = rewrite_zip(&bytes, |files| {
            let readme = files
                .get_mut("labs/signed-draft/README.md")
                .expect("readme");
            readme.extend_from_slice(b"tampered");
        });
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let tampered_path = temp_dir.path().join("tampered.crucible");
        fs::write(&tampered_path, &tampered).expect("write tampered");
        let result = package_preview(&store, tampered_path.to_str().expect("path"));
        assert!(result.is_err());
        assert!(store.list_lab_packages().expect("packages").is_empty());
    }

    #[test]
    fn unsigned_package_needs_global_policy_or_one_time_trust() {
        let (_directory, store) = store();
        let settings = settings_store();
        let (path, _bytes, _manifest) = draft_package(&store, "unsigned-draft", false);
        let denied = package_import(
            &store,
            &settings,
            &path,
            &["unsigned-draft".to_string()],
            false,
            false,
        );
        assert!(denied.is_err());
        let installed = package_import(
            &store,
            &settings,
            &path,
            &["unsigned-draft".to_string()],
            true,
            false,
        )
        .expect("trust once");
        assert_eq!(installed.installed.len(), 1);
        let record = store
            .get_lab_package("unsigned-draft", "1.0.0")
            .expect("get")
            .expect("row");
        assert_eq!(record.signature_status, "unsigned");
        assert_eq!(record.source, "imported");
        let root = store
            .data_dir()
            .join("lab/installed/unsigned-draft/1.0.0/lab.json");
        let metadata = fs::metadata(&root).expect("installed file");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let content = crate::lab::find_content(&store, "unsigned-draft").expect("content");
        assert_eq!(content.source, "imported");
    }

    #[test]
    fn package_validation_rejects_traversal_bombs_bad_checksums_and_extra_files() {
        let (_directory, store) = store();
        let (_path, bytes, _manifest) = exported_package(&store, "stored-xss", false);
        let parsed = parse_package(&bytes).expect("parses");
        let prefix = "labs/stored-xss/lab.json";

        let traversal = rewrite_zip(&bytes, |files| {
            let content = files.remove(prefix).expect("lab");
            files.insert("../escape".to_string(), content);
        });
        assert!(parse_package(&traversal).is_err());

        let absolute = rewrite_zip(&bytes, |files| {
            let content = files.remove(prefix).expect("lab");
            files.insert("/etc/passwd".to_string(), content);
        });
        assert!(parse_package(&absolute).is_err());

        let symlink = rewrite_zip(&bytes, |files| {
            files.insert("labs/stored-xss/link".to_string(), b"x".to_vec());
        });
        assert!(parse_package(&symlink).is_err());

        let bad_checksum = rewrite_zip(&bytes, |files| {
            let readme = files.get_mut("labs/stored-xss/README.md").expect("readme");
            readme.extend_from_slice(b"changed");
        });
        assert!(parse_package(&bad_checksum).is_err());

        let extra = rewrite_zip(&bytes, |files| {
            files.insert("notes.txt".to_string(), b"extra".to_vec());
        });
        assert!(parse_package(&extra).is_err());

        let oversized = rewrite_zip(&bytes, |files| {
            files.insert(
                "labs/stored-xss/README.md".to_string(),
                vec![b'a'; MAX_ENTRY_BYTES + 1],
            );
        });
        assert!(parse_package(&oversized).is_err());

        let manifest: LabPackageManifest = parsed.manifest.clone();
        let mut bad_manifest = manifest;
        bad_manifest.min_app_version = "99.0.0".to_string();
        let bad_manifest_bytes = serde_json::to_vec(&bad_manifest).expect("json");
        let updated = rewrite_zip(&bytes, |files| {
            files.insert("manifest.json".to_string(), bad_manifest_bytes.clone());
        });
        let refreshed = {
            let files = package_zip_entries(&updated).expect("entries");
            let files = refresh_checksums(files);
            let mut writer_bytes = Vec::new();
            let cursor = Cursor::new(&mut writer_bytes);
            let mut writer = zip::ZipWriter::new(cursor);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(0o600);
            for (name, content) in &files {
                writer.start_file(name.clone(), options).expect("start");
                writer.write_all(content).expect("write");
            }
            writer.finish().expect("finish");
            writer_bytes
        };
        assert!(parse_package(&refreshed).is_err());
    }

    #[test]
    fn multi_lab_packages_install_only_selected_labs() {
        let (_directory, store) = store();
        let settings = settings_store();
        author_create(
            &store,
            "multi-one",
            "Multi one",
            "First draft lab for packaging.",
        )
        .expect("one");
        author_create(
            &store,
            "multi-two",
            "Multi two",
            "Second draft lab for packaging.",
        )
        .expect("two");
        let content = crate::lab::find_content(&store, "multi-one").expect("content");
        let content2 = crate::lab::find_content(&store, "multi-two").expect("content");
        let manifest = LabPackageManifest {
            schema: PACKAGE_SCHEMA.to_string(),
            version: "1.2.0".to_string(),
            title: "Two lab package".to_string(),
            author: "Teacher".to_string(),
            license: "GPL-3.0-or-later".to_string(),
            min_app_version: "0.1.0".to_string(),
            runtime: "podman".to_string(),
            labs: vec![
                LabPackageLabRef {
                    id: "multi-one".to_string(),
                    version: "1.2.0".to_string(),
                    title: content.manifest.title.clone(),
                },
                LabPackageLabRef {
                    id: "multi-two".to_string(),
                    version: "1.2.0".to_string(),
                    title: content2.manifest.title.clone(),
                },
            ],
            signer_public_key: None,
        };
        let mut entries = lab_entries_from_content(&content);
        entries.extend(lab_entries_from_content(&content2));
        let bytes = build_package_bytes(&manifest, &entries, None).expect("package");
        package_remove(&store, "multi-one", "0.1.0").expect("remove one");
        package_remove(&store, "multi-two", "0.1.0").expect("remove two");
        let directory = tempfile::tempdir().expect("dir");
        let path = directory.path().join("two.crucible");
        fs::write(&path, &bytes).expect("write");
        let result = package_import(
            &store,
            &settings,
            path.to_str().expect("path"),
            &["multi-two".to_string()],
            true,
            false,
        )
        .expect("import");
        assert_eq!(result.installed.len(), 1);
        assert_eq!(result.installed[0].lab_id, "multi-two");
        assert!(
            store
                .get_lab_package("multi-one", "1.2.0")
                .expect("get")
                .is_none()
        );
        assert_eq!(
            crate::lab::find_content(&store, "multi-two")
                .expect("content")
                .source,
            "imported"
        );
    }

    #[test]
    fn authoring_creates_edits_validates_and_exports_a_lab() {
        let (_directory, store) = store();
        let record = author_create(
            &store,
            "my-first-lab",
            "My first lab",
            "A draft lab created in Crucible authoring.",
        )
        .expect("create");
        assert_eq!(record.source, "authored");
        let content = crate::lab::find_content(&store, "my-first-lab").expect("installed draft");
        assert_eq!(content.source, "authored");
        assert!(content.manifest.track == "Web & API");
        let updated = author_save_file(
            &store,
            "my-first-lab",
            "README.md",
            &format!("{}\n", content.readme),
        )
        .expect("save");
        assert!(updated.readme.len() > content.readme.len());
        let rejected = author_save_file(&store, "my-first-lab", "../escape", "bad");
        assert!(rejected.is_err());
        let bad_manifest = content
            .files
            .iter()
            .find(|file| file.name == "lab.json")
            .map(|file| file.content.replace("\"my-first-lab\"", "\"other-lab\""))
            .expect("manifest");
        assert!(author_save_file(&store, "my-first-lab", "lab.json", &bad_manifest).is_err());
        let exported = export_package(
            &store,
            "my-first-lab",
            "0.1.0",
            "Local Author",
            "GPL-3.0-or-later",
            true,
        )
        .expect("export");
        let preview = package_preview(&store, &exported.path).expect("preview");
        assert_eq!(preview.signature_status, "signed");
        assert_eq!(preview.labs[0].id, "my-first-lab");
        package_remove(&store, "my-first-lab", "0.1.0").expect("remove");
        assert!(store.list_lab_packages().expect("list").is_empty());
    }

    #[test]
    fn signing_identity_is_private_and_stable() {
        let (_directory, store) = store();
        let first = signing_identity(&store).expect("identity");
        let second = signing_identity(&store).expect("identity");
        assert_eq!(first.public_key, second.public_key);
        assert_eq!(first.fingerprint, second.fingerprint);
        let path = signing_key_path(&store);
        let metadata = fs::metadata(&path).expect("key metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert!(fs::read_to_string(&path).expect("key").trim().len() == 64);
    }
}

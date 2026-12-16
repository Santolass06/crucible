use std::collections::HashMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::ble::adv::hex_decode;
use crate::ble::crypto::public_key_from_xy;
use crate::error::AppError;

const MODELS_JSON: &str = include_str!("../../../content/ble/fastpair_models.json");
const MODEL_IDS_CSV: &str = include_str!("../../../content/ble/model_ids.csv");

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelsFile {
    schema: String,
    version: String,
    source: String,
    license: String,
    attribution: String,
    models: Vec<ModelEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelEntry {
    model_id: u32,
    name: String,
    vendor: String,
    device_type: String,
    features: Vec<String>,
    public_key: String,
    source: String,
    license: String,
}

#[derive(Debug, Clone)]
pub struct ModelKeyEntry {
    pub model_id: u32,
    pub name: String,
    pub vendor: String,
    pub device_type: String,
    pub features: Vec<String>,
    pub public_key_xy: [u8; 64],
    pub source: String,
    pub license: String,
}

#[derive(Debug, Clone)]
pub struct CatalogEntry {
    pub name: String,
    pub vendor: String,
    pub device_type: String,
    pub supports_tracking: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FastPairModelView {
    pub model_id: u32,
    pub model_id_hex: String,
    pub known: bool,
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub device_type: Option<String>,
    pub features: Vec<String>,
    pub has_public_key: bool,
    pub public_key_source: Option<String>,
    pub license: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FastPairModelCatalog {
    pub version: String,
    pub source: String,
    pub license: String,
    pub attribution: String,
    pub keyed_models: usize,
    pub catalog_models: usize,
}

struct ModelDb {
    version: String,
    source: String,
    license: String,
    attribution: String,
    keyed: HashMap<u32, ModelKeyEntry>,
    catalog: HashMap<u32, CatalogEntry>,
}

static MODEL_DB: OnceLock<Result<ModelDb, String>> = OnceLock::new();

fn parse_csv_line(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    let mut field_started = false;
    while let Some(character) = chars.next() {
        if quoted {
            if character == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    quoted = false;
                }
            } else {
                current.push(character);
            }
            continue;
        }
        match character {
            '"' if current.is_empty() && !field_started => {
                quoted = true;
                field_started = true;
            }
            ',' => {
                fields.push(current.trim().to_string());
                current.clear();
                field_started = false;
            }
            '\r' => {}
            _ => {
                current.push(character);
                field_started = true;
            }
        }
    }
    if quoted {
        return Err("unterminated CSV quote".to_string());
    }
    fields.push(current.trim().to_string());
    Ok(fields)
}

fn build_db() -> Result<ModelDb, String> {
    let parsed: ModelsFile = serde_json::from_str(MODELS_JSON)
        .map_err(|error| format!("model JSON is invalid: {error}"))?;
    if parsed.schema != "crucible.fastpair-models/v1" {
        return Err("model JSON schema must be crucible.fastpair-models/v1".to_string());
    }
    let mut keyed = HashMap::new();
    for model in parsed.models {
        if model.model_id > 0x00ff_ffff {
            return Err(format!("model ID {} is outside 24 bits", model.model_id));
        }
        if model.license != "CC-BY-4.0" || model.source.trim().is_empty() {
            return Err(format!(
                "model {} is missing source or license",
                model.model_id
            ));
        }
        let bytes = hex_decode(&model.public_key)
            .map_err(|error| format!("model {} public key: {error}", model.model_id))?;
        if bytes.len() != 64 {
            return Err(format!(
                "model {} public key must be 64 bytes",
                model.model_id
            ));
        }
        let mut xy = [0_u8; 64];
        xy.copy_from_slice(&bytes);
        public_key_from_xy(&xy)
            .map_err(|error| format!("model {} public key: {error}", model.model_id))?;
        if keyed
            .insert(
                model.model_id,
                ModelKeyEntry {
                    model_id: model.model_id,
                    name: model.name,
                    vendor: model.vendor,
                    device_type: model.device_type,
                    features: model.features,
                    public_key_xy: xy,
                    source: model.source,
                    license: model.license,
                },
            )
            .is_some()
        {
            return Err(format!("duplicate keyed model ID {}", model.model_id));
        }
    }
    let mut catalog = HashMap::new();
    let mut lines = MODEL_IDS_CSV.lines();
    let header = lines
        .next()
        .ok_or_else(|| "model_ids.csv is empty".to_string())?;
    let header_fields = parse_csv_line(header)?;
    if header_fields.first().map(String::as_str) != Some("Model ID") {
        return Err("model_ids.csv header is invalid".to_string());
    }
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let fields = parse_csv_line(line)?;
        if fields.len() != 6 {
            return Err("model_ids.csv row must have six fields".to_string());
        }
        let model_id: u32 = fields[0]
            .parse()
            .map_err(|_| format!("model_ids.csv has invalid model ID {}", fields[0]))?;
        if model_id > 0x00ff_ffff {
            return Err(format!(
                "model_ids.csv model ID {model_id} is outside 24 bits"
            ));
        }
        let display = if fields[4].is_empty() {
            fields[1].clone()
        } else {
            fields[4].clone()
        };
        catalog.insert(
            model_id,
            CatalogEntry {
                name: display,
                vendor: fields[2].clone(),
                device_type: fields[3].clone(),
                supports_tracking: fields[5].eq_ignore_ascii_case("true"),
            },
        );
    }
    Ok(ModelDb {
        version: parsed.version,
        source: parsed.source,
        license: parsed.license,
        attribution: parsed.attribution,
        keyed,
        catalog,
    })
}

fn db() -> Result<&'static ModelDb, AppError> {
    match MODEL_DB.get_or_init(build_db) {
        Ok(db) => Ok(db),
        Err(error) => Err(AppError::new(format!(
            "embedded Fast Pair model database is invalid: {error}"
        ))),
    }
}

pub fn catalog_info() -> Result<FastPairModelCatalog, AppError> {
    let db = db()?;
    Ok(FastPairModelCatalog {
        version: db.version.clone(),
        source: db.source.clone(),
        license: db.license.clone(),
        attribution: db.attribution.clone(),
        keyed_models: db.keyed.len(),
        catalog_models: db.catalog.len(),
    })
}

pub fn lookup_model(model_id: u32) -> Result<FastPairModelView, AppError> {
    let db = db()?;
    let model_hex = format!("0x{model_id:06X}");
    if let Some(entry) = db.keyed.get(&model_id) {
        return Ok(FastPairModelView {
            model_id,
            model_id_hex: model_hex,
            known: true,
            name: Some(entry.name.clone()),
            vendor: Some(entry.vendor.clone()),
            device_type: Some(entry.device_type.clone()),
            features: entry.features.clone(),
            has_public_key: true,
            public_key_source: Some(entry.source.clone()),
            license: Some(entry.license.clone()),
            source: Some("WhisperPair model database (CC BY 4.0)".to_string()),
        });
    }
    if let Some(entry) = db.catalog.get(&model_id) {
        return Ok(FastPairModelView {
            model_id,
            model_id_hex: model_hex,
            known: true,
            name: Some(entry.name.clone()),
            vendor: if entry.vendor.is_empty() {
                None
            } else {
                Some(entry.vendor.clone())
            },
            device_type: Some(entry.device_type.clone()),
            features: Vec::new(),
            has_public_key: false,
            public_key_source: None,
            license: Some(db.license.clone()),
            source: Some("WhisperPair model ID catalog (CC BY 4.0)".to_string()),
        });
    }
    Ok(FastPairModelView {
        model_id,
        model_id_hex: model_hex,
        known: false,
        name: None,
        vendor: None,
        device_type: None,
        features: Vec::new(),
        has_public_key: false,
        public_key_source: None,
        license: None,
        source: None,
    })
}

pub fn public_key_xy(model_id: u32) -> Result<Option<[u8; 64]>, AppError> {
    Ok(db()?.keyed.get(&model_id).map(|entry| entry.public_key_xy))
}

pub fn search_models(query: &str, limit: usize) -> Result<Vec<FastPairModelView>, AppError> {
    let db = db()?;
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Ok(Vec::new());
    }
    let limit = limit.clamp(1, 50);
    let mut results: Vec<FastPairModelView> = Vec::new();
    for (model_id, entry) in &db.keyed {
        if format!("{model_id} {model_id:06x} {} {}", entry.name, entry.vendor)
            .to_ascii_lowercase()
            .contains(&needle)
        {
            results.push(lookup_model(*model_id)?);
        }
    }
    for (model_id, entry) in &db.catalog {
        if results.len() >= limit * 4 {
            break;
        }
        if db.keyed.contains_key(model_id) {
            continue;
        }
        if format!("{model_id} {model_id:06x} {} {}", entry.name, entry.vendor)
            .to_ascii_lowercase()
            .contains(&needle)
        {
            results.push(lookup_model(*model_id)?);
        }
    }
    results.sort_by_key(|entry| (!entry.has_public_key, entry.model_id));
    results.truncate(limit);
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_models_validate_keys_and_catalog_counts() {
        let info = catalog_info().expect("catalog");
        assert_eq!(info.keyed_models, 25);
        assert!(info.catalog_models >= 2800);
        assert_eq!(info.license, "CC-BY-4.0");
        for model_id in [1917389_u32, 13386638, 15984097] {
            let key = public_key_xy(model_id).expect("lookup").expect("key");
            assert!(public_key_from_xy(&key).is_ok());
        }
    }

    #[test]
    fn model_lookup_resolves_keyed_catalog_and_unknown_ids() {
        let known = lookup_model(1917389).expect("lookup");
        assert!(known.known);
        assert!(known.has_public_key);
        assert_eq!(known.name.as_deref(), Some("JBL Clip 5"));
        assert_eq!(known.model_id_hex, "0x1D41CD");
        assert_eq!(
            known.vendor.as_deref(),
            Some("Harman International Industries, Inc.")
        );
        assert_eq!(known.license.as_deref(), Some("CC-BY-4.0"));

        let high_bit = lookup_model(0xf00000).expect("lookup");
        assert!(high_bit.known);
        assert!(!high_bit.has_public_key);
        assert_eq!(high_bit.name.as_deref(), Some("Bose QuietComfort 35 II"));
        assert_eq!(public_key_xy(0xf00000).expect("key lookup"), None);

        let unknown = lookup_model(0x00ff_fffe).expect("lookup");
        assert!(!unknown.known);
        assert!(!unknown.has_public_key);
        assert_eq!(unknown.name, None);
        assert_eq!(unknown.model_id_hex, "0xFFFFFE");
    }

    #[test]
    fn model_search_handles_quoted_csv_names_and_limits() {
        let results = search_models("jbl clip", 5).expect("search");
        assert!(
            results
                .iter()
                .any(|entry| entry.model_id == 1917389 && entry.has_public_key)
        );
        assert!(search_models("   ", 5).expect("empty").is_empty());
        let limited = search_models("sony", 3).expect("search");
        assert!(limited.len() <= 3);
    }

    #[test]
    fn csv_parser_handles_commas_and_quotes() {
        let parsed = parse_csv_line("123,\"Speaker, Mini\",Vendor,SPEAKER,\"Name \"\"X\"\"\",TRUE")
            .expect("csv");
        assert_eq!(parsed.len(), 6);
        assert_eq!(parsed[1], "Speaker, Mini");
        assert_eq!(parsed[4], "Name \"X\"");
        assert!(parse_csv_line("\"unterminated").is_err());
    }
}

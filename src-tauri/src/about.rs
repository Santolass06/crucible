use serde::Serialize;

use crate::updates::sha256_hex;

const LICENSE: &str = include_str!("../../LICENSE");
const ATTRIBUTION: &str = include_str!("../../ATTRIBUTION.md");
const THIRD_PARTY_NOTICES: &str = include_str!("../../THIRD-PARTY-NOTICES.md");
const TERMS: &str = include_str!("../../TERMS.md");

pub const UPSTREAM_PROJECT: &str = "StrykerOSS";
pub const UPSTREAM_URL: &str = "https://github.com/zalexdev/strykerapp";
pub const UPSTREAM_COMMIT: &str = "7590566";
pub const UPSTREAM_LICENSE: &str = "GNU General Public License v3.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AboutDocument {
    pub id: String,
    pub title: String,
    pub bytes: usize,
    pub sha256: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AboutInfo {
    pub name: String,
    pub version: String,
    pub license: String,
    pub upstream_project: String,
    pub upstream_url: String,
    pub upstream_commit: String,
    pub upstream_license: String,
    pub documents: Vec<AboutDocument>,
}

fn document(id: &str, title: &str, content: &str) -> AboutDocument {
    AboutDocument {
        id: id.to_string(),
        title: title.to_string(),
        bytes: content.len(),
        sha256: sha256_hex(content.as_bytes()),
        content: content.to_string(),
    }
}

pub fn about_info() -> AboutInfo {
    AboutInfo {
        name: "Crucible".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        license: "GPL-3.0-only".to_string(),
        upstream_project: UPSTREAM_PROJECT.to_string(),
        upstream_url: UPSTREAM_URL.to_string(),
        upstream_commit: UPSTREAM_COMMIT.to_string(),
        upstream_license: UPSTREAM_LICENSE.to_string(),
        documents: vec![
            document("license", "GNU General Public License v3.0", LICENSE),
            document("attribution", "Upstream attribution", ATTRIBUTION),
            document(
                "third-party-notices",
                "Third-party notices",
                THIRD_PARTY_NOTICES,
            ),
            document("terms", "Terms and acceptable use", TERMS),
        ],
    }
}

#[tauri::command]
pub fn about_documents() -> AboutInfo {
    about_info()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_info_embeds_the_repository_legal_documents_and_upstream_commit() {
        let info = about_info();
        assert_eq!(info.name, "Crucible");
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.license, "GPL-3.0-only");
        assert_eq!(info.upstream_project, "StrykerOSS");
        assert_eq!(info.upstream_url, "https://github.com/zalexdev/strykerapp");
        assert_eq!(info.upstream_commit, "7590566");
        assert_eq!(info.documents.len(), 4);

        let license = info
            .documents
            .iter()
            .find(|item| item.id == "license")
            .expect("license");
        assert!(license.content.contains("GNU GENERAL PUBLIC LICENSE"));
        assert_eq!(license.bytes, license.content.len());
        assert_eq!(license.sha256.len(), 64);

        let attribution = info
            .documents
            .iter()
            .find(|item| item.id == "attribution")
            .expect("attribution");
        assert!(attribution.content.contains("7590566"));
        assert!(attribution.content.contains("StrykerOSS"));

        let notices = info
            .documents
            .iter()
            .find(|item| item.id == "third-party-notices")
            .expect("notices");
        assert!(notices.content.contains("Third-Party Notices"));
        assert!(notices.content.contains("tauri"));

        let terms = info
            .documents
            .iter()
            .find(|item| item.id == "terms")
            .expect("terms");
        assert!(terms.content.contains("Terms"));
    }
}

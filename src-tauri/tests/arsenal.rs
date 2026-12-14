use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crucible_lib::arsenal::{ArsenalStore, ExploitSearchHit, parse_searchsploit_json, search};
use serde_json::{Value, json};
use tempfile::tempdir;

const FIXTURE: &str = r#"
{
  "SEARCH": "apache",
  "DB_PATH": "/usr/share/exploitdb",
  "RESULTS_EXPLOIT": [
    {
      "Title": "Apache 2.4.49 Path Traversal",
      "Path": "/usr/share/exploitdb/exploits/linux/remote/50383.py",
      "Date": "2021-10-11",
      "Author": "tester",
      "Type": "remote",
      "Platform": "linux",
      "CVE": "CVE-2021-41773"
    },
    {
      "Title": "WordPress Plugin SQL Injection",
      "Path": "/usr/share/exploitdb/exploits/php/webapps/49999.txt",
      "Date": "2021-01-01",
      "Type": "webapps",
      "Platform": "php",
      "CVE": ["CVE-2020-12345", "OSVDB-1234", "cve-2020-12345"]
    },
    {
      "Title": "Result without a path",
      "Date": "2020-01-01",
      "Type": "local",
      "Platform": "linux",
      "CVE": ""
    },
    {
      "Title": "Result with a malformed CVE list",
      "Path": "/usr/share/exploitdb/exploits/linux/local/40000.c",
      "Date": "2020-01-01",
      "Type": "local",
      "Platform": "linux",
      "CVE": ["CVE-2020-0001", 7]
    }
  ],
  "RESULTS_SHELLCODE": [],
  "RESULTS_TOTAL": 4
}
"#;

fn hit(id: &str, title: &str, path: &str, cve: Vec<&str>) -> ExploitSearchHit {
    ExploitSearchHit {
        id: id.to_string(),
        title: title.to_string(),
        path: path.to_string(),
        kind: "remote".to_string(),
        platform: "linux".to_string(),
        date: "2021-10-11".to_string(),
        cve: cve.into_iter().map(str::to_string).collect(),
    }
}

fn entry_json(id: &str, path: &str) -> Value {
    json!({
        "id": id,
        "title": format!("Entry {id}"),
        "path": path,
        "source": "searchsploit",
        "cve": [],
        "importedAt": 1,
        "notes": ""
    })
}

fn private_store_path(directory: &Path) -> std::path::PathBuf {
    let path = directory.join("crucible").join("arsenal.json");
    let store = ArsenalStore::open(&path).expect("create arsenal directory");
    drop(store);
    path
}

#[test]
fn parse_fixture_accepts_cve_strings_and_arrays_and_skips_malformed_items() {
    let hits = parse_searchsploit_json(FIXTURE).expect("parse fixture");
    assert_eq!(hits.len(), 2);

    let first = &hits[0];
    assert_eq!(first.id, "50383");
    assert_eq!(first.title, "Apache 2.4.49 Path Traversal");
    assert_eq!(
        first.path,
        "/usr/share/exploitdb/exploits/linux/remote/50383.py"
    );
    assert_eq!(first.kind, "remote");
    assert_eq!(first.platform, "linux");
    assert_eq!(first.date, "2021-10-11");
    assert_eq!(first.cve, vec!["CVE-2021-41773"]);

    let second = &hits[1];
    assert_eq!(second.id, "49999");
    assert_eq!(second.kind, "webapps");
    assert_eq!(second.cve, vec!["CVE-2020-12345"]);

    let value = serde_json::to_value(first).expect("hit json");
    for key in ["id", "title", "path", "kind", "platform", "date", "cve"] {
        assert!(value.get(key).is_some(), "missing {key}");
    }
}

#[test]
fn parse_dedupes_by_path_and_keeps_the_first_result() {
    let text = r#"
    {
      "RESULTS_EXPLOIT": [
        {"Title": "First", "Path": "/usr/share/exploitdb/exploits/linux/remote/1.py", "Type": "remote", "Platform": "linux", "Date": "2020-01-01", "CVE": ""},
        {"Title": "Second", "Path": "/usr/share/exploitdb/exploits/linux/remote/1.py", "Type": "remote", "Platform": "linux", "Date": "2020-01-01", "CVE": []}
      ]
    }
    "#;
    let hits = parse_searchsploit_json(text).expect("parse duplicates");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].title, "First");
}

#[test]
fn parse_rejects_invalid_top_level_json_and_oversized_input() {
    assert!(parse_searchsploit_json("not json").is_err());
    assert!(parse_searchsploit_json("[]").is_err());
    assert!(parse_searchsploit_json("{}").is_err());
    assert!(parse_searchsploit_json(r#"{"RESULTS_EXPLOIT": {}}"#).is_err());
    assert!(parse_searchsploit_json(r#"{"RESULTS_EXPLOIT": "none"}"#).is_err());

    let oversized = format!("{} {{}}", " ".repeat(4 * 1024 * 1024));
    assert!(parse_searchsploit_json(&oversized).is_err());
}

#[test]
fn parse_caps_the_result_count_at_five_hundred() {
    let results: Vec<Value> = (0..501)
        .map(|index| {
            json!({
                "Title": format!("Exploit {index}"),
                "Path": format!("/usr/share/exploitdb/exploits/linux/remote/{index}.py"),
                "Type": "remote",
                "Platform": "linux",
                "Date": "2020-01-01",
                "CVE": ""
            })
        })
        .collect();
    let text = serde_json::to_string(&json!({"RESULTS_EXPLOIT": results})).expect("fixture json");
    let hits = parse_searchsploit_json(&text).expect("parse capped results");
    assert_eq!(hits.len(), 500);
    assert_eq!(hits[0].id, "0");
    assert_eq!(hits[499].id, "499");
}

#[test]
fn import_persists_entries_in_a_private_store() {
    let directory = tempdir().expect("temp dir");
    let path = directory.path().join("crucible").join("arsenal.json");
    let store = ArsenalStore::open(&path).expect("open store");
    assert!(store.list().expect("empty list").is_empty());

    let hit = hit(
        "50383",
        "Apache 2.4.49 Path Traversal",
        "/usr/share/exploitdb/exploits/linux/remote/50383.py",
        vec!["CVE-2021-41773", "cve-2021-41773"],
    );
    let entry = store.import(&hit).expect("import hit");
    assert_eq!(entry.id, "50383");
    assert_eq!(entry.title, hit.title);
    assert_eq!(entry.path, hit.path);
    assert_eq!(entry.source, "searchsploit");
    assert_eq!(entry.cve, vec!["CVE-2021-41773"]);
    assert!(entry.imported_at > 0);
    assert_eq!(entry.notes, "");

    let value = serde_json::to_value(&entry).expect("entry json");
    assert!(value.get("importedAt").is_some());
    assert!(value.get("imported_at").is_none());

    assert_eq!(store.list().expect("list"), vec![entry.clone()]);

    let mode = fs::metadata(&path)
        .expect("arsenal metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let directory_mode = fs::metadata(path.parent().expect("parent"))
        .expect("directory metadata")
        .permissions()
        .mode();
    assert_eq!(directory_mode & 0o777, 0o700);

    assert!(
        fs::read_dir(path.parent().expect("parent"))
            .expect("read directory")
            .filter_map(Result::ok)
            .all(|entry| !entry.file_name().to_string_lossy().contains(".tmp-"))
    );

    let text = fs::read_to_string(&path).expect("store text");
    assert!(text.contains("\"importedAt\""));
    assert!(!text.contains("\"imported_at\""));

    drop(store);
    let reopened = ArsenalStore::open(&path).expect("reopen store");
    assert_eq!(reopened.list().expect("reopened list"), vec![entry]);
}

#[test]
fn importing_the_same_path_twice_is_idempotent() {
    let directory = tempdir().expect("temp dir");
    let path = directory.path().join("arsenal.json");
    let store = ArsenalStore::open(&path).expect("open store");

    let first = store
        .import(&hit(
            "50383",
            "Apache 2.4.49 Path Traversal",
            "/usr/share/exploitdb/exploits/linux/remote/50383.py",
            vec!["CVE-2021-41773"],
        ))
        .expect("first import");
    let second = store
        .import(&hit(
            "different-id",
            "Same file, different metadata",
            "/usr/share/exploitdb/exploits/linux/remote/50383.py",
            vec![],
        ))
        .expect("duplicate import");

    assert_eq!(first, second);
    assert_eq!(store.list().expect("list").len(), 1);

    drop(store);
    let reopened = ArsenalStore::open(&path).expect("reopen store");
    assert_eq!(reopened.list().expect("reopened list"), vec![first]);
}

#[test]
fn import_rejects_malformed_and_oversized_fields() {
    let directory = tempdir().expect("temp dir");
    let path = directory.path().join("arsenal.json");
    let store = ArsenalStore::open(&path).expect("open store");
    let base = hit(
        "50383",
        "Apache 2.4.49 Path Traversal",
        "/usr/share/exploitdb/exploits/linux/remote/50383.py",
        vec!["CVE-2021-41773"],
    );

    let cases = [
        ExploitSearchHit {
            title: String::new(),
            ..base.clone()
        },
        ExploitSearchHit {
            title: "bad\nname".to_string(),
            ..base.clone()
        },
        ExploitSearchHit {
            title: "t".repeat(501),
            ..base.clone()
        },
        ExploitSearchHit {
            path: String::new(),
            ..base.clone()
        },
        ExploitSearchHit {
            path: "/usr/share/exploitdb/../secret".to_string(),
            ..base.clone()
        },
        ExploitSearchHit {
            path: "bad\0path".to_string(),
            ..base.clone()
        },
        ExploitSearchHit {
            id: "bad id".to_string(),
            ..base.clone()
        },
        ExploitSearchHit {
            cve: vec!["not-a-cve".to_string()],
            ..base.clone()
        },
        ExploitSearchHit {
            cve: vec![String::new()],
            ..base.clone()
        },
        ExploitSearchHit {
            cve: vec!["CVE-2024-0001".to_string(); 65],
            ..base.clone()
        },
        ExploitSearchHit {
            cve: vec![format!("CVE-2024-{}", "9".repeat(60))],
            ..base.clone()
        },
        ExploitSearchHit {
            kind: "bad\tkind".to_string(),
            ..base.clone()
        },
        ExploitSearchHit {
            date: "d".repeat(33),
            ..base.clone()
        },
    ];

    for candidate in cases {
        assert!(
            store.import(&candidate).is_err(),
            "accepted {}",
            candidate.title
        );
    }
    assert!(store.list().expect("list").is_empty());
    assert!(!path.exists());
}

#[test]
fn store_rejects_malformed_documents_and_tightens_permissions() {
    let directory = tempdir().expect("temp dir");
    let parent = directory.path().join("crucible");
    let marker = parent.join("arsenal.json");
    drop(ArsenalStore::open(&marker).expect("create parent"));

    let valid_entry = entry_json("1", "/usr/share/exploitdb/exploits/linux/remote/1.py");
    let duplicate_entry = entry_json("2", "/usr/share/exploitdb/exploits/linux/remote/1.py");
    let invalid_entry = json!({
        "id": "3",
        "title": "",
        "path": "/usr/share/exploitdb/exploits/linux/remote/3.py",
        "source": "searchsploit",
        "cve": [],
        "importedAt": 1,
        "notes": ""
    });

    let cases = [
        "not json".to_string(),
        serde_json::to_string(&json!({"version": 2, "entries": []})).expect("version doc"),
        serde_json::to_string(&json!({"version": 1, "entries": [invalid_entry]}))
            .expect("invalid entry doc"),
        serde_json::to_string(&json!({"version": 1, "entries": [valid_entry, duplicate_entry]}))
            .expect("duplicate doc"),
    ];

    for (index, text) in cases.iter().enumerate() {
        let path = parent.join(format!("case-{index}.json"));
        fs::write(&path, text).expect("write document");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("set mode");
        assert!(
            ArsenalStore::open(&path).is_err(),
            "case {index} was accepted"
        );
        let mode = fs::metadata(&path)
            .expect("case metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn store_rejects_the_five_hundred_first_entry() {
    let directory = tempdir().expect("temp dir");
    let path = private_store_path(directory.path());
    let entries: Vec<Value> = (0..500)
        .map(|index| {
            entry_json(
                &index.to_string(),
                &format!("/usr/share/exploitdb/exploits/linux/remote/{index}.py"),
            )
        })
        .collect();
    let document = json!({"version": 1, "entries": entries});
    fs::write(&path, serde_json::to_vec(&document).expect("document")).expect("write store");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("set mode");

    let store = ArsenalStore::open(&path).expect("open full store");
    assert_eq!(store.list().expect("list").len(), 500);
    let error = store
        .import(&hit(
            "new",
            "New entry",
            "/usr/share/exploitdb/exploits/linux/remote/new.py",
            vec![],
        ))
        .expect_err("capacity error");
    assert!(error.message.contains("500"));
    assert_eq!(store.list().expect("list").len(), 500);
}

#[tokio::test]
async fn search_rejects_unusable_queries_before_resolving_searchsploit() {
    assert!(search("").await.is_err());
    assert!(search("   ").await.is_err());
    assert!(search("bad\nquery").await.is_err());
    assert!(search("bad\tquery").await.is_err());
    assert!(search("-h").await.is_err());
    assert!(search(&"q".repeat(257)).await.is_err());
}

#[test]
fn store_rejects_out_of_range_imported_at() {
    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("arsenal.json");
    std::fs::write(
        &path,
        r#"{"version":1,"entries":[{"id":"x","title":"x","path":"x","source":"searchsploit","cve":[],"importedAt":9223372036854775807,"notes":""}]}"#,
    )
    .expect("write store");
    let result = ArsenalStore::open(&path).and_then(|store| store.list());
    assert!(result.is_err());
}

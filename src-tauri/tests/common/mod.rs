#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Deserialize)]
pub struct Fixture {
    pub description: String,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub default: Option<Response>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Route {
    pub path: String,
    pub status: u16,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Response {
    pub status: u16,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: String,
}

pub fn load_fixture(relative: &str) -> Fixture {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("content")
        .join("cve-pack")
        .join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read fixture {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("parse fixture {}: {error}", path.display()))
}

pub struct FixtureServer {
    address: String,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FixtureServer {
    pub fn start(fixture: Fixture) -> Self {
        let routes = fixture.routes;
        let default = fixture.default.unwrap_or(Response {
            status: 404,
            headers: HashMap::new(),
            body: "Not found".to_string(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture server");
        let address = listener.local_addr().expect("fixture address").to_string();
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let server_connections = Arc::clone(&connections);
        let server_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if server_stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
                let routes = routes.clone();
                let default = default.clone();
                thread::spawn(move || {
                    serve(&mut stream, &routes, &default);
                });
            }
        });
        Self {
            address,
            connections,
            stop,
            handle: Some(handle),
        }
    }

    pub fn target(&self) -> String {
        self.address.clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.address);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve(stream: &mut TcpStream, routes: &[Route], default: &Response) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut request = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => request.extend_from_slice(&chunk[..read]),
        }
    }
    let text = String::from_utf8_lossy(&request);
    let target = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    let selected = routes
        .iter()
        .find(|route| route.path == target)
        .map(|route| Response {
            status: route.status,
            headers: route.headers.clone(),
            body: route.body.clone(),
        })
        .unwrap_or_else(|| default.clone());
    let reason = match selected.status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Response",
    };
    let mut response = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        selected.status,
        reason,
        selected.body.len()
    );
    for (name, value) in &selected.headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    response.push_str(&selected.body);
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

pub struct SilentServer {
    address: String,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
    handle: Option<JoinHandle<()>>,
}

impl SilentServer {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind silent server");
        let address = listener.local_addr().expect("silent address").to_string();
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let streams = Arc::new(Mutex::new(Vec::new()));
        let server_connections = Arc::clone(&connections);
        let server_stop = Arc::clone(&stop);
        let server_streams = Arc::clone(&streams);
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if server_stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = stream else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
                server_streams
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(stream);
            }
        });
        Self {
            address,
            connections,
            stop,
            streams,
            handle: Some(handle),
        }
    }

    pub fn target(&self) -> String {
        self.address.clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for SilentServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.address);
        self.streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub struct RawServer {
    address: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RawServer {
    pub fn start(response: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind raw server");
        let address = listener.local_addr().expect("raw address").to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if server_stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    break;
                };
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        Self {
            address,
            stop,
            handle: Some(handle),
        }
    }

    pub fn target(&self) -> String {
        self.address.clone()
    }
}

impl Drop for RawServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.address);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub fn synthetic_pack(variants: &[(&str, &str, Option<&str>)], timeout_ms: u32) -> String {
    let mut variant_values = Vec::new();
    for (id, mode, warning) in variants {
        let mut variant = json!({
            "id": id,
            "title": format!("Synthetic {id} variant"),
            "mode": mode,
            "kind": "http-baseline-diff",
            "timeoutMs": timeout_ms,
            "maxRequests": 2,
            "description": "Synthetic fixture variant used to test the gate and the engine.",
            "notSent": ["No state change"],
            "probe": {
                "baseline": {
                    "method": "GET",
                    "path": "/baseline",
                    "headers": []
                },
                "baselineExpect": {
                    "status": [200],
                    "bodyAny": ["fixture"]
                },
                "request": {
                    "method": "GET",
                    "path": "/probe",
                    "headers": []
                },
                "expect": {
                    "status": [200],
                    "bodyAll": ["vulnerable"]
                },
                "negative": {
                    "status": [404]
                }
            }
        });
        if let Some(warning) = warning {
            variant["warning"] = Value::String(warning.to_string());
        }
        variant_values.push(variant);
    }
    let entry = json!({
        "id": "TEST-2026-0001",
        "title": "Synthetic CVE entry",
        "severity": "high",
        "cvss": {
            "version": "3.1",
            "score": 8.1,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "source": "test"
        },
        "kev": false,
        "published": "2026-01-01",
        "module": "web",
        "deviceClass": "web",
        "affected": {
            "vendor": "Crucible",
            "product": "Fixture",
            "versions": "test",
            "fixed": "test"
        },
        "market": {
            "wave": "recent-candidates",
            "installedBase": "low",
            "stillSupported": "true",
            "prevalence": "Synthetic test entry.",
            "prevalenceScore": 5,
            "qualityScore": 3,
            "rankScore": 13
        },
        "evidence": "behavioral",
        "remediation": "None; this is a test entry.",
        "falsePositive": "Synthetic false-positive control text.",
        "patchedControl": "Synthetic patched control text.",
        "references": [
            {
                "type": "test",
                "url": "https://example.invalid/test"
            }
        ],
        "variants": variant_values,
        "fixtures": {
            "vulnerable": "fixtures/TEST/vulnerable.json",
            "patched": "fixtures/TEST/patched.json",
            "ambiguous": "fixtures/TEST/ambiguous.json"
        }
    });
    json!({
        "schema": "crucible.cve-pack/v1",
        "packVersion": "2026.1.1",
        "minAppVersion": "0.1.0",
        "publishedAt": "2026-01-01",
        "sourcesFetchedAt": "2026-01-01",
        "license": "GPL-3.0-or-later",
        "entriesSha256": "a".repeat(64),
        "entries": [entry]
    })
    .to_string()
}

pub fn synthetic_fixture() -> Fixture {
    Fixture {
        description: "Synthetic server for engine tests.".to_string(),
        routes: vec![
            Route {
                path: "/baseline".to_string(),
                status: 200,
                headers: HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
                body: "fixture".to_string(),
            },
            Route {
                path: "/probe".to_string(),
                status: 200,
                headers: HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
                body: "vulnerable".to_string(),
            },
        ],
        default: None,
    }
}

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::error::AppError;
use crate::storage::{CveConfidence, CveEvidence, CveStatus};

use super::{Matcher, Probe, ProbeRequest};

const MAX_TARGET_CHARS: usize = 64;
const MAX_REQUEST_BYTES: usize = 8 * 1024;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_LINES: usize = 64;
const MAX_CONTENT_TYPE_CHARS: usize = 128;
const READ_CHUNK_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub display: String,
    pub address: SocketAddrV4,
}

#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub status: CveStatus,
    pub confidence: CveConfidence,
    pub reason: String,
    pub evidence: CveEvidence,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    content_type: Option<String>,
    headers: Vec<String>,
    body: Vec<u8>,
    body_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeError {
    Connect,
    Timeout,
    TooLarge,
    Invalid,
}

impl ProbeError {
    fn code(self) -> &'static str {
        match self {
            ProbeError::Connect => "unreachable",
            ProbeError::Timeout => "timeout",
            ProbeError::TooLarge => "too_large",
            ProbeError::Invalid => "invalid_response",
        }
    }
}

#[derive(Debug)]
struct MatchReport {
    matched: Vec<&'static str>,
    failed: Vec<&'static str>,
}

impl MatchReport {
    fn success(&self) -> bool {
        self.failed.is_empty() && !self.matched.is_empty()
    }

    fn matched_labels(&self) -> Vec<String> {
        self.matched.iter().map(|label| label.to_string()).collect()
    }

    fn failed_labels(&self) -> Vec<String> {
        self.failed.iter().map(|label| label.to_string()).collect()
    }
}

pub fn parse_target(input: &str) -> Result<Target, AppError> {
    let value = input.trim();
    if value.is_empty() || value.chars().count() > MAX_TARGET_CHARS {
        return Err(AppError::invalid(format!(
            "target must be 1 to {MAX_TARGET_CHARS} characters"
        )));
    }
    if value
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(AppError::invalid(
            "target contains whitespace or control characters",
        ));
    }
    if value.contains("://")
        || value.contains('@')
        || value.contains('/')
        || value.contains('?')
        || value.contains('#')
    {
        return Err(AppError::invalid(
            "target must be an IPv4 address with an optional port, not a URL",
        ));
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (value, None),
    };
    if host.contains(':') {
        return Err(AppError::invalid("IPv6 targets are not supported in M2B"));
    }
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| AppError::invalid("target host must be a valid IPv4 address"))?;
    let port = match port {
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| AppError::invalid("target port must be 1 to 65535"))?,
        None => 80,
    };
    let display = if port == 80 {
        ip.to_string()
    } else {
        format!("{ip}:{port}")
    };
    Ok(Target {
        display,
        address: SocketAddrV4::new(ip, port),
    })
}

pub fn run(probe: &Probe, target: &Target, timeout_ms: u32) -> ProbeOutcome {
    let started = Instant::now();
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    let mut evidence = CveEvidence::default();

    let baseline = match send(&probe.baseline, target, timeout) {
        Ok(response) => response,
        Err(error) => {
            evidence.duration_ms = elapsed_millis(started);
            return unknown(format!("baseline_{}", error.code()), evidence);
        }
    };
    record_response(&mut evidence, &baseline, false);
    evidence.requests_sent = 1;

    let baseline_report = probe.baseline_expect.evaluate(&baseline);
    if !baseline_report.success() {
        evidence.matched = baseline_report.matched_labels();
        evidence.failed = baseline_report.failed_labels();
        evidence.duration_ms = elapsed_millis(started);
        return unknown("baseline_mismatch".to_string(), evidence);
    }
    if probe.expect.evaluate(&baseline).success() {
        evidence.duration_ms = elapsed_millis(started);
        return unknown("baseline_already_exposed".to_string(), evidence);
    }

    let response = match send(&probe.request, target, timeout) {
        Ok(response) => response,
        Err(error) => {
            evidence.duration_ms = elapsed_millis(started);
            return unknown(format!("probe_{}", error.code()), evidence);
        }
    };
    record_response(&mut evidence, &response, true);
    evidence.requests_sent = 2;

    let expected = probe.expect.evaluate(&response);
    if expected.success() {
        evidence.matched = expected.matched_labels();
        evidence.failed = Vec::new();
        evidence.duration_ms = elapsed_millis(started);
        return ProbeOutcome {
            status: CveStatus::Vulnerable,
            confidence: CveConfidence::Confirmed,
            reason: "vulnerable_behavior".to_string(),
            evidence,
        };
    }

    let negative = probe.negative.evaluate(&response);
    if negative.success() {
        evidence.matched = negative.matched_labels();
        evidence.failed = expected.failed_labels();
        evidence.duration_ms = elapsed_millis(started);
        return ProbeOutcome {
            status: CveStatus::Safe,
            confidence: CveConfidence::Confirmed,
            reason: "fixed_behavior".to_string(),
            evidence,
        };
    }

    evidence.matched = negative.matched_labels();
    evidence.failed = expected
        .failed_labels()
        .into_iter()
        .chain(negative.failed_labels())
        .collect();
    evidence.duration_ms = elapsed_millis(started);
    unknown("probe_no_match".to_string(), evidence)
}

fn send(
    request: &ProbeRequest,
    target: &Target,
    timeout: Duration,
) -> Result<HttpResponse, ProbeError> {
    let address = std::net::SocketAddr::V4(target.address);
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|error| {
        if matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            ProbeError::Timeout
        } else {
            ProbeError::Connect
        }
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| ProbeError::Connect)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| ProbeError::Connect)?;

    let payload = build_request(request, target)?;
    stream
        .write_all(payload.as_bytes())
        .map_err(|_| ProbeError::Connect)?;
    stream.flush().map_err(|_| ProbeError::Connect)?;

    let deadline = Instant::now() + timeout;
    let mut buffer = Vec::with_capacity(READ_CHUNK_BYTES);
    let mut chunk = [0_u8; READ_CHUNK_BYTES];
    loop {
        if buffer.len() >= MAX_RESPONSE_BYTES {
            return Err(ProbeError::TooLarge);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ProbeError::Timeout);
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| ProbeError::Connect)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                if buffer.len() + read > MAX_RESPONSE_BYTES {
                    return Err(ProbeError::TooLarge);
                }
                buffer.extend_from_slice(&chunk[..read]);
                if find_header_end(&buffer).is_none() && buffer.len() > MAX_HEADER_BYTES {
                    return Err(ProbeError::Invalid);
                }
                if response_complete(&buffer) {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ProbeError::Timeout);
            }
            Err(_) => return Err(ProbeError::Connect),
        }
    }
    parse_response(&buffer)
}

fn build_request(request: &ProbeRequest, target: &Target) -> Result<String, ProbeError> {
    let mut payload = String::with_capacity(512);
    payload.push_str("GET ");
    payload.push_str(&request.path);
    payload.push_str(" HTTP/1.1\r\nHost: ");
    payload.push_str(&target.address.ip().to_string());
    if target.address.port() != 80 {
        payload.push(':');
        payload.push_str(&target.address.port().to_string());
    }
    payload.push_str("\r\nUser-Agent: Crucible/");
    payload.push_str(env!("CARGO_PKG_VERSION"));
    payload.push_str("\r\nConnection: close\r\n");
    if !request
        .headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("accept"))
    {
        payload.push_str("Accept: */*\r\n");
    }
    for header in &request.headers {
        payload.push_str(&header.name);
        payload.push_str(": ");
        payload.push_str(&header.value);
        payload.push_str("\r\n");
    }
    payload.push_str("\r\n");
    if payload.len() > MAX_REQUEST_BYTES {
        return Err(ProbeError::Invalid);
    }
    if payload
        .chars()
        .any(|character| character.is_control() && character != '\r' && character != '\n')
    {
        return Err(ProbeError::Invalid);
    }
    Ok(payload)
}

fn parse_response(buffer: &[u8]) -> Result<HttpResponse, ProbeError> {
    let header_end = find_header_end(buffer).ok_or(ProbeError::Invalid)?;
    if header_end > MAX_HEADER_BYTES {
        return Err(ProbeError::TooLarge);
    }
    let head = String::from_utf8_lossy(&buffer[..header_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(ProbeError::Invalid)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or(ProbeError::Invalid)?;
    if !version.starts_with("HTTP/1.") && !version.starts_with("HTTP/2") {
        return Err(ProbeError::Invalid);
    }
    let status: u16 = parts
        .next()
        .ok_or(ProbeError::Invalid)?
        .parse()
        .map_err(|_| ProbeError::Invalid)?;
    if !(100..=599).contains(&status) {
        return Err(ProbeError::Invalid);
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADER_LINES {
            return Err(ProbeError::TooLarge);
        }
        let (name, value) = line.split_once(':').ok_or(ProbeError::Invalid)?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return Err(ProbeError::Invalid);
        }
        headers.push(format!("{name}: {}", value.trim().to_ascii_lowercase()));
    }
    let content_type = headers
        .iter()
        .find_map(|header| header.strip_prefix("content-type: "))
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or(value)
                .trim()
                .chars()
                .filter(|character| {
                    let code = *character as u32;
                    (0x20..=0x7e).contains(&code)
                })
                .take(MAX_CONTENT_TYPE_CHARS)
                .collect::<String>()
        });
    let body = buffer[header_end + 4..].to_vec();
    let body_sha256 = sha256_hex(&body);
    Ok(HttpResponse {
        status,
        content_type,
        headers,
        body,
        body_sha256,
    })
}

impl Matcher {
    fn evaluate(&self, response: &HttpResponse) -> MatchReport {
        let mut matched = Vec::new();
        let mut failed = Vec::new();
        if !self.status.is_empty() {
            if self.status.contains(&response.status) {
                matched.push("status");
            } else {
                failed.push("status");
            }
        }
        if !self.content_type_any.is_empty() {
            let content_type = response.content_type.as_deref().unwrap_or_default();
            if self
                .content_type_any
                .iter()
                .any(|needle| content_type.contains(&needle.to_ascii_lowercase()))
            {
                matched.push("contentType");
            } else {
                failed.push("contentType");
            }
        }
        if !self.headers_any.is_empty() {
            let needles: Vec<String> = self
                .headers_any
                .iter()
                .map(|needle| needle.to_ascii_lowercase())
                .collect();
            if response
                .headers
                .iter()
                .any(|header| needles.iter().any(|needle| header.contains(needle)))
            {
                matched.push("headers");
            } else {
                failed.push("headers");
            }
        }
        let body = String::from_utf8_lossy(&response.body).to_ascii_lowercase();
        if !self.body_all.is_empty() {
            if self
                .body_all
                .iter()
                .all(|needle| body.contains(&needle.to_ascii_lowercase()))
            {
                matched.push("bodyAll");
            } else {
                failed.push("bodyAll");
            }
        }
        if !self.body_any.is_empty() {
            if self
                .body_any
                .iter()
                .any(|needle| body.contains(&needle.to_ascii_lowercase()))
            {
                matched.push("bodyAny");
            } else {
                failed.push("bodyAny");
            }
        }
        if !self.body_none.is_empty() {
            if self
                .body_none
                .iter()
                .all(|needle| !body.contains(&needle.to_ascii_lowercase()))
            {
                matched.push("bodyNone");
            } else {
                failed.push("bodyNone");
            }
        }
        MatchReport { matched, failed }
    }
}

fn record_response(evidence: &mut CveEvidence, response: &HttpResponse, probe: bool) {
    if probe {
        evidence.probe_status = Some(response.status);
    } else {
        evidence.baseline_status = Some(response.status);
    }
    evidence.content_type = response.content_type.clone();
    evidence.body_sha256 = Some(response.body_sha256.clone());
    evidence.body_bytes = Some(response.body.len());
}

fn unknown(reason: String, evidence: CveEvidence) -> ProbeOutcome {
    ProbeOutcome {
        status: CveStatus::Unknown,
        confidence: CveConfidence::Unknown,
        reason,
        evidence,
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn response_complete(buffer: &[u8]) -> bool {
    let Some(header_end) = find_header_end(buffer) else {
        return false;
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]);
    let mut content_length = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse::<usize>().ok();
        }
    }
    content_length.is_some_and(|length| buffer.len().saturating_sub(header_end + 4) >= length)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use roxmltree::Node;

use crate::storage::{AuditDevice, CveConfidence};

use super::scope::AuditScope;

const MAX_HTTP_BODY: usize = 64 * 1024;
const MAX_HTTP_HEADER: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_TEXT_CHARS: usize = 120;
const MAX_RTSP_BYTES: usize = 8 * 1024;
const MAX_SSDP_RESPONSES: usize = 64;
const MAX_UPNP_DOCUMENTS: usize = 32;
const HTTP_PORTS: &[u16] = &[80, 8080, 8000];
const HTTPS_PORTS: &[u16] = &[443, 8443];
const RTSP_PORTS: &[u16] = &[554, 8554];
const EXTRA_PORTS: &[u16] = &[23, 445];
const UPNP_MULTICAST: (Ipv4Addr, u16) = (Ipv4Addr::new(239, 255, 255, 250), 1900);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationDraft {
    pub protocol: String,
    pub field: String,
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FingerprintResult {
    pub observations: Vec<ObservationDraft>,
    pub device_class: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub identity_confidence: CveConfidence,
    pub fragile: bool,
    pub http_port: Option<u16>,
    pub http_status: Option<u16>,
    pub https_port: Option<u16>,
    pub tls_self_signed: bool,
    pub tls_subject: Option<String>,
    pub tls_issuer: Option<String>,
    pub rtsp_present: bool,
    pub rtsp_anonymous: bool,
    pub rtsp_port: Option<u16>,
    pub telnet_open: bool,
    pub smb_open: bool,
    pub smb1: bool,
    pub onvif_present: bool,
    pub onvif_exposed: bool,
    pub upnp_wan: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsInfo {
    pub subject: String,
    pub issuer: String,
    pub self_signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspResult {
    pub status: u16,
    pub server: Option<String>,
    pub public: Option<String>,
    pub authenticate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpResponse {
    pub source: Ipv4Addr,
    pub location: Option<String>,
    pub server: Option<String>,
    pub search_target: Option<String>,
    pub unique_service_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpDescription {
    pub source: Ipv4Addr,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_types: Vec<String>,
    pub service_types: Vec<String>,
    pub wan_mapping: bool,
    pub gateway: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpSummary {
    pub source: Ipv4Addr,
    pub server: Option<String>,
    pub search_target: Option<String>,
    pub description: Option<UpnpDescription>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintError {
    Unreachable,
    Timeout,
    Invalid,
}

impl FingerprintError {
    pub fn code(self) -> &'static str {
        match self {
            FingerprintError::Unreachable => "unreachable",
            FingerprintError::Timeout => "timeout",
            FingerprintError::Invalid => "invalid_response",
        }
    }
}

pub fn sanitize_text(value: &str, limit: usize) -> Option<String> {
    let mut cleaned = String::new();
    let mut last_space = false;
    for character in value.chars() {
        if character.is_control() {
            if matches!(character, '\n' | '\r' | '\t') && !last_space && !cleaned.is_empty() {
                cleaned.push(' ');
                last_space = true;
            }
            continue;
        }
        if character == ' ' {
            if last_space || cleaned.is_empty() {
                continue;
            }
            last_space = true;
            cleaned.push(' ');
            continue;
        }
        last_space = false;
        cleaned.push(character);
        if cleaned.chars().count() >= limit {
            break;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn extract_title(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>').map(|offset| start + offset)?;
    let close = lower[open_end..]
        .find("</title>")
        .map(|offset| open_end + offset)?;
    let raw = &text[open_end + 1..close];
    let stripped = strip_tags(raw);
    let decoded = decode_entities(&stripped);
    sanitize_text(&decoded, MAX_TEXT_CHARS)
}

fn strip_tags(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut inside = false;
    for character in value.chars() {
        match character {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => output.push(character),
            _ => {}
        }
    }
    output
}

fn decode_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(header, _)| header == name)
        .and_then(|(_, value)| sanitize_text(value, 200))
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_http(buffer: &[u8], truncated: bool) -> Result<HttpResult, FingerprintError> {
    let header_end = find_header_end(buffer).ok_or(FingerprintError::Invalid)?;
    if header_end > MAX_HTTP_HEADER {
        return Err(FingerprintError::Invalid);
    }
    let head = String::from_utf8_lossy(&buffer[..header_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(FingerprintError::Invalid)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or(FingerprintError::Invalid)?;
    if !version.starts_with("HTTP/1.") && !version.starts_with("HTTP/2") {
        return Err(FingerprintError::Invalid);
    }
    let status: u16 = parts
        .next()
        .ok_or(FingerprintError::Invalid)?
        .parse()
        .map_err(|_| FingerprintError::Invalid)?;
    if !(100..=599).contains(&status) {
        return Err(FingerprintError::Invalid);
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(FingerprintError::Invalid);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(FingerprintError::Invalid);
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return Err(FingerprintError::Invalid);
        }
        headers.push((name, value.trim().to_string()));
    }
    let raw_body = &buffer[header_end + 4..];
    let chunked = headers.iter().any(|(name, value)| {
        name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        decode_chunked(raw_body).unwrap_or_else(|| raw_body.to_vec())
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResult {
        status,
        headers,
        body: body.into_iter().take(MAX_HTTP_BODY).collect(),
        truncated,
    })
}

fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut index = 0;
    let mut output = Vec::new();
    loop {
        let line_end = body
            .get(index..)?
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|offset| index + offset)?;
        let size_text = body[index..line_end]
            .split(|byte| *byte == b';')
            .next()
            .and_then(|value| std::str::from_utf8(value).ok())?
            .trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        index = line_end + 2;
        if size == 0 {
            return Some(output);
        }
        if output.len().saturating_add(size) > MAX_HTTP_BODY {
            return None;
        }
        let chunk = body.get(index..index + size)?;
        output.extend_from_slice(chunk);
        if body.get(index + size..index + size + 2) != Some(b"\r\n") {
            return None;
        }
        index += size + 2;
    }
}

pub fn http_get(
    address: SocketAddrV4,
    path: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<HttpResult, FingerprintError> {
    if !path.starts_with('/')
        || path
            .chars()
            .any(|character| !(0x21..=0x7e).contains(&(character as u32)))
    {
        return Err(FingerprintError::Invalid);
    }
    let max_bytes = max_bytes.min(MAX_HTTP_BODY + MAX_HTTP_HEADER);
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&std::net::SocketAddr::V4(address), timeout)
        .map_err(map_connect_error)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(FingerprintError::Timeout);
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| FingerprintError::Unreachable)?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| FingerprintError::Unreachable)?;
    let host = if address.port() == 80 {
        address.ip().to_string()
    } else {
        format!("{}:{}", address.ip(), address.port())
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Crucible/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| FingerprintError::Unreachable)?;
    stream.flush().map_err(|_| FingerprintError::Unreachable)?;
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let mut truncated = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if buffer.is_empty() {
                return Err(FingerprintError::Timeout);
            }
            break;
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| FingerprintError::Unreachable)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                if buffer.len() + read > max_bytes {
                    let room = max_bytes.saturating_sub(buffer.len());
                    buffer.extend_from_slice(&chunk[..room.min(read)]);
                    truncated = true;
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if let Some(header_end) = find_header_end(&buffer) {
                    if header_end > MAX_HTTP_HEADER {
                        return Err(FingerprintError::Invalid);
                    }
                    let head = String::from_utf8_lossy(&buffer[..header_end]);
                    let length = head
                        .split("\r\n")
                        .skip(1)
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, value)| value.trim().parse::<usize>().ok());
                    if let Some(length) = length
                        && buffer.len() >= header_end + 4 + length
                    {
                        break;
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if buffer.is_empty() {
                    return Err(FingerprintError::Timeout);
                }
                break;
            }
            Err(_) => return Err(FingerprintError::Unreachable),
        }
    }
    parse_http(&buffer, truncated)
}

fn map_connect_error(error: std::io::Error) -> FingerprintError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        FingerprintError::Timeout
    } else {
        FingerprintError::Unreachable
    }
}

pub fn rtsp_options(
    address: SocketAddrV4,
    timeout: Duration,
) -> Result<RtspResult, FingerprintError> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&std::net::SocketAddr::V4(address), timeout)
        .map_err(map_connect_error)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(FingerprintError::Timeout);
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| FingerprintError::Unreachable)?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| FingerprintError::Unreachable)?;
    let request = format!(
        "OPTIONS rtsp://{}:{}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Crucible/{}\r\n\r\n",
        address.ip(),
        address.port(),
        env!("CARGO_PKG_VERSION")
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| FingerprintError::Unreachable)?;
    stream.flush().map_err(|_| FingerprintError::Unreachable)?;
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| FingerprintError::Unreachable)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let room = MAX_RTSP_BYTES.saturating_sub(buffer.len());
                if room == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read.min(room)]);
                if find_header_end(&buffer).is_some() {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => return Err(FingerprintError::Unreachable),
        }
    }
    parse_rtsp(&buffer)
}

pub fn parse_rtsp(buffer: &[u8]) -> Result<RtspResult, FingerprintError> {
    let text = String::from_utf8_lossy(buffer);
    let head = text
        .split("\r\n\r\n")
        .next()
        .ok_or(FingerprintError::Invalid)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(FingerprintError::Invalid)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(FingerprintError::Invalid)?;
    if !version.starts_with("RTSP/") {
        return Err(FingerprintError::Invalid);
    }
    let status: u16 = parts
        .next()
        .ok_or(FingerprintError::Invalid)?
        .parse()
        .map_err(|_| FingerprintError::Invalid)?;
    if !(100..=599).contains(&status) {
        return Err(FingerprintError::Invalid);
    }
    let mut server = None;
    let mut public = None;
    let mut authenticate = None;
    for line in lines.take(MAX_HTTP_HEADERS) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = sanitize_text(value, 200);
        match name.trim().to_ascii_lowercase().as_str() {
            "server" => server = server.or(value),
            "public" => public = public.or(value),
            "www-authenticate" => authenticate = authenticate.or(value),
            _ => {}
        }
    }
    Ok(RtspResult {
        status,
        server,
        public,
        authenticate,
    })
}

pub fn parse_ssdp_datagram(text: &str, source: Ipv4Addr) -> Option<SsdpResponse> {
    let mut location = None;
    let mut server = None;
    let mut search_target = None;
    let mut unique_service_name = None;
    for line in text.lines().take(64) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = sanitize_text(value, 300);
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => location = location.or(value),
            "server" => server = server.or(value),
            "st" => search_target = search_target.or(value),
            "usn" => unique_service_name = unique_service_name.or(value),
            _ => {}
        }
    }
    if location.is_none() && search_target.is_none() {
        return None;
    }
    Some(SsdpResponse {
        source,
        location,
        server,
        search_target,
        unique_service_name,
    })
}

pub fn parse_upnp_location(
    value: &str,
    scope: &AuditScope,
    source: Ipv4Addr,
) -> Option<(Ipv4Addr, u16, String)> {
    let value = value.trim();
    let remainder = value.strip_prefix("http://")?;
    if remainder.is_empty() || remainder.contains('@') || remainder.contains('\\') {
        return None;
    }
    let (authority, path) = match remainder.find('/') {
        Some(index) => (&remainder[..index], &remainder[index..]),
        None => (remainder, "/"),
    };
    if authority.is_empty() || path.len() > 512 || path.contains('#') {
        return None;
    }
    if path
        .chars()
        .any(|character| !(0x21..=0x7e).contains(&(character as u32)))
    {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') {
                return None;
            }
            let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
            (host, port)
        }
        None => (authority, 80),
    };
    let host: Ipv4Addr = host.parse().ok()?;
    if host != source || !scope.contains(host) {
        return None;
    }
    Some((host, port, path.to_string()))
}

pub fn parse_upnp_description(
    source: Ipv4Addr,
    bytes: &[u8],
    truncated: bool,
) -> Option<UpnpDescription> {
    if truncated || bytes.len() > MAX_HTTP_BODY {
        return None;
    }
    let xml = std::str::from_utf8(bytes).ok()?;
    if xml.contains("<!ENTITY") || (xml.contains("<!DOCTYPE") && xml.contains('[')) {
        return None;
    }
    let document = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            nodes_limit: 20_000,
            ..roxmltree::ParsingOptions::default()
        },
    )
    .ok()?;
    let mut friendly_name = None;
    let mut manufacturer = None;
    let mut model_name = None;
    let mut model_number = None;
    let mut device_types = Vec::new();
    let mut service_types = Vec::new();
    for node in document.descendants() {
        if !node.is_element() {
            continue;
        }
        let name = node.tag_name().name();
        let text_value =
            |node: Node<'_, '_>| sanitize_text(node.text().unwrap_or_default(), MAX_TEXT_CHARS);
        match name {
            "friendlyName" => friendly_name = friendly_name.or_else(|| text_value(node)),
            "manufacturer" => manufacturer = manufacturer.or_else(|| text_value(node)),
            "modelName" => model_name = model_name.or_else(|| text_value(node)),
            "modelNumber" => model_number = model_number.or_else(|| text_value(node)),
            "deviceType" => {
                if let Some(value) = text_value(node)
                    && device_types.len() < 16
                    && !device_types.contains(&value)
                {
                    device_types.push(value);
                }
            }
            "serviceType" => {
                if let Some(value) = text_value(node)
                    && service_types.len() < 32
                    && !service_types.contains(&value)
                {
                    service_types.push(value);
                }
            }
            _ => {}
        }
    }
    let lower_services: Vec<String> = service_types
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect();
    let wan_mapping = lower_services
        .iter()
        .any(|value| value.contains("wanipconnection") || value.contains("wanpppconnection"));
    let gateway = device_types
        .iter()
        .any(|value| value.to_ascii_lowercase().contains("internetgatewaydevice"));
    Some(UpnpDescription {
        source,
        friendly_name,
        manufacturer,
        model_name,
        model_number,
        device_types,
        service_types,
        wan_mapping,
        gateway,
    })
}

pub fn ssdp_search(scope: &AuditScope, timeout: Duration) -> Vec<SsdpResponse> {
    let deadline = Instant::now() + timeout;
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let request = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\nUser-Agent: Crucible/0.1\r\n\r\n";
    if socket.send_to(request.as_bytes(), UPNP_MULTICAST).is_err() {
        return Vec::new();
    }
    let mut responses = Vec::new();
    let mut buffer = [0_u8; 4096];
    while responses.len() < MAX_SSDP_RESPONSES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let wait = remaining.min(Duration::from_millis(250));
        if socket.set_read_timeout(Some(wait)).is_err() {
            break;
        }
        match socket.recv_from(&mut buffer) {
            Ok((read, source)) => {
                let std::net::SocketAddr::V4(source) = source else {
                    continue;
                };
                if !scope.contains(*source.ip()) {
                    continue;
                }
                let text = String::from_utf8_lossy(&buffer[..read]);
                if let Some(parsed) = parse_ssdp_datagram(&text, *source.ip())
                    && !responses.iter().any(|existing: &SsdpResponse| {
                        existing.source == parsed.source
                            && existing.location == parsed.location
                            && existing.search_target == parsed.search_target
                    })
                {
                    responses.push(parsed);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    responses
}

pub fn upnp_discover(scope: &AuditScope, timeout: Duration) -> Vec<UpnpSummary> {
    let responses = ssdp_search(scope, timeout);
    let mut summaries: Vec<UpnpSummary> = Vec::new();
    let mut seen_sources: HashMap<Ipv4Addr, usize> = HashMap::new();
    for response in responses {
        if let Some(&index) = seen_sources.get(&response.source) {
            if summaries[index].description.is_none()
                && let Some(location) = response.location.as_deref()
            {
                match fetch_upnp_description(scope, &response, location, timeout) {
                    Ok(description) => {
                        summaries[index].description = Some(description);
                        summaries[index].note = None;
                    }
                    Err(note) => summaries[index].note = Some(note),
                }
            }
            continue;
        }
        if summaries.len() >= MAX_UPNP_DOCUMENTS {
            break;
        }
        let mut summary = UpnpSummary {
            source: response.source,
            server: response.server.clone(),
            search_target: response.search_target.clone(),
            description: None,
            note: None,
        };
        if let Some(location) = response.location.as_deref() {
            match fetch_upnp_description(scope, &response, location, timeout) {
                Ok(description) => summary.description = Some(description),
                Err(note) => summary.note = Some(note),
            }
        }
        seen_sources.insert(response.source, summaries.len());
        summaries.push(summary);
    }
    summaries
}

fn fetch_upnp_description(
    scope: &AuditScope,
    response: &SsdpResponse,
    location: &str,
    timeout: Duration,
) -> Result<UpnpDescription, String> {
    let Some((host, port, path)) = parse_upnp_location(location, scope, response.source) else {
        return Err("UPnP location is off-link or invalid; not fetched".to_string());
    };
    let result = http_get(
        SocketAddrV4::new(host, port),
        &path,
        timeout,
        MAX_HTTP_BODY + MAX_HTTP_HEADER,
    )
    .map_err(|error| format!("UPnP description {}", error.code()))?;
    if result.status != 200 {
        return Err(format!("UPnP description returned HTTP {}", result.status));
    }
    parse_upnp_description(host, &result.body, result.truncated)
        .ok_or_else(|| "UPnP description XML is invalid or unsafe".to_string())
}

pub fn tcp_open(address: SocketAddrV4, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&std::net::SocketAddr::V4(address), timeout).is_ok()
}

pub fn parse_tls_client_output(output: &str) -> Option<TlsInfo> {
    let mut subject = None;
    let mut issuer = None;
    for line in output.lines().take(4000) {
        let trimmed = line.trim();
        if subject.is_none()
            && let Some(value) = trimmed.strip_prefix("subject=")
        {
            subject = sanitize_text(value, 200);
        }
        if issuer.is_none()
            && let Some(value) = trimmed.strip_prefix("issuer=")
        {
            issuer = sanitize_text(value, 200);
        }
        if subject.is_some() && issuer.is_some() {
            break;
        }
    }
    let subject = subject?;
    let issuer = issuer.unwrap_or_else(|| subject.clone());
    let self_signed = subject == issuer;
    Some(TlsInfo {
        subject,
        issuer,
        self_signed,
    })
}

pub fn tls_inspect(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<TlsInfo> {
    let binary = crate::tools::locate_binary("openssl")?;
    let target = format!("{ip}:{port}");
    let captured = crate::command::capture_argv_blocking(
        &binary,
        &["s_client", "-connect", target.as_str(), "-showcerts"],
        timeout,
        64 * 1024,
    )
    .ok()?;
    let mut text = String::from_utf8_lossy(&captured.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&captured.stderr));
    parse_tls_client_output(&text)
}

pub fn classify(
    device: &AuditDevice,
    http_status: Option<u16>,
    rtsp_present: bool,
    smb_present: bool,
    upnp: &[UpnpDescription],
) -> String {
    if device.is_gateway {
        return "router".to_string();
    }
    let mut hint = String::new();
    if device.is_gateway {
        hint.push_str("router ");
    }
    if let Some(title) = device_title_hint(device) {
        hint.push_str(&title.to_ascii_lowercase());
    }
    for description in upnp {
        if description.gateway {
            return "router".to_string();
        }
        if let Some(device_type) = description.device_types.first()
            && device_type.to_ascii_lowercase().contains("printer")
        {
            return "printer".to_string();
        }
        if description
            .device_types
            .iter()
            .any(|value| value.to_ascii_lowercase().contains("mediarenderer"))
        {
            return "speaker".to_string();
        }
        if description.device_types.iter().any(|value| {
            let value = value.to_ascii_lowercase();
            value.contains("mediaserver") || value.contains("storage")
        }) {
            return "nas".to_string();
        }
    }
    if rtsp_present {
        return "camera".to_string();
    }
    const CAMERA_TERMS: &[&str] = &[
        "camera",
        "ipcam",
        "hikvision",
        "dahua",
        "avtech",
        "foscam",
        "reolink",
        "axis",
        "webcam",
        "nvr",
        "dvr",
        "onvif",
    ];
    const ROUTER_TERMS: &[&str] = &[
        "router",
        "gateway",
        "asus",
        "tp-link",
        "netgear",
        "d-link",
        "zyxel",
        "gpon",
        "archer",
        "nighthawk",
        "openwrt",
        "dsl-ac88u",
    ];
    const PRINTER_TERMS: &[&str] = &["printer", "laserjet", "epson", "brother", "canon"];
    let combined = format!(
        "{} {} {}",
        hint,
        device
            .hostname
            .clone()
            .unwrap_or_default()
            .to_ascii_lowercase(),
        device
            .vendor
            .clone()
            .unwrap_or_default()
            .to_ascii_lowercase()
    );
    if CAMERA_TERMS.iter().any(|term| combined.contains(term)) {
        return "camera".to_string();
    }
    if ROUTER_TERMS.iter().any(|term| combined.contains(term)) {
        return "router".to_string();
    }
    if PRINTER_TERMS.iter().any(|term| combined.contains(term)) {
        return "printer".to_string();
    }
    if smb_present {
        return "nas".to_string();
    }
    if http_status.is_some() {
        "unknown".to_string()
    } else {
        device.device_class.clone()
    }
}

fn device_title_hint(device: &AuditDevice) -> Option<String> {
    device.model.clone()
}

pub fn collect(
    scope: &AuditScope,
    device: &AuditDevice,
    upnp: &[UpnpSummary],
    mdns: &[super::mdns::MdnsDevice],
    onvif_discovered: &[(Ipv4Addr, Vec<String>)],
    cancelled: &std::sync::atomic::AtomicBool,
) -> FingerprintResult {
    let ip: Ipv4Addr = match device.ip.parse() {
        Ok(ip) => ip,
        Err(_) => return FingerprintResult::default(),
    };
    if !scope.contains(ip) {
        return FingerprintResult::default();
    }
    let timeout = Duration::from_millis(700);
    let mut result = FingerprintResult {
        device_class: device.device_class.clone(),
        vendor: device.vendor.clone(),
        model: device.model.clone(),
        identity_confidence: device.identity_confidence,
        fragile: device.fragile,
        ..FingerprintResult::default()
    };
    let stopped = || cancelled.load(std::sync::atomic::Ordering::Acquire);

    let mut title_hint = None;
    let mut server_hint = None;
    for &port in HTTP_PORTS {
        if stopped() {
            return result;
        }
        match http_get(
            SocketAddrV4::new(ip, port),
            "/",
            timeout,
            MAX_HTTP_BODY + MAX_HTTP_HEADER,
        ) {
            Ok(response) => {
                result.http_port = Some(port);
                result.http_status = Some(response.status);
                result.observations.push(observation(
                    "http",
                    "status",
                    &response.status.to_string(),
                    &format!("GET / :{port}"),
                ));
                if let Some(server) = header_value(&response.headers, "server") {
                    result.observations.push(observation(
                        "http",
                        "server",
                        &server,
                        &format!("GET / :{port}"),
                    ));
                    server_hint = Some(server);
                }
                if let Some(content_type) = header_value(&response.headers, "content-type") {
                    result.observations.push(observation(
                        "http",
                        "content-type",
                        &content_type,
                        &format!("GET / :{port}"),
                    ));
                }
                if let Some(title) = extract_title(&response.body) {
                    result.observations.push(observation(
                        "http",
                        "title",
                        &title,
                        &format!("GET / :{port}"),
                    ));
                    title_hint = Some(title);
                }
                break;
            }
            Err(error) => {
                if error == FingerprintError::Invalid {
                    result
                        .notes
                        .push(format!("HTTP on port {port} returned an invalid response"));
                }
            }
        }
    }

    for &port in HTTPS_PORTS {
        if stopped() {
            return result;
        }
        let address = SocketAddrV4::new(ip, port);
        if !tcp_open(address, Duration::from_millis(400)) {
            continue;
        }
        result
            .observations
            .push(observation("tcp", "open", &port.to_string(), "connect"));
        result.https_port = Some(port);
        if let Some(tls) = tls_inspect(ip, port, Duration::from_millis(1500)) {
            result.observations.push(observation(
                "tls",
                "subject",
                &tls.subject,
                &format!("s_client :{port}"),
            ));
            result.observations.push(observation(
                "tls",
                "issuer",
                &tls.issuer,
                &format!("s_client :{port}"),
            ));
            if tls.self_signed {
                result.observations.push(observation(
                    "tls",
                    "selfSigned",
                    "true",
                    &format!("s_client :{port}"),
                ));
            }
            result.tls_self_signed = tls.self_signed;
            result.tls_subject = Some(tls.subject);
            result.tls_issuer = Some(tls.issuer);
        } else {
            result.notes.push(format!(
                "HTTPS on port {port} accepted a connection but the TLS certificate could not be read"
            ));
        }
        break;
    }

    for &port in RTSP_PORTS {
        if stopped() {
            return result;
        }
        if let Ok(response) = rtsp_options(SocketAddrV4::new(ip, port), timeout) {
            result.rtsp_present = true;
            result.rtsp_port = Some(port);
            if !(400..500).contains(&response.status) || response.authenticate.is_none() {
                result.rtsp_anonymous = response.authenticate.is_none();
            }
            result.observations.push(observation(
                "rtsp",
                "status",
                &response.status.to_string(),
                &format!("OPTIONS :{port}"),
            ));
            if let Some(server) = response.server {
                result.observations.push(observation(
                    "rtsp",
                    "server",
                    &server,
                    &format!("OPTIONS :{port}"),
                ));
                server_hint.get_or_insert(server);
            }
            if let Some(authenticate) = response.authenticate {
                result.observations.push(observation(
                    "rtsp",
                    "auth",
                    &authenticate,
                    &format!("OPTIONS :{port}"),
                ));
            }
            break;
        }
    }

    for &port in EXTRA_PORTS {
        if stopped() {
            return result;
        }
        let open = tcp_open(SocketAddrV4::new(ip, port), Duration::from_millis(400));
        if !open {
            continue;
        }
        result
            .observations
            .push(observation("tcp", "open", &port.to_string(), "connect"));
        match port {
            23 => result.telnet_open = true,
            445 => result.smb_open = true,
            _ => {}
        }
    }

    let mut matching_upnp: Vec<UpnpDescription> = Vec::new();
    for summary in upnp.iter().filter(|summary| summary.source == ip) {
        if let Some(server) = &summary.server {
            result
                .observations
                .push(observation("upnp", "server", server, "SSDP"));
            server_hint.get_or_insert_with(|| server.clone());
        }
        if let Some(search_target) = &summary.search_target {
            result
                .observations
                .push(observation("upnp", "searchTarget", search_target, "SSDP"));
        }
        if let Some(note) = &summary.note {
            result.notes.push(note.clone());
        }
        if let Some(description) = &summary.description {
            matching_upnp.push(description.clone());
            if let Some(value) = &description.friendly_name {
                result
                    .observations
                    .push(observation("upnp", "friendlyName", value, "description"));
            }
            if let Some(value) = &description.manufacturer {
                result
                    .observations
                    .push(observation("upnp", "manufacturer", value, "description"));
                result.vendor = Some(value.clone());
            }
            if let Some(value) = &description.model_name {
                result
                    .observations
                    .push(observation("upnp", "modelName", value, "description"));
                result.model = Some(value.clone());
            }
            if let Some(value) = &description.model_number {
                result
                    .observations
                    .push(observation("upnp", "modelNumber", value, "description"));
                if result.model.is_none() {
                    result.model = Some(value.clone());
                }
            }
            for device_type in description.device_types.iter().take(4) {
                result.observations.push(observation(
                    "upnp",
                    "deviceType",
                    device_type,
                    "description",
                ));
            }
            if description.wan_mapping {
                result.upnp_wan = true;
                result.observations.push(observation(
                    "upnp",
                    "wanMapping",
                    "advertised",
                    "description",
                ));
            }
        }
    }

    for summary in mdns.iter().filter(|summary| summary.source == ip) {
        if let Some(hostname) = &summary.hostname {
            result
                .observations
                .push(observation("mdns", "hostname", hostname, "PTR/SRV"));
        }
        for service in summary.services.iter().take(8) {
            result
                .observations
                .push(observation("mdns", "service", service, "PTR"));
        }
    }

    if !stopped() {
        let xaddrs: Vec<String> = onvif_discovered
            .iter()
            .filter(|(source, _)| *source == ip)
            .flat_map(|(_, xaddrs)| xaddrs.iter().cloned())
            .collect();
        let onvif = super::onvif::probe(scope, ip, &xaddrs, Duration::from_millis(700));
        result.onvif_present = onvif.discovered;
        result.onvif_exposed = onvif.info_exposed;
        if onvif.discovered {
            result.observations.push(observation(
                "onvif",
                "wsDiscovery",
                "responded",
                "SOAP Probe",
            ));
            if let Some(xaddr) = &onvif.xaddr {
                result
                    .observations
                    .push(observation("onvif", "xaddr", xaddr, "WS-Discovery"));
            }
            for scope_value in onvif.scopes.iter().take(4) {
                result.observations.push(observation(
                    "onvif",
                    "scope",
                    scope_value,
                    "WS-Discovery",
                ));
            }
            if onvif.auth_required {
                result.observations.push(observation(
                    "onvif",
                    "auth",
                    "required",
                    "GetDeviceInformation",
                ));
            }
            if onvif.info_exposed {
                result.observations.push(observation(
                    "onvif",
                    "info",
                    "exposed",
                    "GetDeviceInformation",
                ));
            }
            if let Some(value) = &onvif.manufacturer {
                result.observations.push(observation(
                    "onvif",
                    "manufacturer",
                    value,
                    "GetDeviceInformation",
                ));
                result.vendor = Some(value.clone());
            }
            if let Some(value) = &onvif.model {
                result.observations.push(observation(
                    "onvif",
                    "model",
                    value,
                    "GetDeviceInformation",
                ));
                result.model = Some(value.clone());
            }
            if let Some(value) = &onvif.firmware {
                result.observations.push(observation(
                    "onvif",
                    "firmware",
                    value,
                    "GetDeviceInformation",
                ));
                result.firmware = Some(value.clone());
            }
            if let Some(value) = &onvif.serial {
                result.observations.push(observation(
                    "onvif",
                    "serialNumber",
                    value,
                    "GetDeviceInformation",
                ));
            }
            if let Some(value) = &onvif.hardware_id {
                result.observations.push(observation(
                    "onvif",
                    "hardwareId",
                    value,
                    "GetDeviceInformation",
                ));
            }
        }
        if let Some(note) = &onvif.note
            && note != "auth_required"
        {
            result.notes.push(format!("ONVIF: {note}"));
        }
    }

    if result.smb_open && !stopped() {
        let smb = super::smb::probe(scope, ip, Duration::from_millis(900));
        result.smb1 = smb.smb1;
        if smb.smb_open {
            result.observations.push(observation(
                "smb",
                "smb1",
                if smb.smb1 { "enabled" } else { "not_offered" },
                "SMB negotiate",
            ));
            for dialect in smb.dialects.iter().take(6) {
                result
                    .observations
                    .push(observation("smb", "dialect", dialect, "SMB negotiate"));
            }
            if let Some(value) = &smb.os {
                result
                    .observations
                    .push(observation("smb", "os", value, "smb-os-discovery"));
            }
            if let Some(value) = &smb.computer_name {
                result.observations.push(observation(
                    "smb",
                    "computerName",
                    value,
                    "smb-os-discovery",
                ));
            }
            if let Some(value) = &smb.workgroup {
                result.observations.push(observation(
                    "smb",
                    "workgroup",
                    value,
                    "smb-os-discovery",
                ));
            }
            if let Some(note) = &smb.note {
                result.notes.push(format!("SMB: {note}"));
            }
        }
    }

    result.device_class = classify_with_hints(
        device,
        title_hint.as_deref(),
        server_hint.as_deref(),
        result.http_status,
        result.rtsp_present,
        result.smb_open,
        &matching_upnp,
    );
    if result.onvif_present
        && !device.is_gateway
        && matches!(result.device_class.as_str(), "unknown" | "computer")
    {
        result.device_class = "camera".to_string();
    }
    result.fragile = matches!(
        result.device_class.as_str(),
        "camera" | "printer" | "nas" | "speaker" | "unknown"
    );
    if (result.vendor.is_some() && result.model.is_some())
        || (device.mac.is_some() && device.hostname.is_some())
    {
        result.identity_confidence = CveConfidence::Likely;
    }
    result
}

fn classify_with_hints(
    device: &AuditDevice,
    title: Option<&str>,
    server: Option<&str>,
    http_status: Option<u16>,
    rtsp_present: bool,
    smb_present: bool,
    upnp: &[UpnpDescription],
) -> String {
    let mut synthetic = device.clone();
    if let (Some(title), Some(server)) = (title, server) {
        synthetic.model = Some(format!("{title} {server}"));
    } else if let Some(title) = title {
        synthetic.model = Some(title.to_string());
    } else if let Some(server) = server {
        synthetic.model = Some(server.to_string());
    }
    classify(&synthetic, http_status, rtsp_present, smb_present, upnp)
}

fn observation(protocol: &str, field: &str, value: &str, source: &str) -> ObservationDraft {
    ObservationDraft {
        protocol: protocol.to_string(),
        field: field.to_string(),
        value: value.to_string(),
        source: source.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_self_signed_and_ca_signed_tls_output() {
        let self_signed = "depth=0 CN = Router\nsubject=CN = Router\nissuer=CN = Router\n";
        let parsed = parse_tls_client_output(self_signed).expect("tls");
        assert_eq!(parsed.subject, "CN = Router");
        assert_eq!(parsed.issuer, "CN = Router");
        assert!(parsed.self_signed);
        let ca_signed = "subject=CN = camera.local\nissuer=C = US, O = Example CA\n";
        let parsed = parse_tls_client_output(ca_signed).expect("tls ca");
        assert_eq!(parsed.subject, "CN = camera.local");
        assert!(!parsed.self_signed);
        assert!(parse_tls_client_output("no certificate").is_none());
    }

    #[test]
    fn extracts_and_sanitizes_html_titles() {
        assert_eq!(
            extract_title(b"<html><head><title>  Hikvision &amp; Co <b>Camera</b> </title>"),
            Some("Hikvision & Co Camera".to_string())
        );
        assert_eq!(extract_title(b"<html><body>no title</body></html>"), None);
        let long = format!("<title>{}</title>", "a".repeat(500));
        assert_eq!(
            extract_title(long.as_bytes()).unwrap().chars().count(),
            MAX_TEXT_CHARS
        );
    }

    #[test]
    fn parses_http_and_chunked_responses() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: Test/1.0\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let parsed = parse_http(raw, false).expect("http");
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"hello");
        assert_eq!(
            header_value(&parsed.headers, "server").as_deref(),
            Some("Test/1.0")
        );
        assert!(parse_http(b"not http", false).is_err());
    }

    #[test]
    fn parses_rtsp_options_response() {
        let raw = b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nServer: Hikvision RTSP\r\nWWW-Authenticate: Digest realm=\"IP Camera\"\r\n\r\n";
        let parsed = parse_rtsp(raw).expect("rtsp");
        assert_eq!(parsed.status, 401);
        assert_eq!(parsed.server.as_deref(), Some("Hikvision RTSP"));
        assert!(parsed.authenticate.is_some());
        assert!(parse_rtsp(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
    }

    #[test]
    fn parses_ssdp_and_rejects_off_link_locations() {
        let datagram = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nSERVER: Linux/5 UPnP/1.0 Router/1.0\r\nUSN: uuid:test\r\n";
        let parsed = parse_ssdp_datagram(datagram, Ipv4Addr::new(192, 168, 1, 1)).expect("ssdp");
        assert_eq!(
            parsed.search_target.as_deref(),
            Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        );
        let scope = AuditScope {
            interface: "test0".to_string(),
            host_ip: Ipv4Addr::new(192, 168, 1, 50),
            network: Ipv4Addr::new(192, 168, 1, 0),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        };
        assert!(
            parse_upnp_location(
                "http://192.168.1.1:5000/desc.xml",
                &scope,
                Ipv4Addr::new(192, 168, 1, 1)
            )
            .is_some()
        );
        assert!(
            parse_upnp_location(
                "http://192.168.2.1/desc.xml",
                &scope,
                Ipv4Addr::new(192, 168, 1, 1)
            )
            .is_none()
        );
        assert!(
            parse_upnp_location(
                "http://8.8.8.8/desc.xml",
                &scope,
                Ipv4Addr::new(192, 168, 1, 1)
            )
            .is_none()
        );
        assert!(
            parse_upnp_location(
                "http://user@192.168.1.1/desc.xml",
                &scope,
                Ipv4Addr::new(192, 168, 1, 1)
            )
            .is_none()
        );
        assert!(
            parse_upnp_location(
                "http://router.local/desc.xml",
                &scope,
                Ipv4Addr::new(192, 168, 1, 1)
            )
            .is_none()
        );
    }

    #[test]
    fn parses_upnp_description_and_detects_wan_mapping() {
        let xml = br#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Home Gateway</friendlyName>
    <manufacturer>ASUS</manufacturer>
    <modelName>DSL-AC88U</modelName>
    <serviceList>
      <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service>
    </serviceList>
  </device>
</root>"#;
        let parsed =
            parse_upnp_description(Ipv4Addr::new(192, 168, 1, 1), xml, false).expect("description");
        assert_eq!(parsed.friendly_name.as_deref(), Some("Home Gateway"));
        assert_eq!(parsed.manufacturer.as_deref(), Some("ASUS"));
        assert_eq!(parsed.model_name.as_deref(), Some("DSL-AC88U"));
        assert!(parsed.gateway);
        assert!(parsed.wan_mapping);
        let unsafe_xml = br#"<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root><friendlyName>&xxe;</friendlyName></root>"#;
        assert!(parse_upnp_description(Ipv4Addr::new(192, 168, 1, 1), unsafe_xml, false).is_none());
    }

    #[test]
    fn http_get_reads_from_a_local_listener() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        let address = match listener.local_addr().expect("addr") {
            std::net::SocketAddr::V4(address) => address,
            other => panic!("expected IPv4 listener, got {other}"),
        };
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buffer = [0_u8; 1024];
            let _ = stream.read(&mut buffer);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nServer: Test\r\nContent-Length: 5\r\n\r\nhello");
        });
        let result = http_get(address, "/", Duration::from_secs(2), 4096).expect("get");
        assert_eq!(result.status, 200);
        assert_eq!(result.body, b"hello");
        handle.join().expect("thread");
    }

    #[test]
    fn classifies_signals_on_the_device_model() {
        let device = AuditDevice {
            id: "dev-1".to_string(),
            audit_id: "audit-1".to_string(),
            ip: "192.168.1.10".to_string(),
            mac: None,
            randomized_mac: false,
            oui: None,
            hostname: None,
            device_class: "unknown".to_string(),
            vendor: None,
            model: None,
            firmware: None,
            identity_confidence: CveConfidence::Unknown,
            is_gateway: false,
            is_self: false,
            critical: false,
            spare: false,
            intrusive: false,
            fragile: true,
            included: true,
            first_seen: 1,
            last_seen: 1,
        };
        assert_eq!(classify(&device, Some(200), false, false, &[]), "unknown");
        assert_eq!(classify(&device, None, true, false, &[]), "camera");
        let mut gateway = device.clone();
        gateway.is_gateway = true;
        assert_eq!(classify(&gateway, Some(200), false, false, &[]), "router");
        let upnp = UpnpDescription {
            source: Ipv4Addr::new(192, 168, 1, 10),
            friendly_name: None,
            manufacturer: Some("AVTECH".to_string()),
            model_name: None,
            model_number: None,
            device_types: vec!["urn:schemas-upnp-org:device:Basic:1".to_string()],
            service_types: Vec::new(),
            wan_mapping: false,
            gateway: false,
        };
        let mut camera = device.clone();
        camera.device_class = "camera".to_string();
        camera.fragile = true;
        let mut camera_device = camera;
        camera_device.is_gateway = false;
        assert_eq!(
            classify_with_hints(
                &camera_device,
                Some("AVTECH Camera"),
                None,
                Some(200),
                false,
                false,
                &[upnp]
            ),
            "camera"
        );
    }
}

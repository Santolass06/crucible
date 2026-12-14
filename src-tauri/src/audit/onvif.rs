use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use roxmltree::Node;

use crate::audit::scope::AuditScope;

const MAX_XML_RESPONSE: usize = 64 * 1024;
const MAX_SOAP_BODY: usize = 2 * 1024;
const MAX_XADDRS: usize = 8;
const MAX_SCOPES: usize = 16;
const MAX_HTTP_HEADER: usize = 16 * 1024;
const MAX_HTTP_RESPONSE: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_XADDR_PATH: usize = 512;
const MAX_SCOPE_CHARS: usize = 160;
const MAX_INFO_CHARS: usize = 120;
const MAX_DISCOVERY_RESPONSES: usize = 32;
const MAX_DISCOVERY_DATAGRAMS: usize = 256;
const WS_DISCOVERY_PORT: u16 = 3702;
const WS_DISCOVERY_MULTICAST: (Ipv4Addr, u16) =
    (Ipv4Addr::new(239, 255, 255, 250), WS_DISCOVERY_PORT);
const PROBE_SOAP: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\"><s:Header><a:Action s:mustUnderstand=\"1\">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>urn:uuid:crucible-probe-1</a:MessageID><a:To s:mustUnderstand=\"1\">urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header><s:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></s:Body></s:Envelope>";
const GET_DEVICE_INFORMATION_SOAP: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:GetDeviceInformation/></s:Body></s:Envelope>";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OnvifResult {
    pub discovered: bool,
    pub xaddr: Option<String>,
    pub scopes: Vec<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub serial: Option<String>,
    pub hardware_id: Option<String>,
    pub auth_required: bool,
    pub info_exposed: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OnvifDeviceInfo {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub serial: Option<String>,
    pub hardware_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Xaddr {
    host: Ipv4Addr,
    port: u16,
    path: String,
}

impl Xaddr {
    fn to_url(&self) -> String {
        let host = self.host;
        let path = self.path.as_str();
        if self.port == 80 {
            format!("http://{host}{path}")
        } else {
            let port = self.port;
            format!("http://{host}:{port}{path}")
        }
    }
}

#[derive(Debug)]
struct WsDiscovery {
    xaddrs: Vec<Xaddr>,
    scopes: Vec<String>,
    rejected_xaddr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpReply {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
    truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeError {
    Unreachable,
    Timeout,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InfoError {
    Invalid,
    Empty,
}

fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

fn has_forbidden_dtd(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("<!ENTITY") || (upper.contains("<!DOCTYPE") && upper.contains('['))
}

fn parse_xml_without_dtd(text: &str) -> Option<roxmltree::Document<'_>> {
    roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 20_000,
            ..roxmltree::ParsingOptions::default()
        },
    )
    .ok()
}

fn element_text(node: Node<'_, '_>) -> String {
    let mut value = String::new();
    for child in node.children() {
        if child.is_text()
            && let Some(text) = child.text()
        {
            value.push_str(text);
        }
    }
    value
}

fn sanitize_field(value: &str, limit: usize) -> Option<String> {
    let mut cleaned = String::new();
    let mut pending_space = false;
    let mut count = 0usize;
    for character in value.chars() {
        if character.is_control() {
            if matches!(character, '\n' | '\r' | '\t') && !cleaned.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if character.is_whitespace() {
            if !cleaned.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space && count < limit {
            cleaned.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= limit {
            break;
        }
        cleaned.push(character);
        count += 1;
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn sanitize_scope(value: &str, limit: usize) -> Option<String> {
    let cleaned: String = value
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(limit).collect())
    }
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= MAX_XADDR_PATH
        && path
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'\\' && byte != b'#')
}

fn parse_xaddr_value(value: &str, scope: &AuditScope) -> Option<Xaddr> {
    let remainder = value.strip_prefix("http://")?;
    if remainder.is_empty()
        || remainder
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || remainder.contains('\\')
        || remainder.contains('#')
    {
        return None;
    }
    let (authority, path) = match remainder.find('/') {
        Some(index) => (&remainder[..index], &remainder[index..]),
        None => (remainder, "/"),
    };
    if authority.is_empty() || authority.contains('@') || !valid_path(path) {
        return None;
    }
    let (host_text, port) = match authority.rsplit_once(':') {
        Some((host, port_text)) => {
            if host.contains(':')
                || port_text.is_empty()
                || !port_text.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let port = port_text.parse::<u16>().ok().filter(|port| *port != 0)?;
            (host, port)
        }
        None => {
            if authority.contains(':') {
                return None;
            }
            (authority, 80)
        }
    };
    let host: Ipv4Addr = host_text.parse().ok()?;
    if !scope.contains(host) {
        return None;
    }
    Some(Xaddr {
        host,
        port,
        path: path.to_string(),
    })
}

pub fn parse_xaddr(value: &str, scope: &AuditScope) -> Option<(Ipv4Addr, u16, String)> {
    let parsed = parse_xaddr_value(value, scope)?;
    Some((parsed.host, parsed.port, parsed.path))
}

fn parse_ws_discovery(xml: &[u8], scope: &AuditScope, source: Ipv4Addr) -> Option<WsDiscovery> {
    if xml.len() > MAX_XML_RESPONSE {
        return None;
    }
    let text = std::str::from_utf8(xml).ok()?;
    if has_forbidden_dtd(text) {
        return None;
    }
    let document = parse_xml_without_dtd(text)?;
    let mut xaddrs: Vec<Xaddr> = Vec::new();
    let mut scopes: Vec<String> = Vec::new();
    let mut rejected_xaddr = false;
    for node in document.descendants() {
        if !node.is_element() {
            continue;
        }
        match node.tag_name().name() {
            "XAddrs" => {
                let value = element_text(node);
                for token in value.split_whitespace() {
                    if xaddrs.len() >= MAX_XADDRS {
                        break;
                    }
                    match parse_xaddr_value(token, scope) {
                        Some(target) if target.host == source => {
                            if !xaddrs.contains(&target) {
                                xaddrs.push(target);
                            }
                        }
                        _ => rejected_xaddr = true,
                    }
                }
            }
            "Scopes" => {
                let value = element_text(node);
                for token in value.split_whitespace() {
                    if scopes.len() >= MAX_SCOPES {
                        break;
                    }
                    if let Some(scope_value) = sanitize_scope(token, MAX_SCOPE_CHARS)
                        && !scopes.contains(&scope_value)
                    {
                        scopes.push(scope_value);
                    }
                }
            }
            _ => {}
        }
    }
    Some(WsDiscovery {
        xaddrs,
        scopes,
        rejected_xaddr,
    })
}

pub fn parse_ws_discovery_response(
    xml: &[u8],
    scope: &AuditScope,
    source: Ipv4Addr,
) -> Option<Vec<String>> {
    let parsed = parse_ws_discovery(xml, scope, source)?;
    if parsed.xaddrs.is_empty() {
        return None;
    }
    Some(parsed.xaddrs.iter().map(Xaddr::to_url).collect())
}

pub fn ws_discover(
    scope: &AuditScope,
    timeout: Duration,
) -> Vec<(Ipv4Addr, Vec<String>, Vec<String>)> {
    let deadline = deadline_after(timeout);
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let _ = socket.set_multicast_ttl_v4(1);
    if socket
        .send_to(PROBE_SOAP.as_bytes(), WS_DISCOVERY_MULTICAST)
        .is_err()
    {
        return Vec::new();
    }
    let mut results: Vec<(Ipv4Addr, Vec<String>, Vec<String>)> = Vec::new();
    let mut buffer = vec![0_u8; MAX_XML_RESPONSE + 1];
    let mut responses = 0usize;
    let mut datagrams = 0usize;
    while responses < MAX_DISCOVERY_RESPONSES && datagrams < MAX_DISCOVERY_DATAGRAMS {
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
                datagrams += 1;
                let SocketAddr::V4(source) = source else {
                    continue;
                };
                let ip = *source.ip();
                if !scope.contains(ip) {
                    continue;
                }
                let Some(parsed) = parse_ws_discovery(&buffer[..read], scope, ip) else {
                    continue;
                };
                if parsed.xaddrs.is_empty() {
                    continue;
                }
                responses += 1;
                let xaddrs: Vec<String> = parsed.xaddrs.iter().map(Xaddr::to_url).collect();
                if let Some(existing) = results.iter_mut().find(|entry| entry.0 == ip) {
                    for xaddr in xaddrs {
                        if existing.1.len() < MAX_XADDRS && !existing.1.contains(&xaddr) {
                            existing.1.push(xaddr);
                        }
                    }
                    for scope_value in parsed.scopes {
                        if existing.2.len() < MAX_SCOPES && !existing.2.contains(&scope_value) {
                            existing.2.push(scope_value);
                        }
                    }
                } else {
                    results.push((ip, xaddrs, parsed.scopes));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
    results
}

fn unicast_discover(scope: &AuditScope, ip: Ipv4Addr, timeout: Duration) -> WsDiscovery {
    let empty = || WsDiscovery {
        xaddrs: Vec::new(),
        scopes: Vec::new(),
        rejected_xaddr: false,
    };
    let deadline = deadline_after(timeout);
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return empty();
    };
    if socket
        .send_to(
            PROBE_SOAP.as_bytes(),
            SocketAddrV4::new(ip, WS_DISCOVERY_PORT),
        )
        .is_err()
    {
        return empty();
    }
    let mut buffer = vec![0_u8; MAX_XML_RESPONSE + 1];
    let mut rejected_xaddr = false;
    let mut datagrams = 0usize;
    while datagrams < MAX_DISCOVERY_DATAGRAMS {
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
                datagrams += 1;
                let SocketAddr::V4(source) = source else {
                    continue;
                };
                if *source.ip() != ip {
                    continue;
                }
                if let Some(parsed) = parse_ws_discovery(&buffer[..read], scope, ip) {
                    if !parsed.xaddrs.is_empty() {
                        return parsed;
                    }
                    rejected_xaddr |= parsed.rejected_xaddr;
                    if rejected_xaddr {
                        return WsDiscovery {
                            xaddrs: Vec::new(),
                            scopes: Vec::new(),
                            rejected_xaddr: true,
                        };
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
    WsDiscovery {
        xaddrs: Vec::new(),
        scopes: Vec::new(),
        rejected_xaddr,
    }
}

pub fn probe(
    scope: &AuditScope,
    ip: Ipv4Addr,
    discovered_xaddrs: &[String],
    timeout: Duration,
) -> OnvifResult {
    if !scope.contains(ip) {
        return OnvifResult::default();
    }
    let mut targets: Vec<Xaddr> = Vec::new();
    let mut rejected_xaddr = false;
    for value in discovered_xaddrs {
        match parse_xaddr_value(value, scope) {
            Some(target) if target.host == ip => {
                if !targets.contains(&target) {
                    targets.push(target);
                }
                if targets.len() >= MAX_XADDRS {
                    break;
                }
            }
            _ => rejected_xaddr = true,
        }
    }
    let mut scopes: Vec<String> = Vec::new();
    if targets.is_empty() {
        let unicast = unicast_discover(scope, ip, timeout.min(Duration::from_millis(500)));
        if unicast.xaddrs.is_empty() {
            let note = if rejected_xaddr || unicast.rejected_xaddr {
                Some("invalid_xaddr".to_string())
            } else {
                None
            };
            return OnvifResult {
                note,
                ..OnvifResult::default()
            };
        }
        targets = unicast.xaddrs;
        scopes = unicast.scopes;
    }
    let target = targets.into_iter().next();
    let Some(target) = target else {
        return OnvifResult::default();
    };
    let xaddr = target.to_url();
    let mut result = OnvifResult {
        discovered: true,
        xaddr: Some(xaddr),
        scopes,
        ..OnvifResult::default()
    };
    let reply = match get_device_information(
        SocketAddrV4::new(target.host, target.port),
        &target.path,
        timeout,
    ) {
        Ok(reply) => reply,
        Err(ProbeError::Timeout) => {
            result.note = Some("timeout".to_string());
            return result;
        }
        Err(ProbeError::Unreachable) => {
            result.note = Some("unreachable".to_string());
            return result;
        }
        Err(ProbeError::Invalid) => {
            result.note = Some("invalid_response".to_string());
            return result;
        }
    };
    match reply.status {
        401 | 403 => {
            result.auth_required = true;
            result.info_exposed = false;
            result.note = Some("auth_required".to_string());
        }
        200 => {
            if !is_soap_content_type(&reply) {
                result.note = Some("invalid_response".to_string());
                return result;
            }
            match parse_device_information_detailed(&reply.body, reply.truncated) {
                Ok(info) => {
                    result.info_exposed = true;
                    result.manufacturer = info.manufacturer;
                    result.model = info.model;
                    result.firmware = info.firmware;
                    result.serial = info.serial;
                    result.hardware_id = info.hardware_id;
                    result.note = None;
                }
                Err(InfoError::Empty) => {
                    result.note = Some("empty_response".to_string());
                }
                Err(InfoError::Invalid) => {
                    result.note = Some("invalid_response".to_string());
                }
            }
        }
        status => {
            result.note = Some(format!("http_{status}"));
        }
    }
    result
}

pub fn parse_device_information(xml: &[u8], truncated: bool) -> Option<OnvifDeviceInfo> {
    parse_device_information_detailed(xml, truncated).ok()
}

fn parse_device_information_detailed(
    xml: &[u8],
    truncated: bool,
) -> Result<OnvifDeviceInfo, InfoError> {
    if truncated || xml.len() > MAX_XML_RESPONSE {
        return Err(InfoError::Invalid);
    }
    let text = std::str::from_utf8(xml).map_err(|_| InfoError::Invalid)?;
    if has_forbidden_dtd(text) {
        return Err(InfoError::Invalid);
    }
    let document = parse_xml_without_dtd(text).ok_or(InfoError::Invalid)?;
    let mut info = OnvifDeviceInfo::default();
    for node in document.descendants() {
        if !node.is_element() {
            continue;
        }
        let value = || sanitize_field(&element_text(node), MAX_INFO_CHARS);
        match node.tag_name().name() {
            "Manufacturer" if info.manufacturer.is_none() => info.manufacturer = value(),
            "Model" if info.model.is_none() => info.model = value(),
            "FirmwareVersion" if info.firmware.is_none() => info.firmware = value(),
            "SerialNumber" if info.serial.is_none() => info.serial = value(),
            "HardwareId" if info.hardware_id.is_none() => info.hardware_id = value(),
            _ => {}
        }
    }
    if info.manufacturer.is_none()
        && info.model.is_none()
        && info.firmware.is_none()
        && info.serial.is_none()
        && info.hardware_id.is_none()
    {
        Err(InfoError::Empty)
    } else {
        Ok(info)
    }
}

fn build_get_device_information_request(address: SocketAddrV4, path: &str) -> String {
    let host = if address.port() == 80 {
        address.ip().to_string()
    } else {
        let ip = address.ip();
        let port = address.port();
        format!("{ip}:{port}")
    };
    let version = env!("CARGO_PKG_VERSION");
    let body = GET_DEVICE_INFORMATION_SOAP;
    let length = body.len();
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Crucible/{version}\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    )
}

fn map_io_error(error: std::io::Error) -> ProbeError {
    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
        ProbeError::Timeout
    } else {
        ProbeError::Unreachable
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn get_device_information(
    address: SocketAddrV4,
    path: &str,
    timeout: Duration,
) -> Result<HttpReply, ProbeError> {
    if !valid_path(path)
        || PROBE_SOAP.len() > MAX_SOAP_BODY
        || GET_DEVICE_INFORMATION_SOAP.len() > MAX_SOAP_BODY
    {
        return Err(ProbeError::Invalid);
    }
    let deadline = deadline_after(timeout);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ProbeError::Timeout);
    }
    let socket_address = SocketAddr::V4(address);
    let mut stream =
        TcpStream::connect_timeout(&socket_address, remaining).map_err(map_io_error)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ProbeError::Timeout);
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| ProbeError::Unreachable)?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| ProbeError::Unreachable)?;
    let request = build_get_device_information_request(address, path);
    stream.write_all(request.as_bytes()).map_err(map_io_error)?;
    stream.flush().map_err(map_io_error)?;
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let mut cap_reached = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if buffer.is_empty() {
                return Err(ProbeError::Timeout);
            }
            break;
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| ProbeError::Unreachable)?;
        let room = MAX_HTTP_RESPONSE.saturating_sub(buffer.len());
        if room == 0 {
            cap_reached = true;
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                if read > room {
                    buffer.extend_from_slice(&chunk[..room]);
                    cap_reached = true;
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if response_complete(&buffer) {
                    break;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if buffer.is_empty() {
                    return Err(ProbeError::Timeout);
                }
                break;
            }
            Err(_) => return Err(ProbeError::Unreachable),
        }
    }
    if buffer.is_empty() {
        return Err(ProbeError::Invalid);
    }
    let mut reply = parse_http_response(&buffer)?;
    if cap_reached {
        reply.truncated = true;
    }
    Ok(reply)
}

fn response_complete(buffer: &[u8]) -> bool {
    let Some(header_end) = find_header_end(buffer) else {
        return false;
    };
    if header_end > MAX_HTTP_HEADER {
        return true;
    }
    let Ok(head) = std::str::from_utf8(&buffer[..header_end]) else {
        return true;
    };
    let mut chunked = false;
    let mut content_length = None;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        let value = value.trim();
        if name == "transfer-encoding"
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        } else if name == "content-length" {
            content_length = value.parse::<usize>().ok();
        }
    }
    let body = &buffer[header_end + 4..];
    if chunked {
        match decode_chunked(body) {
            Ok((_, true)) | Err(_) => true,
            Ok((_, false)) => false,
        }
    } else if let Some(length) = content_length {
        let total = header_end.saturating_add(4).saturating_add(length);
        body.len() >= length || total > MAX_HTTP_RESPONSE
    } else {
        false
    }
}

fn parse_http_response(buffer: &[u8]) -> Result<HttpReply, ProbeError> {
    let header_end = find_header_end(buffer).ok_or(ProbeError::Invalid)?;
    if header_end > MAX_HTTP_HEADER {
        return Err(ProbeError::Invalid);
    }
    let head = std::str::from_utf8(&buffer[..header_end]).map_err(|_| ProbeError::Invalid)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(ProbeError::Invalid)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or(ProbeError::Invalid)?;
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(ProbeError::Invalid);
    }
    let status_text = parts.next().ok_or(ProbeError::Invalid)?;
    if status_text.len() != 3 || !status_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ProbeError::Invalid);
    }
    let status: u16 = status_text.parse().map_err(|_| ProbeError::Invalid)?;
    if !(100..=599).contains(&status) {
        return Err(ProbeError::Invalid);
    }
    let mut content_type: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut transfer_encoding = false;
    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(ProbeError::Invalid);
        }
        let (name, value) = line.split_once(':').ok_or(ProbeError::Invalid)?;
        let name = name.to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(ProbeError::Invalid);
        }
        let value = value.trim();
        if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(ProbeError::Invalid);
        }
        match name.as_str() {
            "content-type" => {
                if content_type.is_none() {
                    content_type = Some(value.to_string());
                }
            }
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(ProbeError::Invalid);
                }
                let parsed = value.parse::<usize>().map_err(|_| ProbeError::Invalid)?;
                if let Some(existing) = content_length
                    && existing != parsed
                {
                    return Err(ProbeError::Invalid);
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                transfer_encoding = true;
                if value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                }
            }
            _ => {}
        }
    }
    if transfer_encoding && !chunked {
        return Err(ProbeError::Invalid);
    }
    let raw_body = &buffer[header_end + 4..];
    let (body, truncated) = if chunked {
        let (body, complete) = decode_chunked(raw_body)?;
        (body, !complete)
    } else if let Some(length) = content_length {
        if length > MAX_XML_RESPONSE {
            let end = raw_body.len().min(MAX_XML_RESPONSE);
            (raw_body[..end].to_vec(), true)
        } else if raw_body.len() >= length {
            (raw_body[..length].to_vec(), false)
        } else {
            (raw_body.to_vec(), true)
        }
    } else if raw_body.len() > MAX_XML_RESPONSE {
        (raw_body[..MAX_XML_RESPONSE].to_vec(), true)
    } else {
        (raw_body.to_vec(), false)
    };
    Ok(HttpReply {
        status,
        content_type,
        body,
        truncated,
    })
}

fn decode_chunked(body: &[u8]) -> Result<(Vec<u8>, bool), ProbeError> {
    let mut index = 0usize;
    let mut output = Vec::new();
    loop {
        let Some(relative) = body
            .get(index..)
            .and_then(|rest| rest.windows(2).position(|window| window == b"\r\n"))
        else {
            return Ok((output, false));
        };
        let line_end = index + relative;
        let line = &body[index..line_end];
        let size_line = line.split(|byte| *byte == b';').next().unwrap_or(line);
        let size_text = std::str::from_utf8(size_line)
            .map_err(|_| ProbeError::Invalid)?
            .trim();
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ProbeError::Invalid);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| ProbeError::Invalid)?;
        index = line_end + 2;
        if size == 0 {
            return Ok((output, true));
        }
        let remaining = body.get(index..).ok_or(ProbeError::Invalid)?;
        if remaining.len() < size.saturating_add(2) {
            let room = MAX_XML_RESPONSE.saturating_sub(output.len());
            let take = remaining.len().min(size).min(room);
            output.extend_from_slice(&remaining[..take]);
            return Ok((output, false));
        }
        if remaining.get(size..size + 2) != Some(b"\r\n") {
            return Err(ProbeError::Invalid);
        }
        let room = MAX_XML_RESPONSE.saturating_sub(output.len());
        if size > room {
            output.extend_from_slice(&remaining[..room]);
            return Ok((output, false));
        }
        output.extend_from_slice(&remaining[..size]);
        index = index.saturating_add(size).saturating_add(2);
    }
}

fn is_soap_content_type(reply: &HttpReply) -> bool {
    let Some(value) = reply.content_type.as_deref() else {
        return true;
    };
    let media_type = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    matches!(
        media_type.as_str(),
        "application/soap+xml" | "text/xml" | "application/xml"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::thread::{self, JoinHandle};

    fn scope_192() -> AuditScope {
        AuditScope {
            interface: "test0".to_string(),
            host_ip: Ipv4Addr::new(192, 168, 1, 50),
            network: Ipv4Addr::new(192, 168, 1, 0),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        }
    }

    fn scope_loopback() -> AuditScope {
        AuditScope {
            interface: "lo".to_string(),
            host_ip: Ipv4Addr::new(127, 0, 0, 1),
            network: Ipv4Addr::new(127, 0, 0, 1),
            prefix: 32,
            gateway: None,
        }
    }

    fn spawn_http_server(response: Vec<u8>) -> (SocketAddrV4, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let SocketAddr::V4(address) = listener.local_addr().expect("address") else {
            panic!("ipv4 listener");
        };
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                let read = stream.read(&mut chunk).expect("read request");
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if let Some(header_end) = find_header_end(&buffer) {
                    let head = String::from_utf8_lossy(&buffer[..header_end]);
                    let length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            if name.trim().eq_ignore_ascii_case("content-length") {
                                value.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if buffer.len() >= header_end + 4 + length {
                        break;
                    }
                }
                if buffer.len() > MAX_SOAP_BODY + MAX_HTTP_HEADER {
                    break;
                }
            }
            stream.write_all(&response).expect("write response");
            stream.flush().expect("flush response");
            buffer
        });
        (address, handle)
    }

    const DEVICE_INFO_XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><s:Body><tds:GetDeviceInformationResponse><tds:Manufacturer>Acme Cameras</tds:Manufacturer><tds:Model>Cam X1</tds:Model><tds:FirmwareVersion>1.2.3</tds:FirmwareVersion><tds:SerialNumber>SN-123</tds:SerialNumber><tds:HardwareId>HW-9</tds:HardwareId></tds:GetDeviceInformationResponse></s:Body></s:Envelope>";

    #[test]
    fn parse_xaddr_accepts_in_scope_http_and_rejects_unsafe_targets() {
        let scope = scope_192();
        assert_eq!(
            parse_xaddr("http://192.168.1.50/onvif/device_service", &scope),
            Some((
                Ipv4Addr::new(192, 168, 1, 50),
                80,
                "/onvif/device_service".to_string()
            ))
        );
        assert_eq!(
            parse_xaddr("http://192.168.1.50:8080/onvif", &scope),
            Some((Ipv4Addr::new(192, 168, 1, 50), 8080, "/onvif".to_string()))
        );
        assert_eq!(
            parse_xaddr("http://192.168.1.50", &scope),
            Some((Ipv4Addr::new(192, 168, 1, 50), 80, "/".to_string()))
        );
        let max_path = format!("/{}", "a".repeat(MAX_XADDR_PATH - 1));
        assert!(parse_xaddr(&format!("http://192.168.1.50{max_path}"), &scope).is_some());
        let rejected = [
            "https://192.168.1.50/onvif".to_string(),
            "http://user@192.168.1.50/onvif".to_string(),
            "http://8.8.8.8/onvif".to_string(),
            "http://192.168.2.10/onvif".to_string(),
            "http://camera.local/onvif".to_string(),
            "http://[fe80::1]/onvif".to_string(),
            "http://192.168.1.50/onvif#frag".to_string(),
            "http://192.168.1.50/onvif path".to_string(),
            "http://192.168.1.50/onvif\n".to_string(),
            "http://192.168.1.50/onvif\t".to_string(),
            "http://192.168.1.50/onvif\\x".to_string(),
            "http://192.168.1.50:0/onvif".to_string(),
            "http://192.168.1.50:65536/onvif".to_string(),
            "http://192.168.1.50:/onvif".to_string(),
            format!("http://192.168.1.50/{}", "a".repeat(MAX_XADDR_PATH)),
        ];
        for value in rejected {
            assert!(parse_xaddr(&value, &scope).is_none(), "{value}");
        }
    }

    #[test]
    fn ws_discovery_parses_namespaced_xaddrs_and_filters_off_link() {
        let scope = scope_192();
        let source = Ipv4Addr::new(192, 168, 1, 50);
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
<s:Body><d:ProbeMatches><d:ProbeMatch>
<d:XAddrs>http://192.168.1.50/onvif/device_service http://192.168.1.50:8080/onvif http://192.168.1.50/onvif/device_service http://192.168.2.10/onvif https://192.168.1.50/onvif</d:XAddrs>
<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Cam onvif://www.onvif.org/type/video_encoder</d:Scopes>
<d:MatchBy>http://schemas.xmlsoap.org/ws/2005/04/discovery/strcmp0</d:MatchBy>
</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"#;
        let xaddrs = parse_ws_discovery_response(xml, &scope, source).expect("xaddrs");
        assert_eq!(
            xaddrs,
            vec![
                "http://192.168.1.50/onvif/device_service".to_string(),
                "http://192.168.1.50:8080/onvif".to_string(),
            ]
        );
        let parsed = parse_ws_discovery(xml, &scope, source).expect("parsed");
        assert_eq!(
            parsed.scopes,
            vec![
                "onvif://www.onvif.org/type/video_encoder".to_string(),
                "onvif://www.onvif.org/name/Cam".to_string(),
            ]
        );
        assert!(parsed.rejected_xaddr);
        assert!(parse_ws_discovery_response(xml, &scope, Ipv4Addr::new(192, 168, 1, 51)).is_none());
        let off_link = br#"<d:ProbeMatches xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><d:ProbeMatch><d:XAddrs>http://192.168.2.10/onvif</d:XAddrs></d:ProbeMatch></d:ProbeMatches>"#;
        assert!(parse_ws_discovery_response(off_link, &scope, source).is_none());
    }

    #[test]
    fn ws_discovery_caps_xaddrs_and_scopes_and_sanitizes() {
        let scope = scope_192();
        let source = Ipv4Addr::new(192, 168, 1, 50);
        let mut xaddr_text = String::new();
        for index in 0..12 {
            if index > 0 {
                xaddr_text.push(' ');
            }
            xaddr_text.push_str(&format!("http://192.168.1.50/onvif/{index}"));
        }
        let long_scope = format!("onvif://www.onvif.org/name/{}", "x".repeat(200));
        let mut scope_text = format!("{long_scope} onvif://www.onvif.org/name/Bad\u{7f}Name");
        for index in 0..20 {
            scope_text.push_str(&format!(" onvif://www.onvif.org/tag/{index}"));
        }
        let xml = format!(
            "<Envelope><Body><ProbeMatches><ProbeMatch><XAddrs>{xaddr_text}</XAddrs><Scopes>{scope_text}</Scopes></ProbeMatch></ProbeMatches></Body></Envelope>"
        );
        let parsed = parse_ws_discovery(xml.as_bytes(), &scope, source).expect("parsed");
        assert_eq!(parsed.xaddrs.len(), MAX_XADDRS);
        assert_eq!(parsed.scopes.len(), MAX_SCOPES);
        assert_eq!(parsed.scopes[0].chars().count(), MAX_SCOPE_CHARS);
        assert_eq!(
            parsed.scopes[1],
            "onvif://www.onvif.org/name/BadName".to_string()
        );
    }

    #[test]
    fn ws_discovery_rejects_malformed_oversized_and_xxe() {
        let scope = scope_192();
        let source = Ipv4Addr::new(192, 168, 1, 50);
        let malformed = b"<Envelope><Body><ProbeMatch><XAddrs>http://192.168.1.50/onvif";
        assert!(parse_ws_discovery_response(malformed, &scope, source).is_none());
        let xxe = b"<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><Envelope><Body><ProbeMatch><XAddrs>&xxe;</XAddrs></ProbeMatch></Body></Envelope>";
        assert!(parse_ws_discovery_response(xxe, &scope, source).is_none());
        let doctype = b"<?xml version=\"1.0\"?><!DOCTYPE foo SYSTEM \"http://example.invalid/x.dtd\"><Envelope><Body><ProbeMatch><XAddrs>http://192.168.1.50/onvif</XAddrs></ProbeMatch></Body></Envelope>";
        assert!(parse_ws_discovery_response(doctype, &scope, source).is_none());
        let oversized = vec![b' '; MAX_XML_RESPONSE + 1];
        assert!(parse_ws_discovery_response(&oversized, &scope, source).is_none());
    }

    #[test]
    fn parse_device_information_extracts_fields_and_ignores_empty() {
        let scope = scope_192();
        assert!(scope.contains(Ipv4Addr::new(192, 168, 1, 50)));
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
<s:Body><tds:GetDeviceInformationResponse>
<tds:Manufacturer>  Acme
  Cameras	 Inc </tds:Manufacturer>
<tds:Model></tds:Model>
<tds:Model>  Model   X1 </tds:Model>
<tds:FirmwareVersion>1.2.3</tds:FirmwareVersion>
<tds:SerialNumber> SN-123 </tds:SerialNumber>
<tds:HardwareId>HW-9</tds:HardwareId>
</tds:GetDeviceInformationResponse></s:Body></s:Envelope>"#;
        let info = parse_device_information(xml, false).expect("info");
        assert_eq!(info.manufacturer.as_deref(), Some("Acme Cameras Inc"));
        assert_eq!(info.model.as_deref(), Some("Model X1"));
        assert_eq!(info.firmware.as_deref(), Some("1.2.3"));
        assert_eq!(info.serial.as_deref(), Some("SN-123"));
        assert_eq!(info.hardware_id.as_deref(), Some("HW-9"));

        let empty = br#"<Envelope xmlns="urn:test"><Body><GetDeviceInformationResponse><Manufacturer>   </Manufacturer><Model/><FirmwareVersion/><SerialNumber></SerialNumber><HardwareId/></GetDeviceInformationResponse></Body></Envelope>"#;
        assert!(parse_device_information(empty, false).is_none());
        let long = format!(
            "<Envelope><Body><Manufacturer>{}</Manufacturer></Body></Envelope>",
            "a".repeat(200)
        );
        let info = parse_device_information(long.as_bytes(), false).expect("long");
        assert_eq!(
            info.manufacturer.expect("manufacturer").chars().count(),
            MAX_INFO_CHARS
        );
        let colon = br#"<Envelope><Body><s:Manufacturer xmlns:s="urn:s">Prefixed</s:Manufacturer></Body></Envelope>"#;
        let info = parse_device_information(colon, false).expect("prefixed");
        assert_eq!(info.manufacturer.as_deref(), Some("Prefixed"));
    }

    #[test]
    fn parse_device_information_rejects_truncated_oversized_and_xxe() {
        let valid = br#"<Envelope><Body><Manufacturer>Acme</Manufacturer></Body></Envelope>"#;
        assert!(parse_device_information(valid, true).is_none());
        let oversized = vec![b' '; MAX_XML_RESPONSE + 1];
        assert!(parse_device_information(&oversized, false).is_none());
        let xxe = b"<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><Envelope><Body><Manufacturer>&xxe;</Manufacturer></Body></Envelope>";
        assert!(parse_device_information(xxe, false).is_none());
        let malformed = b"<Envelope><Body><Manufacturer>Acme";
        assert!(parse_device_information(malformed, false).is_none());
        let invalid_utf8 = [0xff, 0xfe, 0x00];
        assert!(parse_device_information(&invalid_utf8, false).is_none());
    }

    #[test]
    fn parse_http_response_handles_content_length_and_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let reply = parse_http_response(raw).expect("reply");
        assert_eq!(reply.status, 200);
        assert_eq!(
            reply.content_type.as_deref(),
            Some("application/soap+xml; charset=utf-8")
        );
        assert_eq!(reply.body, b"hello");
        assert!(!reply.truncated);

        let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let reply = parse_http_response(chunked).expect("chunked");
        assert_eq!(reply.body, b"hello world");
        assert!(!reply.truncated);

        let incomplete = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhel";
        let reply = parse_http_response(incomplete).expect("incomplete");
        assert_eq!(reply.body, b"hel");
        assert!(reply.truncated);

        let incomplete_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        let reply = parse_http_response(incomplete_chunked).expect("incomplete chunked");
        assert_eq!(reply.body, b"hel");
        assert!(reply.truncated);

        assert!(parse_http_response(b"not http").is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n").is_err());
        assert!(parse_http_response(b"HTTP/1.1 99 Bad\r\n\r\n").is_err());
        assert!(
            parse_http_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx"
            )
            .is_err()
        );
        assert!(
            parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
                .is_err()
        );
    }

    #[test]
    fn soap_bodies_and_request_envelope_are_bounded_and_correct() {
        assert!(PROBE_SOAP.len() <= MAX_SOAP_BODY);
        assert!(GET_DEVICE_INFORMATION_SOAP.len() <= MAX_SOAP_BODY);
        assert!(PROBE_SOAP.contains("http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe"));
        assert!(PROBE_SOAP.contains("dn:NetworkVideoTransmitter"));
        assert!(PROBE_SOAP.contains("urn:uuid:crucible-probe-1"));
        assert!(PROBE_SOAP.contains("urn:schemas-xmlsoap-org:ws:2005:04:discovery"));
        let address = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 50), 8080);
        let request = build_get_device_information_request(address, "/onvif/device_service");
        assert!(request.starts_with("POST /onvif/device_service HTTP/1.1\r\n"));
        assert!(request.contains("Host: 192.168.1.50:8080\r\n"));
        assert!(request.contains(&format!(
            "User-Agent: Crucible/{}\r\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(request.contains("Content-Type: application/soap+xml; charset=utf-8\r\n"));
        assert!(request.contains(&format!(
            "Content-Length: {}\r\n",
            GET_DEVICE_INFORMATION_SOAP.len()
        )));
        assert!(request.contains("Connection: close\r\n\r\n"));
        assert!(request.ends_with(GET_DEVICE_INFORMATION_SOAP));
    }

    #[test]
    fn get_device_information_posts_soap_to_local_listener() {
        let body = DEVICE_INFO_XML;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (address, handle) = spawn_http_server(response.into_bytes());
        let reply =
            get_device_information(address, "/onvif/device_service", Duration::from_secs(3))
                .expect("reply");
        assert_eq!(reply.status, 200);
        let info = parse_device_information(&reply.body, reply.truncated).expect("info");
        assert_eq!(info.manufacturer.as_deref(), Some("Acme Cameras"));
        assert_eq!(info.model.as_deref(), Some("Cam X1"));
        assert_eq!(info.firmware.as_deref(), Some("1.2.3"));
        assert_eq!(info.serial.as_deref(), Some("SN-123"));
        assert_eq!(info.hardware_id.as_deref(), Some("HW-9"));
        let request_bytes = handle.join().expect("server joined");
        let request = String::from_utf8(request_bytes).expect("utf8 request");
        assert!(request.starts_with("POST /onvif/device_service HTTP/1.1\r\n"));
        assert!(request.contains(&format!("Host: 127.0.0.1:{}\r\n", address.port())));
        assert!(request.contains("Content-Type: application/soap+xml; charset=utf-8\r\n"));
        assert!(request.contains(&format!(
            "Content-Length: {}\r\n",
            GET_DEVICE_INFORMATION_SOAP.len()
        )));
        assert!(request.ends_with(GET_DEVICE_INFORMATION_SOAP));
    }

    #[test]
    fn probe_exposes_device_information_from_local_listener() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{DEVICE_INFO_XML}",
            DEVICE_INFO_XML.len()
        );
        let (address, handle) = spawn_http_server(response.into_bytes());
        let scope = scope_loopback();
        let ip = Ipv4Addr::new(127, 0, 0, 1);
        let valid = format!("http://127.0.0.1:{}/onvif/device_service", address.port());
        let discovered = [
            "http://127.0.0.2/onvif/device_service".to_string(),
            "https://127.0.0.1/onvif/device_service".to_string(),
            valid.clone(),
        ];
        let result = probe(&scope, ip, &discovered, Duration::from_secs(3));
        assert!(result.discovered);
        assert_eq!(result.xaddr.as_deref(), Some(valid.as_str()));
        assert!(result.scopes.is_empty());
        assert!(result.info_exposed);
        assert!(!result.auth_required);
        assert_eq!(result.manufacturer.as_deref(), Some("Acme Cameras"));
        assert_eq!(result.model.as_deref(), Some("Cam X1"));
        assert_eq!(result.firmware.as_deref(), Some("1.2.3"));
        assert_eq!(result.serial.as_deref(), Some("SN-123"));
        assert_eq!(result.hardware_id.as_deref(), Some("HW-9"));
        assert!(result.note.is_none());
        handle.join().expect("server joined");
    }

    #[test]
    fn probe_reports_auth_required_and_rejects_out_of_scope() {
        let response = b"HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized".to_vec();
        let (address, handle) = spawn_http_server(response);
        let scope = scope_loopback();
        let ip = Ipv4Addr::new(127, 0, 0, 1);
        let xaddr = format!("http://127.0.0.1:{}/onvif/device_service", address.port());
        let result = probe(
            &scope,
            ip,
            std::slice::from_ref(&xaddr),
            Duration::from_secs(3),
        );
        assert!(result.discovered);
        assert_eq!(result.xaddr.as_deref(), Some(xaddr.as_str()));
        assert!(result.auth_required);
        assert!(!result.info_exposed);
        assert_eq!(result.note.as_deref(), Some("auth_required"));
        assert!(result.manufacturer.is_none());
        assert!(result.model.is_none());
        assert!(result.firmware.is_none());
        assert!(result.serial.is_none());
        assert!(result.hardware_id.is_none());
        handle.join().expect("server joined");

        let outside = probe(
            &scope_loopback(),
            Ipv4Addr::new(192, 168, 1, 50),
            &[],
            Duration::ZERO,
        );
        assert_eq!(outside, OnvifResult::default());
    }
}

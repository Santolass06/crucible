use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use roxmltree::Node;

use crate::audit::scope::AuditScope;
use crate::command::capture_argv_blocking;
use crate::tools::locate_binary;

const SMB_PORT: u16 = 445;
const MIN_PROBE_TIMEOUT: Duration = Duration::from_millis(600);
const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKE_REQUEST: usize = 4096;
const MAX_HANDSHAKE_RESPONSE: usize = 4096;
const MAX_PARSE_RESPONSE: usize = 64 * 1024;
const MAX_XML_BYTES: usize = 256 * 1024;
const MAX_XML_NODES: u32 = 20_000;
const MAX_TEXT_CHARS: usize = 120;
const MAX_OUTPUT_LINES: usize = 32;
const NMAP_PATIENCE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SmbProbe {
    pub smb_open: bool,
    pub smb1: bool,
    pub smb2: bool,
    pub dialects: Vec<String>,
    pub os: Option<String>,
    pub computer_name: Option<String>,
    pub workgroup: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NegotiateInfo {
    pub is_smb1: bool,
    pub is_smb2: bool,
    pub dialect: Option<String>,
    pub valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SmbOsInfo {
    pub os: Option<String>,
    pub computer_name: Option<String>,
    pub workgroup: Option<String>,
    pub note: Option<String>,
}

pub fn probe(scope: &AuditScope, ip: Ipv4Addr, timeout: Duration) -> SmbProbe {
    probe_target(scope, ip, SMB_PORT, timeout, true)
}

fn probe_target(
    scope: &AuditScope,
    ip: Ipv4Addr,
    port: u16,
    timeout: Duration,
    discover_os: bool,
) -> SmbProbe {
    if !scope.contains(ip) {
        return SmbProbe::default();
    }
    let timeout = timeout.clamp(MIN_PROBE_TIMEOUT, MAX_PROBE_TIMEOUT);
    let address = SocketAddr::from((ip, port));
    if TcpStream::connect_timeout(&address, timeout).is_err() {
        return SmbProbe::default();
    }
    let mut probe = SmbProbe {
        smb_open: true,
        ..SmbProbe::default()
    };
    let smb2 = negotiate(address, &smb2_negotiate_request(), timeout);
    if smb2.valid
        && smb2.is_smb2
        && let Some(dialect) = smb2.dialect
    {
        probe.smb2 = true;
        if !probe.dialects.contains(&dialect) {
            probe.dialects.push(dialect);
        }
    }
    let smb1 = negotiate(address, &smb1_negotiate_request(), timeout);
    if smb1.valid && smb1.is_smb1 {
        probe.smb1 = true;
        let dialect = smb1.dialect.unwrap_or_else(|| "NT LM 0.12".to_string());
        if !probe.dialects.contains(&dialect) {
            probe.dialects.push(dialect);
        }
    }
    if discover_os {
        discover_smb_os(ip, &mut probe);
    }
    probe
}

fn discover_smb_os(ip: Ipv4Addr, probe: &mut SmbProbe) {
    let Some(nmap) = locate_binary("nmap") else {
        probe.note = Some("smb_os_nmap_missing".to_string());
        return;
    };
    let target = ip.to_string();
    let args = [
        "-n",
        "-Pn",
        "-p",
        "445",
        "--script",
        "smb-os-discovery",
        "--host-timeout",
        "8s",
        "-oX",
        "-",
        target.as_str(),
    ];
    let captured = match capture_argv_blocking(&nmap, &args, NMAP_PATIENCE, MAX_XML_BYTES) {
        Ok(captured) => captured,
        Err(error) => {
            probe.note = Some(if error.message.contains("did not finish") {
                "smb_os_timeout".to_string()
            } else {
                "smb_os_failed".to_string()
            });
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&captured.stdout);
    let info = parse_smb_os_xml(&stdout);
    if info.os.is_none() && info.computer_name.is_none() && info.workgroup.is_none() {
        probe.note = Some("smb_os_unavailable".to_string());
        return;
    }
    probe.os = info.os;
    probe.computer_name = info.computer_name;
    probe.workgroup = info.workgroup;
}

fn negotiate(address: SocketAddr, request: &[u8], timeout: Duration) -> NegotiateInfo {
    if timeout.is_zero() || request.is_empty() || request.len() > MAX_HANDSHAKE_REQUEST {
        return NegotiateInfo::default();
    }
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return NegotiateInfo::default();
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&address, timeout) else {
        return NegotiateInfo::default();
    };
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_default();
    if remaining.is_zero() {
        return NegotiateInfo::default();
    }
    let _ = stream.set_write_timeout(Some(remaining));
    let _ = stream.set_read_timeout(Some(remaining));
    if stream.write_all(request).is_err() {
        return NegotiateInfo::default();
    }
    let mut response = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let room = MAX_HANDSHAKE_RESPONSE
            .saturating_sub(response.len())
            .min(chunk.len());
        if room == 0 {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let Some(target) = chunk.get_mut(..room) else {
            break;
        };
        match stream.read(target) {
            Ok(0) => break,
            Ok(read) => {
                if let Some(bytes) = target.get(..read) {
                    response.extend_from_slice(bytes);
                }
                if netbios_complete(&response) {
                    break;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    parse_negotiate_response(&response)
}

fn netbios_payload_length(response: &[u8]) -> Option<usize> {
    if response.first().copied() != Some(0) {
        return None;
    }
    let header = response.get(1..4)?;
    let high = usize::from(*header.first()?);
    let middle = usize::from(*header.get(1)?);
    let low = usize::from(*header.get(2)?);
    Some((high << 16) | (middle << 8) | low)
}

fn strip_netbios_header(response: &[u8]) -> &[u8] {
    let Some(declared) = netbios_payload_length(response) else {
        return response;
    };
    if declared > response.len().saturating_sub(4) {
        return response;
    }
    response.get(4..).unwrap_or(response)
}

fn netbios_complete(response: &[u8]) -> bool {
    netbios_payload_length(response)
        .is_some_and(|declared| declared > 0 && declared <= response.len().saturating_sub(4))
}

fn smb2_negotiate_request() -> Vec<u8> {
    let mut payload = Vec::with_capacity(108);
    payload.extend_from_slice(b"\xfeSMB");
    push_u16_le(&mut payload, 64);
    push_u16_le(&mut payload, 0);
    push_u32_le(&mut payload, 0);
    push_u16_le(&mut payload, 0);
    push_u16_le(&mut payload, 1);
    push_u32_le(&mut payload, 0);
    push_u32_le(&mut payload, 0);
    payload.extend_from_slice(&0_u64.to_le_bytes());
    push_u32_le(&mut payload, 0);
    push_u32_le(&mut payload, 0);
    payload.extend_from_slice(&0_u64.to_le_bytes());
    payload.extend_from_slice(&[0_u8; 16]);
    push_u16_le(&mut payload, 36);
    push_u16_le(&mut payload, 4);
    push_u16_le(&mut payload, 1);
    push_u16_le(&mut payload, 0);
    push_u32_le(&mut payload, 0);
    payload.extend_from_slice(&[0_u8; 16]);
    push_u32_le(&mut payload, 0);
    push_u16_le(&mut payload, 0);
    push_u16_le(&mut payload, 0);
    for dialect in [0x0202_u16, 0x0210, 0x0300, 0x0311] {
        push_u16_le(&mut payload, dialect);
    }
    wrap_netbios(&payload)
}

fn smb1_negotiate_request() -> Vec<u8> {
    let dialect = b"\x02NT LM 0.12\x00";
    let mut payload = Vec::with_capacity(32 + 3 + dialect.len());
    payload.extend_from_slice(b"\xffSMB");
    payload.push(0x72);
    payload.extend_from_slice(&[0_u8; 4]);
    payload.push(0x18);
    push_u16_le(&mut payload, 0);
    push_u16_le(&mut payload, 0);
    payload.extend_from_slice(&[0_u8; 8]);
    push_u16_le(&mut payload, 0);
    push_u16_le(&mut payload, 0);
    push_u16_le(&mut payload, 0xFEFF);
    push_u16_le(&mut payload, 0);
    push_u16_le(&mut payload, 0);
    payload.push(0);
    push_u16_le(&mut payload, u16::try_from(dialect.len()).unwrap_or(0));
    payload.extend_from_slice(dialect);
    wrap_netbios(&payload)
}

fn wrap_netbios(payload: &[u8]) -> Vec<u8> {
    let length = payload.len().min(0xFF_FFFF);
    let mut packet = Vec::with_capacity(4 + length);
    packet.push(0);
    let length_bytes = u32::try_from(length).unwrap_or(0).to_be_bytes();
    packet.extend_from_slice(length_bytes.get(1..).unwrap_or_default());
    packet.extend_from_slice(payload.get(..length).unwrap_or_default());
    packet
}

fn push_u16_le(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn push_u32_le(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

pub fn parse_negotiate_response(response: &[u8]) -> NegotiateInfo {
    let bounded = response
        .get(..response.len().min(MAX_PARSE_RESPONSE))
        .unwrap_or_default();
    let payload = strip_netbios_header(bounded);
    if payload.starts_with(b"\xfeSMB") {
        return parse_smb2_response(payload);
    }
    if payload.starts_with(b"\xffSMB") {
        return parse_smb1_response(payload);
    }
    NegotiateInfo::default()
}

fn parse_smb2_response(payload: &[u8]) -> NegotiateInfo {
    if payload.len() < 64 + 8 {
        return NegotiateInfo::default();
    }
    let status = read_u32_le(payload, 8).unwrap_or(1);
    let command = read_u16_le(payload, 12).unwrap_or(u16::MAX);
    let structure_size = read_u16_le(payload, 64).unwrap_or(0);
    let dialect_revision = read_u16_le(payload, 68).unwrap_or(0);
    let valid = command == 0 && status == 0 && structure_size == 65;
    NegotiateInfo {
        is_smb1: false,
        is_smb2: true,
        dialect: valid.then(|| dialect_name(dialect_revision)),
        valid,
    }
}

fn parse_smb1_response(payload: &[u8]) -> NegotiateInfo {
    if payload.len() < 32 + 3 {
        return NegotiateInfo::default();
    }
    let command = payload.get(4).copied().unwrap_or(0);
    let status_clear = payload
        .get(5..9)
        .is_some_and(|status| status.iter().all(|byte| *byte == 0));
    let word_count = payload.get(32).copied().unwrap_or(0);
    let dialect_index = read_u16_le(payload, 33).unwrap_or(0xFFFF);
    let valid = command == 0x72 && status_clear && word_count >= 1 && dialect_index != 0xFFFF;
    NegotiateInfo {
        is_smb1: true,
        is_smb2: false,
        dialect: (valid && dialect_index == 0).then(|| "NT LM 0.12".to_string()),
        valid,
    }
}

fn dialect_name(revision: u16) -> String {
    match revision {
        0x0200 => "2.0".to_string(),
        0x0202 => "2.0.2".to_string(),
        0x0210 => "2.1".to_string(),
        0x0300 => "3.0".to_string(),
        0x0302 => "3.0.2".to_string(),
        0x0311 => "3.1.1".to_string(),
        other => format!("0x{other:04x}"),
    }
}

pub fn parse_smb_os_xml(xml: &str) -> SmbOsInfo {
    if xml.len() > MAX_XML_BYTES {
        return SmbOsInfo::default();
    }
    if contains_unsafe_dtd(xml) {
        return SmbOsInfo::default();
    }
    let Ok(document) = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            nodes_limit: MAX_XML_NODES,
            ..roxmltree::ParsingOptions::default()
        },
    ) else {
        return SmbOsInfo::default();
    };
    let mut info = SmbOsInfo::default();
    for node in document.descendants() {
        if !node.is_element() || !node.has_tag_name("script") {
            continue;
        }
        if node.attribute("id") != Some("smb-os-discovery") {
            continue;
        }
        let parsed = parse_smb_script(node);
        if info.os.is_none() {
            info.os = parsed.os;
        }
        if info.computer_name.is_none() {
            info.computer_name = parsed.computer_name;
        }
        if info.workgroup.is_none() {
            info.workgroup = parsed.workgroup;
        }
        if info.os.is_some() && info.computer_name.is_some() && info.workgroup.is_some() {
            break;
        }
    }
    info
}

fn contains_unsafe_dtd(xml: &str) -> bool {
    let upper = xml.to_ascii_uppercase();
    if upper.contains("<!ENTITY") {
        return true;
    }
    let Some(start) = upper.find("<!DOCTYPE") else {
        return false;
    };
    let Some(rest) = xml.get(start..) else {
        return true;
    };
    let end = rest.find('>').unwrap_or(rest.len());
    rest.get(..end).is_some_and(|head| head.contains('['))
}

fn parse_smb_script(node: Node<'_, '_>) -> SmbOsInfo {
    let mut info = SmbOsInfo::default();
    for elem in node
        .descendants()
        .filter(|child| child.has_tag_name("elem"))
    {
        let Some(key) = elem.attribute("key") else {
            continue;
        };
        let Some(value) = sanitize_text(elem.text().unwrap_or_default()) else {
            continue;
        };
        let key = normalize_key(key);
        match key.as_str() {
            "os" if info.os.is_none() => info.os = Some(value),
            "computer_name" | "netbios_name" if info.computer_name.is_none() => {
                info.computer_name = Some(value);
            }
            "workgroup" | "domain" if info.workgroup.is_none() => {
                info.workgroup = Some(value);
            }
            _ => {}
        }
    }
    if info.os.is_none()
        && info.computer_name.is_none()
        && info.workgroup.is_none()
        && let Some(output) = node.attribute("output")
    {
        info = parse_output_fallback(output);
    }
    info
}

fn normalize_key(key: &str) -> String {
    key.split_whitespace()
        .collect::<Vec<_>>()
        .join("_")
        .to_ascii_lowercase()
}

fn parse_output_fallback(output: &str) -> SmbOsInfo {
    let mut info = SmbOsInfo::default();
    for line in output.lines().take(MAX_OUTPUT_LINES) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let Some(value) = sanitize_text(value) else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        match key.as_str() {
            "os" if info.os.is_none() => info.os = Some(value),
            "computer_name"
            | "computer name"
            | "netbios_name"
            | "netbios name"
            | "netbios computer name"
                if info.computer_name.is_none() =>
            {
                info.computer_name = Some(value);
            }
            "workgroup" | "domain" | "domain name" if info.workgroup.is_none() => {
                info.workgroup = Some(value);
            }
            _ => {}
        }
    }
    info
}

fn sanitize_text(value: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(MAX_TEXT_CHARS);
    let mut pending_space = false;
    let mut count = 0_usize;
    for character in value.chars() {
        if character.is_control() {
            if character.is_whitespace() {
                pending_space = !cleaned.is_empty();
            }
            continue;
        }
        if character.is_whitespace() {
            pending_space = !cleaned.is_empty();
            continue;
        }
        if pending_space {
            if count >= MAX_TEXT_CHARS {
                break;
            }
            cleaned.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= MAX_TEXT_CHARS {
            break;
        }
        cleaned.push(character);
        count += 1;
    }
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn smb2_response(dialect: u16) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"\xfeSMB");
        push_u16_le(&mut payload, 64);
        push_u16_le(&mut payload, 0);
        push_u32_le(&mut payload, 0);
        push_u16_le(&mut payload, 0);
        push_u16_le(&mut payload, 1);
        push_u32_le(&mut payload, 0);
        push_u32_le(&mut payload, 0);
        payload.extend_from_slice(&0_u64.to_le_bytes());
        push_u32_le(&mut payload, 0);
        push_u32_le(&mut payload, 0);
        payload.extend_from_slice(&0_u64.to_le_bytes());
        payload.extend_from_slice(&[0_u8; 16]);
        push_u16_le(&mut payload, 65);
        push_u16_le(&mut payload, 1);
        push_u16_le(&mut payload, dialect);
        push_u16_le(&mut payload, 0);
        push_u16_le(&mut payload, 0);
        payload
    }

    fn smb1_response(dialect_index: u16) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"\xffSMB");
        payload.push(0x72);
        payload.extend_from_slice(&[0_u8; 4]);
        payload.push(0x98);
        push_u16_le(&mut payload, 0);
        push_u16_le(&mut payload, 0);
        payload.extend_from_slice(&[0_u8; 8]);
        push_u16_le(&mut payload, 0);
        push_u16_le(&mut payload, 0);
        push_u16_le(&mut payload, 0xFEFF);
        push_u16_le(&mut payload, 0);
        push_u16_le(&mut payload, 0);
        payload.push(17);
        push_u16_le(&mut payload, dialect_index);
        payload.extend_from_slice(&[0_u8; 32]);
        push_u16_le(&mut payload, 0);
        payload
    }

    fn loopback_scope() -> AuditScope {
        AuditScope {
            interface: "lo".to_string(),
            host_ip: Ipv4Addr::LOCALHOST,
            network: Ipv4Addr::new(127, 0, 0, 0),
            prefix: 8,
            gateway: None,
        }
    }

    fn read_netbios_message(stream: &mut TcpStream) -> Vec<u8> {
        let mut header = [0_u8; 4];
        stream.read_exact(&mut header).expect("header");
        assert_eq!(header[0], 0);
        let length =
            (usize::from(header[1]) << 16) | (usize::from(header[2]) << 8) | usize::from(header[3]);
        let mut payload = vec![0_u8; length];
        stream.read_exact(&mut payload).expect("payload");
        payload
    }

    #[test]
    fn parses_smb2_negotiate_responses_with_and_without_netbios_header() {
        let raw = smb2_response(0x0311);
        let info = parse_negotiate_response(&raw);
        assert!(info.is_smb2);
        assert!(!info.is_smb1);
        assert!(info.valid);
        assert_eq!(info.dialect.as_deref(), Some("3.1.1"));

        let wrapped = wrap_netbios(&raw);
        let info = parse_negotiate_response(&wrapped);
        assert!(info.is_smb2);
        assert!(info.valid);
        assert_eq!(info.dialect.as_deref(), Some("3.1.1"));

        assert_eq!(
            parse_negotiate_response(&smb2_response(0x0300))
                .dialect
                .as_deref(),
            Some("3.0")
        );
        assert_eq!(
            parse_negotiate_response(&smb2_response(0x0210))
                .dialect
                .as_deref(),
            Some("2.1")
        );
        assert_eq!(
            parse_negotiate_response(&smb2_response(0x0202))
                .dialect
                .as_deref(),
            Some("2.0.2")
        );
        assert_eq!(
            parse_negotiate_response(&smb2_response(0x0302))
                .dialect
                .as_deref(),
            Some("3.0.2")
        );
        assert_eq!(
            parse_negotiate_response(&smb2_response(0x0255))
                .dialect
                .as_deref(),
            Some("0x0255")
        );
        let mut invalid = raw;
        if let Some(byte) = invalid.get_mut(8) {
            *byte = 1;
        }
        let info = parse_negotiate_response(&invalid);
        assert!(info.is_smb2);
        assert!(!info.valid);
        assert_eq!(info.dialect, None);
    }

    #[test]
    fn parses_smb1_negotiate_responses_with_and_without_netbios_header() {
        let raw = smb1_response(0);
        let info = parse_negotiate_response(&raw);
        assert!(info.is_smb1);
        assert!(!info.is_smb2);
        assert!(info.valid);
        assert_eq!(info.dialect.as_deref(), Some("NT LM 0.12"));

        let wrapped = wrap_netbios(&raw);
        let info = parse_negotiate_response(&wrapped);
        assert!(info.is_smb1);
        assert!(info.valid);
        assert_eq!(info.dialect.as_deref(), Some("NT LM 0.12"));

        let rejected = parse_negotiate_response(&smb1_response(0xFFFF));
        assert!(rejected.is_smb1);
        assert!(!rejected.valid);
        assert_eq!(rejected.dialect, None);

        let mut status_error = raw;
        if let Some(byte) = status_error.get_mut(5) {
            *byte = 0xC0;
        }
        let info = parse_negotiate_response(&status_error);
        assert!(info.is_smb1);
        assert!(!info.valid);
    }

    #[test]
    fn rejects_truncated_and_malformed_negotiate_responses() {
        assert_eq!(parse_negotiate_response(&[]), NegotiateInfo::default());
        assert_eq!(
            parse_negotiate_response(b"garbage"),
            NegotiateInfo::default()
        );
        assert_eq!(
            parse_negotiate_response(b"\xfeSMBshort"),
            NegotiateInfo::default()
        );
        assert_eq!(
            parse_negotiate_response(b"\xffSMBshort"),
            NegotiateInfo::default()
        );
        let mut truncated_smb2 = smb2_response(0x0311);
        truncated_smb2.truncate(40);
        assert_eq!(
            parse_negotiate_response(&truncated_smb2),
            NegotiateInfo::default()
        );
        let mut truncated_smb1 = smb1_response(0);
        truncated_smb1.truncate(20);
        assert_eq!(
            parse_negotiate_response(&truncated_smb1),
            NegotiateInfo::default()
        );
        let mut bad_header = vec![0_u8, 0, 0, 200];
        bad_header.extend_from_slice(&smb2_response(0x0311));
        assert_eq!(
            parse_negotiate_response(&bad_header),
            NegotiateInfo::default()
        );
    }

    #[test]
    fn parses_nmap_smb_os_discovery_xml_elements() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -n -Pn -p 445 --script smb-os-discovery --host-timeout 8s -oX - 192.168.1.10">
<host starttime="1" endtime="2">
<ports>
<port protocol="tcp" portid="445">
<state state="open" reason="syn-ack" reason_ttl="64"/>
<script id="smb-os-discovery" output="OS: ignored fallback">
<elem key="os">  Windows   10
Enterprise	19045  </elem>
<elem key="Computer Name">DESKTOP-ABC123</elem>
<elem key="netbios name">DESKTOP-ABC123</elem>
<elem key="Workgroup">WORKGROUP</elem>
<elem key="system_time">2026-01-01T00:00:00Z</elem>
</script>
</port>
</ports>
</host>
</nmaprun>"#;
        let info = parse_smb_os_xml(xml);
        assert_eq!(info.os.as_deref(), Some("Windows 10 Enterprise 19045"));
        assert_eq!(info.computer_name.as_deref(), Some("DESKTOP-ABC123"));
        assert_eq!(info.workgroup.as_deref(), Some("WORKGROUP"));
        assert_eq!(info.note, None);
    }

    #[test]
    fn parses_nmap_output_attribute_fallback() {
        let xml = r#"<nmaprun><host><ports><port portid="445"><script id="smb-os-discovery" output="OS: Windows Server 2012 R2&#xa;Computer name: WIN-SERVER&#xa;Workgroup: CORP&#xa;FQDN: win-server.corp"></script></port></ports></host></nmaprun>"#;
        let info = parse_smb_os_xml(xml);
        assert_eq!(info.os.as_deref(), Some("Windows Server 2012 R2"));
        assert_eq!(info.computer_name.as_deref(), Some("WIN-SERVER"));
        assert_eq!(info.workgroup.as_deref(), Some("CORP"));
        assert_eq!(info.note, None);

        let mut lines: Vec<String> = (0..MAX_OUTPUT_LINES)
            .map(|index| format!("Unknown {index}: ignored"))
            .collect();
        lines.push("OS: Too Late".to_string());
        lines.push("Computer name: TOO_LATE".to_string());
        let escaped = lines.join("&#xa;");
        let xml =
            format!(r#"<nmaprun><script id="smb-os-discovery" output="{escaped}"/></nmaprun>"#);
        let info = parse_smb_os_xml(&xml);
        assert_eq!(info.os, None);
        assert_eq!(info.computer_name, None);
    }

    #[test]
    fn rejects_xxe_doctype_subsets_and_oversized_xml() {
        let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE nmaprun [
<!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<nmaprun><host><script id="smb-os-discovery"><elem key="os">&xxe;</elem></script></host></nmaprun>"#;
        assert_eq!(parse_smb_os_xml(xxe), SmbOsInfo::default());

        let lower = r#"<!doctype foo [ <!entity xxe SYSTEM "file:///etc/passwd"> ]><nmaprun><script id="smb-os-discovery"><elem key="os">&xxe;</elem></script></nmaprun>"#;
        assert_eq!(parse_smb_os_xml(lower), SmbOsInfo::default());

        let mut oversized = String::with_capacity(MAX_XML_BYTES + 32);
        oversized.push_str("<nmaprun>");
        oversized.push_str(&"a".repeat(MAX_XML_BYTES));
        oversized.push_str("</nmaprun>");
        assert_eq!(parse_smb_os_xml(&oversized), SmbOsInfo::default());

        let irrelevant = r#"<nmaprun><host><script id="other"><elem key="os">Linux</elem></script></host></nmaprun>"#;
        assert_eq!(parse_smb_os_xml(irrelevant), SmbOsInfo::default());
    }

    #[test]
    fn sanitizes_os_text_to_120_characters() {
        let long = format!(
            "<nmaprun><script id=\"smb-os-discovery\"><elem key=\"os\">{}</elem></script></nmaprun>",
            "A".repeat(300)
        );
        let info = parse_smb_os_xml(&long);
        assert_eq!(info.os.as_deref().map(str::len), Some(MAX_TEXT_CHARS));

        assert_eq!(
            sanitize_text(" \u{7}Windows\u{0}\n\t\u{1b}10  ").as_deref(),
            Some("Windows 10")
        );
        let spaced = "<nmaprun><script id=\"smb-os-discovery\"><elem key=\"os\"> Windows\n\t10  </elem></script></nmaprun>";
        let info = parse_smb_os_xml(spaced);
        assert_eq!(info.os.as_deref(), Some("Windows 10"));
    }

    #[test]
    fn probe_out_of_scope_returns_default_without_connecting() {
        let scope = AuditScope {
            interface: "test0".to_string(),
            host_ip: Ipv4Addr::new(192, 168, 1, 50),
            network: Ipv4Addr::new(192, 168, 1, 0),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        };
        let started = Instant::now();
        let result = probe(&scope, Ipv4Addr::new(10, 0, 0, 1), Duration::from_secs(5));
        assert_eq!(result, SmbProbe::default());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn probe_local_closed_port_returns_default() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        let started = Instant::now();
        let result = probe_target(
            &loopback_scope(),
            Ipv4Addr::LOCALHOST,
            port,
            Duration::from_secs(5),
            false,
        );
        assert_eq!(result, SmbProbe::default());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn negotiates_with_fake_smb_server() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        let address = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let (initial, _) = listener.accept().expect("initial accept");
            initial
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            drop(initial);

            let (mut smb2_stream, _) = listener.accept().expect("smb2 accept");
            smb2_stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            let request = read_netbios_message(&mut smb2_stream);
            assert_eq!(request.len(), 108);
            assert_eq!(request.get(..4), Some(&b"\xfeSMB"[..]));
            assert_eq!(read_u16_le(&request, 64), Some(36));
            assert_eq!(read_u16_le(&request, 66), Some(4));
            assert_eq!(read_u16_le(&request, 68), Some(1));
            let dialects: Vec<u16> = (0..4)
                .filter_map(|index| read_u16_le(&request, 100 + index * 2))
                .collect();
            assert_eq!(dialects, vec![0x0202, 0x0210, 0x0300, 0x0311]);
            smb2_stream
                .write_all(&wrap_netbios(&smb2_response(0x0311)))
                .expect("smb2 write");

            let (mut smb1_stream, _) = listener.accept().expect("smb1 accept");
            smb1_stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            let request = read_netbios_message(&mut smb1_stream);
            assert_eq!(request.get(..4), Some(&b"\xffSMB"[..]));
            assert_eq!(request.get(4), Some(&0x72));
            assert_eq!(request.get(5..9), Some(&[0_u8; 4][..]));
            assert_eq!(request.get(9), Some(&0x18));
            assert_eq!(read_u16_le(&request, 26), Some(0xFEFF));
            assert_eq!(request.get(32), Some(&0));
            assert_eq!(read_u16_le(&request, 33), Some(12));
            assert_eq!(request.get(35..47), Some(&b"\x02NT LM 0.12\x00"[..]));
            smb1_stream
                .write_all(&wrap_netbios(&smb1_response(0)))
                .expect("smb1 write");
        });

        let result = probe_target(
            &loopback_scope(),
            Ipv4Addr::LOCALHOST,
            address.port(),
            Duration::from_secs(2),
            false,
        );
        assert_eq!(
            result,
            SmbProbe {
                smb_open: true,
                smb1: true,
                smb2: true,
                dialects: vec!["3.1.1".to_string(), "NT LM 0.12".to_string()],
                os: None,
                computer_name: None,
                workgroup: None,
                note: None,
            }
        );
        server.join().expect("server");
    }
}

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use crate::audit::scope::AuditScope;

const MDNS_MULTICAST: (Ipv4Addr, u16) = (Ipv4Addr::new(224, 0, 0, 251), 5353);
const MAX_PACKET_BYTES: usize = 4096;
const MAX_PACKETS: usize = 128;
const READ_SLICE: Duration = Duration::from_millis(250);
const MAX_RECORDS: usize = 512;
const MAX_POINTER_JUMPS: usize = 16;
const MAX_LABEL_LEN: usize = 63;
const MAX_WIRE_NAME_LEN: usize = 255;
const MAX_NAME_LEN: usize = 253;
const MAX_HOSTNAMES: usize = 64;
const MAX_PACKET_SERVICES: usize = 64;
const MAX_SERVICES: usize = 16;
const MAX_INSTANCES: usize = 64;
const MAX_TXT_NAMES: usize = 64;
const MAX_DEVICES: usize = 256;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_SRV: u16 = 33;
const DNS_CLASS_IN: u16 = 1;
const DNS_FLAG_RESPONSE: u16 = 0x8000;
const SERVICES_META_QUERY: &str = "_services._dns-sd._udp.local";
const QUERY_NAMES: &[&str] = &[
    SERVICES_META_QUERY,
    "_http._tcp.local",
    "_https._tcp.local",
    "_rtsp._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_airplay._tcp.local",
    "_googlecast._tcp.local",
    "_workstation._tcp.local",
    "_smb._tcp.local",
    "_device-info._tcp.local",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsDevice {
    pub source: Ipv4Addr,
    pub hostname: Option<String>,
    pub services: Vec<String>,
}

impl Default for MdnsDevice {
    fn default() -> Self {
        Self {
            source: Ipv4Addr::UNSPECIFIED,
            hostname: None,
            services: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MdnsPacket {
    pub hostnames: Vec<(String, Ipv4Addr)>,
    pub services: Vec<String>,
    pub instance_names: Vec<String>,
    pub txt_names: Vec<String>,
}

#[derive(Default)]
struct ParsedRecords {
    a_records: Vec<(String, Ipv4Addr)>,
    srv_targets: Vec<String>,
    services: Vec<String>,
    instance_names: Vec<String>,
    txt_names: Vec<String>,
}

pub fn parse_mdns_packet(
    packet: &[u8],
    _source: Ipv4Addr,
    scope: &AuditScope,
) -> Option<MdnsPacket> {
    if packet.len() < 12 {
        return None;
    }
    let flags = read_u16(packet, 2)?;
    if flags & DNS_FLAG_RESPONSE == 0 {
        return None;
    }
    let question_count = usize::from(read_u16(packet, 4)?);
    let answer_count = usize::from(read_u16(packet, 6)?);
    let authority_count = usize::from(read_u16(packet, 8)?);
    let additional_count = usize::from(read_u16(packet, 10)?);
    let record_total = answer_count
        .checked_add(authority_count)?
        .checked_add(additional_count)?;
    if question_count > MAX_RECORDS || record_total > MAX_RECORDS {
        return None;
    }
    let mut cursor = 12_usize;
    for _ in 0..question_count {
        let (_, next) = read_name(packet, cursor)?;
        cursor = next;
        cursor = cursor.checked_add(4)?;
        if cursor > packet.len() {
            return None;
        }
    }
    let mut records = ParsedRecords::default();
    for section_count in [answer_count, authority_count, additional_count] {
        for _ in 0..section_count {
            cursor = parse_record(packet, cursor, scope, &mut records)?;
        }
    }
    let mut hostnames = Vec::new();
    for target in &records.srv_targets {
        for (owner, address) in &records.a_records {
            if owner == target {
                push_unique_bounded(&mut hostnames, (target.clone(), *address), MAX_HOSTNAMES);
            }
        }
    }
    Some(MdnsPacket {
        hostnames,
        services: records.services,
        instance_names: records.instance_names,
        txt_names: records.txt_names,
    })
}

pub fn merge_mdns_packet(
    devices: &mut Vec<MdnsDevice>,
    packet: MdnsPacket,
    source: Ipv4Addr,
    scope: &AuditScope,
) {
    let services = clean_services(&packet.services);
    let mut valid_hosts: Vec<(String, Ipv4Addr)> = Vec::new();
    for (hostname, address) in &packet.hostnames {
        if !scope.contains(*address) {
            continue;
        }
        let Some(hostname) = normalize_hostname(hostname) else {
            continue;
        };
        if valid_hosts
            .iter()
            .any(|(_, existing)| *existing == *address)
        {
            continue;
        }
        valid_hosts.push((hostname, *address));
        if valid_hosts.len() >= MAX_HOSTNAMES {
            break;
        }
    }
    if !valid_hosts.is_empty() {
        for (hostname, address) in valid_hosts {
            upsert_device(devices, address, Some(hostname), &services);
        }
        return;
    }
    if services.is_empty() || !scope.contains(source) {
        return;
    }
    upsert_device(devices, source, None, &services);
}

pub fn mdns_discover(scope: &AuditScope, timeout: Duration) -> Vec<MdnsDevice> {
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let query = build_query();
    let target = SocketAddrV4::new(MDNS_MULTICAST.0, MDNS_MULTICAST.1);
    if socket.send_to(&query, target).is_err() {
        return Vec::new();
    }
    let start = Instant::now();
    let mut buffer = [0_u8; MAX_PACKET_BYTES];
    let mut devices = Vec::new();
    let mut received = 0_usize;
    while received < MAX_PACKETS {
        let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let wait = remaining.min(READ_SLICE);
        if socket.set_read_timeout(Some(wait)).is_err() {
            break;
        }
        match socket.recv_from(&mut buffer) {
            Ok((length, address)) => {
                received += 1;
                let SocketAddr::V4(peer) = address else {
                    continue;
                };
                let source = *peer.ip();
                if !scope.contains(source) {
                    continue;
                }
                let bound = length.min(buffer.len());
                let Some(packet) = parse_mdns_packet(&buffer[..bound], source, scope) else {
                    continue;
                };
                merge_mdns_packet(&mut devices, packet, source, scope);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                if start.elapsed() >= timeout {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    devices.sort_by_key(|device| device.source);
    devices
}

fn build_query() -> Vec<u8> {
    let mut packet = Vec::with_capacity(12 + QUERY_NAMES.len() * 32);
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    let question_count = u16::try_from(QUERY_NAMES.len()).unwrap_or(0);
    packet.extend_from_slice(&question_count.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    for name in QUERY_NAMES {
        encode_name(name, &mut packet);
        packet.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    }
    packet
}

fn encode_name(name: &str, output: &mut Vec<u8>) {
    for label in name.split('.').filter(|label| !label.is_empty()) {
        let bytes = label.as_bytes();
        let length = bytes.len().min(MAX_LABEL_LEN);
        if let Ok(length_byte) = u8::try_from(length) {
            output.push(length_byte);
            output.extend_from_slice(&bytes[..length]);
        }
    }
    output.push(0);
}

fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = packet.get(offset..end)?;
    let array: [u8; 2] = bytes.try_into().ok()?;
    Some(u16::from_be_bytes(array))
}

fn read_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    if start >= packet.len() {
        return None;
    }
    let mut name = String::new();
    let mut offset = start;
    let mut return_offset = None;
    let mut jumps = 0_usize;
    let mut wire_len = 0_usize;
    loop {
        let byte = *packet.get(offset)?;
        if byte == 0 {
            let total = wire_len.checked_add(1)?;
            if total > MAX_WIRE_NAME_LEN {
                return None;
            }
            let next = match return_offset {
                Some(value) => value,
                None => offset.checked_add(1)?,
            };
            return Some((name, next));
        }
        let kind = byte & 0xc0;
        if kind == 0xc0 {
            let low = *packet.get(offset.checked_add(1)?)?;
            let pointer = (usize::from(byte & 0x3f) << 8) | usize::from(low);
            if return_offset.is_none() {
                return_offset = Some(offset.checked_add(2)?);
            }
            if jumps >= MAX_POINTER_JUMPS {
                return None;
            }
            jumps += 1;
            if pointer >= packet.len() {
                return None;
            }
            offset = pointer;
            continue;
        }
        if kind != 0 {
            return None;
        }
        let length = usize::from(byte);
        if length > MAX_LABEL_LEN {
            return None;
        }
        let label_start = offset.checked_add(1)?;
        let label_end = label_start.checked_add(length)?;
        let label = packet.get(label_start..label_end)?;
        let next_wire_len = wire_len.checked_add(1)?.checked_add(length)?;
        if next_wire_len > MAX_WIRE_NAME_LEN {
            return None;
        }
        wire_len = next_wire_len;
        if !name.is_empty() {
            name.push('.');
        }
        for &value in label {
            if (0x20..=0x7e).contains(&value) {
                name.push(char::from(value));
            }
        }
        offset = label_end;
    }
}

fn parse_record(
    packet: &[u8],
    cursor: usize,
    scope: &AuditScope,
    out: &mut ParsedRecords,
) -> Option<usize> {
    let (owner, after_owner) = read_name(packet, cursor)?;
    let record_type = read_u16(packet, after_owner)?;
    let class_offset = after_owner.checked_add(2)?;
    let class = read_u16(packet, class_offset)?;
    let ttl_offset = class_offset.checked_add(2)?;
    let length_offset = ttl_offset.checked_add(4)?;
    let rdata_length = usize::from(read_u16(packet, length_offset)?);
    let rdata_start = length_offset.checked_add(2)?;
    let rdata_end = rdata_start.checked_add(rdata_length)?;
    if rdata_end > packet.len() {
        return None;
    }
    let is_internet_class = class & 0x7fff == DNS_CLASS_IN;
    if is_internet_class {
        match record_type {
            DNS_TYPE_A => {
                if rdata_length != 4 {
                    return None;
                }
                let octets = packet.get(rdata_start..rdata_end)?;
                let address = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
                if scope.contains(address)
                    && let Some(hostname) = normalize_hostname(&owner)
                {
                    push_unique_bounded(&mut out.a_records, (hostname, address), MAX_HOSTNAMES);
                }
            }
            DNS_TYPE_PTR => {
                let (target, next) = read_name(packet, rdata_start)?;
                if next > rdata_end {
                    return None;
                }
                let Some(owner) = sanitize_printable(&owner, MAX_NAME_LEN) else {
                    return Some(rdata_end);
                };
                let Some(target) = sanitize_printable(&target, MAX_NAME_LEN) else {
                    return Some(rdata_end);
                };
                let owner_lower = owner.to_ascii_lowercase();
                let target_lower = target.to_ascii_lowercase();
                if owner_lower == SERVICES_META_QUERY {
                    if target_lower.ends_with("._tcp.local")
                        || target_lower.ends_with("._udp.local")
                    {
                        push_unique_bounded(&mut out.services, target, MAX_PACKET_SERVICES);
                    }
                } else {
                    push_unique_bounded(&mut out.services, owner, MAX_PACKET_SERVICES);
                    push_unique_bounded(&mut out.instance_names, target, MAX_INSTANCES);
                }
            }
            DNS_TYPE_SRV => {
                if rdata_length < 7 {
                    return None;
                }
                let target_offset = rdata_start.checked_add(6)?;
                let (target, next) = read_name(packet, target_offset)?;
                if next > rdata_end {
                    return None;
                }
                if let Some(hostname) = normalize_hostname(&target) {
                    push_unique_bounded(&mut out.srv_targets, hostname, MAX_HOSTNAMES);
                }
            }
            DNS_TYPE_TXT => {
                if let Some(name) = sanitize_printable(&owner, MAX_NAME_LEN) {
                    push_unique_bounded(&mut out.txt_names, name, MAX_TXT_NAMES);
                }
            }
            _ => {}
        }
    }
    Some(rdata_end)
}

fn sanitize_printable(value: &str, limit: usize) -> Option<String> {
    if limit == 0 {
        return None;
    }
    let scan_limit = limit.saturating_mul(4).saturating_add(64);
    let mut cleaned = String::new();
    for character in value
        .chars()
        .take(scan_limit)
        .filter(|character| character.is_ascii_graphic() || *character == ' ')
    {
        if cleaned.is_empty() && character == ' ' {
            continue;
        }
        if cleaned.len() >= limit {
            break;
        }
        cleaned.push(character);
    }
    let trimmed = cleaned.trim_end();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn normalize_hostname(value: &str) -> Option<String> {
    let cleaned: String = value
        .chars()
        .take(MAX_NAME_LEN.saturating_mul(4))
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
        .take(MAX_NAME_LEN)
        .collect();
    let cleaned = cleaned.to_ascii_lowercase();
    let trimmed = cleaned.trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn clean_services(services: &[String]) -> Vec<String> {
    let mut cleaned = Vec::new();
    for service in services {
        if let Some(name) = sanitize_printable(service, MAX_NAME_LEN) {
            push_unique_bounded(&mut cleaned, name, MAX_SERVICES);
        }
    }
    cleaned
}

fn push_unique_bounded<T: PartialEq>(list: &mut Vec<T>, value: T, limit: usize) {
    if list.len() >= limit || list.contains(&value) {
        return;
    }
    list.push(value);
}

fn merge_device_services(target: &mut Vec<String>, incoming: &[String]) {
    for service in incoming {
        if target.len() >= MAX_SERVICES {
            break;
        }
        if !target.iter().any(|existing| existing == service) {
            target.push(service.clone());
        }
    }
}

fn upsert_device(
    devices: &mut Vec<MdnsDevice>,
    source: Ipv4Addr,
    hostname: Option<String>,
    services: &[String],
) {
    if let Some(device) = devices.iter_mut().find(|device| device.source == source) {
        if hostname.is_some() {
            device.hostname = hostname;
        }
        merge_device_services(&mut device.services, services);
        return;
    }
    if devices.len() >= MAX_DEVICES {
        return;
    }
    let mut merged = Vec::new();
    merge_device_services(&mut merged, services);
    devices.push(MdnsDevice {
        source,
        hostname,
        services: merged,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scope() -> AuditScope {
        AuditScope {
            interface: "eth0".to_string(),
            host_ip: Ipv4Addr::new(192, 168, 1, 50),
            network: Ipv4Addr::new(192, 168, 1, 0),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        }
    }

    fn append_label(output: &mut Vec<u8>, label: &str) {
        let length = u8::try_from(label.len().min(MAX_LABEL_LEN)).unwrap_or(0);
        output.push(length);
        output.extend_from_slice(&label.as_bytes()[..usize::from(length)]);
    }

    fn append_name(output: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            append_label(output, label);
        }
        output.push(0);
    }

    fn append_pointer(output: &mut Vec<u8>, offset: usize) {
        let value = u16::try_from(offset).unwrap_or(0) & 0x3fff;
        output.extend_from_slice(&(0xc000_u16 | value).to_be_bytes());
    }

    fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
        if let Some(slot) = bytes.get_mut(offset..offset.saturating_add(2))
            && let Ok(array) = <[u8; 2]>::try_from(&value.to_be_bytes()[..])
        {
            slot.copy_from_slice(&array);
        }
    }

    fn response_header(answers: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0x8400_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&answers.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet
    }

    fn mdns_fixture(a_address: Ipv4Addr) -> Vec<u8> {
        let mut packet = response_header(3);
        let http_offset = packet.len();
        append_name(&mut packet, "_http._tcp.local");
        packet.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&120_u32.to_be_bytes());
        let length_offset = packet.len();
        packet.extend_from_slice(&0_u16.to_be_bytes());
        let rdata_start = packet.len();
        append_label(&mut packet, "Living Room Camera");
        append_pointer(&mut packet, http_offset);
        let ptr_length = u16::try_from(packet.len().saturating_sub(rdata_start)).unwrap_or(0);
        write_u16(&mut packet, length_offset, ptr_length);

        append_label(&mut packet, "Living Room Camera");
        append_pointer(&mut packet, http_offset);
        packet.extend_from_slice(&DNS_TYPE_SRV.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&120_u32.to_be_bytes());
        let length_offset = packet.len();
        packet.extend_from_slice(&0_u16.to_be_bytes());
        let rdata_start = packet.len();
        packet.extend_from_slice(&[0, 0, 0, 0, 0x1f, 0x90]);
        let camera_offset = packet.len();
        append_name(&mut packet, "camera.local");
        let srv_length = u16::try_from(packet.len().saturating_sub(rdata_start)).unwrap_or(0);
        write_u16(&mut packet, length_offset, srv_length);

        append_pointer(&mut packet, camera_offset);
        packet.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&120_u32.to_be_bytes());
        packet.extend_from_slice(&4_u16.to_be_bytes());
        packet.extend_from_slice(&a_address.octets());
        packet
    }

    #[test]
    fn parses_ptr_srv_a_with_compression_and_merges() {
        let scope = test_scope();
        let source = Ipv4Addr::new(192, 168, 1, 42);
        let packet = mdns_fixture(source);
        let Some(parsed) = parse_mdns_packet(&packet, source, &scope) else {
            panic!("fixture must parse");
        };
        assert_eq!(parsed.services, vec!["_http._tcp.local".to_string()]);
        assert_eq!(
            parsed.instance_names,
            vec!["Living Room Camera._http._tcp.local".to_string()]
        );
        assert_eq!(parsed.hostnames, vec![("camera.local".to_string(), source)]);
        assert!(parsed.txt_names.is_empty());

        let mut devices = Vec::new();
        merge_mdns_packet(&mut devices, parsed.clone(), source, &scope);
        assert_eq!(
            devices,
            vec![MdnsDevice {
                source,
                hostname: Some("camera.local".to_string()),
                services: vec!["_http._tcp.local".to_string()],
            }]
        );
        merge_mdns_packet(&mut devices, parsed, source, &scope);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].services, vec!["_http._tcp.local".to_string()]);
    }

    #[test]
    fn rejects_truncated_packets_and_pointer_loops() {
        let scope = test_scope();
        let source = Ipv4Addr::new(192, 168, 1, 42);
        let packet = mdns_fixture(source);
        for length in 0..packet.len() {
            assert!(parse_mdns_packet(&packet[..length], source, &scope).is_none());
        }
        assert!(parse_mdns_packet(&[], source, &scope).is_none());

        let mut query = packet.clone();
        write_u16(&mut query, 2, 0x0400);
        assert!(parse_mdns_packet(&query, source, &scope).is_none());

        let mut too_many = response_header(MAX_RECORDS as u16 + 1);
        assert!(parse_mdns_packet(&too_many, source, &scope).is_none());
        too_many.clear();
        too_many.extend_from_slice(&response_header(0));
        write_u16(&mut too_many, 4, 600);
        assert!(parse_mdns_packet(&too_many, source, &scope).is_none());

        let mut self_loop = response_header(1);
        append_pointer(&mut self_loop, 12);
        assert!(parse_mdns_packet(&self_loop, source, &scope).is_none());

        let mut cycle = response_header(1);
        append_pointer(&mut cycle, 14);
        append_pointer(&mut cycle, 12);
        assert!(parse_mdns_packet(&cycle, source, &scope).is_none());

        let mut dangling = response_header(1);
        append_pointer(&mut dangling, 500);
        assert!(parse_mdns_packet(&dangling, source, &scope).is_none());

        let mut truncated_pointer = response_header(1);
        truncated_pointer.push(0xc0);
        assert!(parse_mdns_packet(&truncated_pointer, source, &scope).is_none());
    }

    #[test]
    fn ignores_out_of_scope_a_records() {
        let scope = test_scope();
        let source = Ipv4Addr::new(192, 168, 1, 50);
        let outside = Ipv4Addr::new(10, 0, 0, 9);
        let packet = mdns_fixture(outside);
        let Some(parsed) = parse_mdns_packet(&packet, source, &scope) else {
            panic!("fixture must parse");
        };
        assert!(parsed.hostnames.is_empty());
        assert_eq!(parsed.services, vec!["_http._tcp.local".to_string()]);
        let mut devices = Vec::new();
        merge_mdns_packet(&mut devices, parsed, source, &scope);
        assert_eq!(
            devices,
            vec![MdnsDevice {
                source,
                hostname: None,
                services: vec!["_http._tcp.local".to_string()],
            }]
        );

        let mixed = MdnsPacket {
            hostnames: vec![
                ("Outside.Local.".to_string(), outside),
                ("Camera.Local.".to_string(), Ipv4Addr::new(192, 168, 1, 42)),
            ],
            services: vec!["_http._tcp.local".to_string()],
            ..MdnsPacket::default()
        };
        let mut devices = Vec::new();
        merge_mdns_packet(&mut devices, mixed, source, &scope);
        assert_eq!(
            devices,
            vec![MdnsDevice {
                source: Ipv4Addr::new(192, 168, 1, 42),
                hostname: Some("camera.local".to_string()),
                services: vec!["_http._tcp.local".to_string()],
            }]
        );
    }

    #[test]
    fn build_query_contains_expected_ptr_questions() {
        let packet = build_query();
        assert!(packet.len() >= 12);
        assert_eq!(read_u16(&packet, 0), Some(0));
        assert_eq!(read_u16(&packet, 2), Some(0));
        assert_eq!(
            read_u16(&packet, 4),
            Some(u16::try_from(QUERY_NAMES.len()).unwrap_or(0))
        );
        assert_eq!(read_u16(&packet, 6), Some(0));
        assert_eq!(read_u16(&packet, 8), Some(0));
        assert_eq!(read_u16(&packet, 10), Some(0));
        let mut cursor = 12_usize;
        let mut names = Vec::new();
        for _ in 0..QUERY_NAMES.len() {
            let Some((name, next)) = read_name(&packet, cursor) else {
                panic!("query name must decode");
            };
            assert_eq!(read_u16(&packet, next), Some(DNS_TYPE_PTR));
            assert_eq!(read_u16(&packet, next + 2), Some(DNS_CLASS_IN));
            names.push(name);
            cursor = next + 4;
        }
        assert_eq!(cursor, packet.len());
        let expected: Vec<String> = QUERY_NAMES.iter().map(|name| (*name).to_string()).collect();
        assert_eq!(names, expected);
    }

    #[test]
    fn parses_service_enumeration_ptr_and_txt_owner() {
        let scope = test_scope();
        let source = Ipv4Addr::new(192, 168, 1, 30);
        let mut packet = response_header(2);
        append_name(&mut packet, SERVICES_META_QUERY);
        packet.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&120_u32.to_be_bytes());
        let mut target = Vec::new();
        append_name(&mut target, "_ipp._tcp.local");
        packet.extend_from_slice(&u16::try_from(target.len()).unwrap_or(0).to_be_bytes());
        packet.extend_from_slice(&target);

        append_name(&mut packet, "_ipp._tcp.local");
        packet.extend_from_slice(&DNS_TYPE_TXT.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&120_u32.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());

        let Some(parsed) = parse_mdns_packet(&packet, source, &scope) else {
            panic!("service enumeration packet must parse");
        };
        assert_eq!(parsed.services, vec!["_ipp._tcp.local".to_string()]);
        assert!(parsed.instance_names.is_empty());
        assert_eq!(parsed.txt_names, vec!["_ipp._tcp.local".to_string()]);
    }

    #[test]
    fn merge_caps_devices_and_services() {
        let scope = test_scope();
        let source = Ipv4Addr::new(192, 168, 1, 42);
        let services: Vec<String> = (0..20)
            .map(|index| format!("_service{index}._tcp.local"))
            .collect();
        let packet = MdnsPacket {
            services,
            ..MdnsPacket::default()
        };
        let mut devices = Vec::new();
        merge_mdns_packet(&mut devices, packet, source, &scope);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].services.len(), MAX_SERVICES);

        let wide_scope = AuditScope {
            interface: "eth0".to_string(),
            host_ip: Ipv4Addr::new(10, 0, 0, 50),
            network: Ipv4Addr::new(10, 0, 0, 0),
            prefix: 16,
            gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
        };
        let mut devices = Vec::new();
        for index in 1_u32..=300 {
            let device_source = Ipv4Addr::from(0x0a00_0000 + index);
            let packet = MdnsPacket {
                services: vec!["_http._tcp.local".to_string()],
                ..MdnsPacket::default()
            };
            merge_mdns_packet(&mut devices, packet, device_source, &wide_scope);
        }
        assert_eq!(devices.len(), MAX_DEVICES);
    }
}

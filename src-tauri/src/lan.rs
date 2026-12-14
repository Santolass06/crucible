use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::Duration;

use roxmltree::Node;
use serde::Serialize;

use crate::error::AppError;

const MAX_SUBNET_CHARS: usize = 64;
const MAX_XML_BYTES: usize = 4 * 1024 * 1024;
const MAX_HOSTS: usize = 4096;
const MAX_ARP_LINES: usize = 4096;
const MAX_MAC_CHARS: usize = 32;
const MAX_HOSTNAME_CHARS: usize = 253;
const MAX_VENDOR_CHARS: usize = 128;
const NMAP_PATIENCE: Duration = Duration::from_secs(60);
const NMAP_OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
const ARP_TABLE_PATH: &str = "/proc/net/arp";
const ARP_FLAG_COMPLETE: u32 = 0x2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanHost {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanReport {
    pub subnet: String,
    pub hosts: Vec<LanHost>,
    pub notes: Vec<String>,
}

pub fn validate_subnet(input: &str) -> Result<(Ipv4Addr, u8), AppError> {
    if input.is_empty() || input.len() > MAX_SUBNET_CHARS {
        return Err(AppError::invalid(
            "subnet must be an IPv4 CIDR such as 192.168.1.0/24",
        ));
    }
    let (address, prefix) = input
        .split_once('/')
        .ok_or_else(|| AppError::invalid("subnet must be an IPv4 CIDR such as 192.168.1.0/24"))?;
    if address.is_empty()
        || prefix.is_empty()
        || prefix.contains('/')
        || !prefix.bytes().all(|byte| byte.is_ascii_digit())
        || (prefix.len() > 1 && prefix.starts_with('0'))
    {
        return Err(AppError::invalid(
            "subnet must be one IPv4 CIDR without spaces, names or lists",
        ));
    }
    let address: Ipv4Addr = address
        .parse()
        .map_err(|_| AppError::invalid("subnet address must be a plain IPv4 address"))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| AppError::invalid("subnet prefix must be between 24 and 32"))?;
    if !(24..=32).contains(&prefix) {
        return Err(AppError::invalid("subnet prefix must be between 24 and 32"));
    }
    let network = network_address(address, prefix);
    if network.is_loopback() {
        if network != Ipv4Addr::LOCALHOST || prefix != 32 {
            return Err(AppError::invalid(
                "only the single loopback address 127.0.0.1/32 is allowed",
            ));
        }
        return Ok((network, prefix));
    }
    if !is_rfc1918(network) {
        return Err(AppError::invalid(
            "subnet must be a private RFC1918 range (/24 or narrower)",
        ));
    }
    Ok((network, prefix))
}

fn is_rfc1918(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

fn network_address(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let shift = 32_u32.saturating_sub(u32::from(prefix));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    Ipv4Addr::from(u32::from(address) & mask)
}

fn within_subnet(ip: Ipv4Addr, subnet: Ipv4Addr, prefix: u8) -> bool {
    if prefix > 32 {
        return false;
    }
    let shift = 32_u32.saturating_sub(u32::from(prefix));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    (u32::from(ip) & mask) == (u32::from(subnet) & mask)
}

pub fn parse_nmap_xml(xml: &str) -> Result<Vec<LanHost>, AppError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(AppError::invalid(format!(
            "Nmap XML must be at most {MAX_XML_BYTES} bytes"
        )));
    }
    if xml.contains("<!ENTITY") || (xml.contains("<!DOCTYPE") && xml.contains('[')) {
        return Err(AppError::invalid(
            "Nmap XML with entity declarations is not accepted",
        ));
    }
    let document = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            nodes_limit: 100_000,
            ..roxmltree::ParsingOptions::default()
        },
    )
    .map_err(|error| AppError::invalid(format!("invalid Nmap XML: {error}")))?;
    let mut hosts = Vec::new();
    let mut index_by_ip: HashMap<Ipv4Addr, usize> = HashMap::new();

    for node in document
        .descendants()
        .filter(|node| node.has_tag_name("host"))
    {
        if hosts.len() >= MAX_HOSTS {
            break;
        }
        if !host_is_up(node) {
            continue;
        }
        let Some((ip, mac, vendor)) = host_address(node) else {
            continue;
        };
        let hostname = host_hostname(node);
        if let Some(index) = index_by_ip.get(&ip).copied() {
            if let Some(existing) = hosts.get_mut(index) {
                absorb(
                    existing,
                    LanHost {
                        ip: ip.to_string(),
                        mac,
                        hostname,
                        vendor,
                        sources: vec!["nmap".to_string()],
                    },
                );
            }
            continue;
        }
        index_by_ip.insert(ip, hosts.len());
        hosts.push(LanHost {
            ip: ip.to_string(),
            mac,
            hostname,
            vendor,
            sources: vec!["nmap".to_string()],
        });
    }

    Ok(hosts)
}

fn host_is_up(node: Node<'_, '_>) -> bool {
    node.children()
        .filter(|child| child.has_tag_name("status"))
        .any(|status| status.attribute("state") == Some("up"))
}

fn host_address(node: Node<'_, '_>) -> Option<(Ipv4Addr, Option<String>, Option<String>)> {
    let mut ip = None;
    let mut mac = None;
    let mut vendor = None;
    for address in node
        .children()
        .filter(|child| child.has_tag_name("address"))
    {
        match address.attribute("addrtype") {
            Some("ipv4") if ip.is_none() => {
                ip = address.attribute("addr").and_then(parse_ipv4);
            }
            Some("mac") if mac.is_none() => {
                if let Some(normalized) = address.attribute("addr").and_then(normalize_mac) {
                    mac = Some(normalized);
                    vendor = address
                        .attribute("vendor")
                        .and_then(|value| sanitize_text(value, MAX_VENDOR_CHARS));
                }
            }
            _ => {}
        }
    }
    let ip = ip?;
    Some((ip, mac, vendor))
}

fn parse_ipv4(value: &str) -> Option<Ipv4Addr> {
    value.trim().parse().ok()
}

fn host_hostname(node: Node<'_, '_>) -> Option<String> {
    node.descendants()
        .filter(|child| child.has_tag_name("hostname"))
        .find_map(|hostname| hostname.attribute("name").and_then(sanitize_hostname))
}

fn sanitize_hostname(value: &str) -> Option<String> {
    let hostname = sanitize_text(value, MAX_HOSTNAME_CHARS)?;
    hostname
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_'))
        .then_some(hostname)
}

fn sanitize_text(value: &str, limit: usize) -> Option<String> {
    let cleaned: String = value
        .chars()
        .filter(|character| !character.is_control())
        .take(limit)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(crate) fn normalize_mac(value: &str) -> Option<String> {
    let value = value.trim();
    if value.len() > MAX_MAC_CHARS || value.len() != 17 {
        return None;
    }
    let mut bytes = [b'0'; 17];
    for (index, byte) in value.bytes().enumerate() {
        if index % 3 == 2 {
            if byte != b':' {
                return None;
            }
            bytes[index] = b':';
        } else {
            let lower = byte.to_ascii_lowercase();
            if !lower.is_ascii_hexdigit() {
                return None;
            }
            bytes[index] = lower;
        }
    }
    let mac = std::str::from_utf8(&bytes).ok()?.to_string();
    if mac.split(':').all(|part| part == "00") {
        None
    } else {
        Some(mac)
    }
}

pub fn parse_arp(table: &str, subnet: Ipv4Addr, prefix: u8) -> Vec<LanHost> {
    if prefix > 32 {
        return Vec::new();
    }
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();
    for line in table.lines().take(MAX_ARP_LINES) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [ip, _, flags, mac, ..] = fields.as_slice() else {
            continue;
        };
        let Ok(ip) = ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let Some(flags) = parse_arp_flags(flags) else {
            continue;
        };
        if flags & ARP_FLAG_COMPLETE == 0 {
            continue;
        }
        if !within_subnet(ip, subnet, prefix) {
            continue;
        }
        let Some(mac) = normalize_mac(mac) else {
            continue;
        };
        if seen.insert(ip) {
            hosts.push(LanHost {
                ip: ip.to_string(),
                mac: Some(mac),
                hostname: None,
                vendor: None,
                sources: vec!["arp".to_string()],
            });
        }
    }
    hosts
}

fn parse_arp_flags(value: &str) -> Option<u32> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u32::from_str_radix(value, 16).ok()
}

pub fn merge_hosts(nmap: Vec<LanHost>, arp: Vec<LanHost>) -> Vec<LanHost> {
    let mut merged: BTreeMap<u32, LanHost> = BTreeMap::new();
    for host in nmap.into_iter().chain(arp) {
        let Ok(ip) = host.ip.parse::<Ipv4Addr>() else {
            continue;
        };
        match merged.entry(u32::from(ip)) {
            Entry::Occupied(mut entry) => absorb(entry.get_mut(), host),
            Entry::Vacant(entry) => {
                let mut host = host;
                host.ip = ip.to_string();
                entry.insert(host);
            }
        }
    }
    merged.into_values().collect()
}

fn absorb(existing: &mut LanHost, other: LanHost) {
    if existing.mac.is_none() {
        existing.mac = other.mac;
    }
    if existing.hostname.is_none() {
        existing.hostname = other.hostname;
    }
    if existing.vendor.is_none() {
        existing.vendor = other.vendor;
    }
    for source in other.sources {
        if !existing.sources.contains(&source) {
            existing.sources.push(source);
        }
    }
}

pub fn filter_hosts(hosts: Vec<LanHost>, network: Ipv4Addr, prefix: u8) -> Vec<LanHost> {
    hosts
        .into_iter()
        .filter(|host| {
            host.ip
                .parse::<Ipv4Addr>()
                .map(|ip| within_subnet(ip, network, prefix))
                .unwrap_or(false)
        })
        .collect()
}

pub async fn discover(subnet: &str) -> Result<LanReport, AppError> {
    let (network, prefix) = validate_subnet(subnet)?;
    let target = format!("{network}/{prefix}");
    let mut notes = Vec::new();
    let mut nmap_hosts = Vec::new();

    match crate::tools::resolve_binary("nmap") {
        Ok(binary) => {
            let args = ["-sn", "-n", "-oX", "-", target.as_str()];
            match crate::command::capture_argv(&binary, &args, NMAP_PATIENCE, NMAP_OUTPUT_LIMIT)
                .await
            {
                Ok(captured) => {
                    let xml = String::from_utf8_lossy(&captured.stdout);
                    match parse_nmap_xml(&xml) {
                        Ok(hosts) => {
                            let before = hosts.len();
                            nmap_hosts = filter_hosts(hosts, network, prefix);
                            if nmap_hosts.is_empty() {
                                notes.push(format!("nmap found no hosts on {target}"));
                            }
                            if nmap_hosts.len() < before {
                                notes.push(
                                    "Nmap returned hosts outside the authorized subnet; they were ignored."
                                        .to_string(),
                                );
                            }
                        }
                        Err(error) => notes.push(format!(
                            "nmap output could not be parsed: {}",
                            error.message
                        )),
                    }
                }
                Err(error) => notes.push(format!("nmap discovery failed: {}", error.message)),
            }
        }
        Err(_) => notes
            .push("nmap is not installed or not trusted; only the ARP table was used".to_string()),
    }

    let arp_hosts = match std::fs::read_to_string(ARP_TABLE_PATH) {
        Ok(table) => parse_arp(&table, network, prefix),
        Err(error) => {
            notes.push(format!("the ARP table could not be read: {error}"));
            Vec::new()
        }
    };

    let hosts = merge_hosts(nmap_hosts, arp_hosts);
    if hosts.is_empty() && notes.is_empty() {
        notes.push(format!("no hosts were discovered on {target}"));
    }
    Ok(LanReport {
        subnet: target,
        hosts,
        notes,
    })
}

#[tauri::command]
pub async fn lan_discover(subnet: String) -> Result<LanReport, AppError> {
    discover(&subnet).await
}

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use crate::error::AppError;

const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const IP_PATIENCE: Duration = Duration::from_secs(2);
const VIRTUAL_INTERFACE_PREFIXES: &[&str] = &[
    "br-",
    "cni",
    "docker",
    "dummy",
    "flannel",
    "kube",
    "podman",
    "tap",
    "tailscale",
    "tun",
    "veth",
    "virbr",
    "wg",
    "zt",
    "vxlan",
    "ip6tnl",
    "sit",
    "gre",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeCandidate {
    pub interface: String,
    pub address: String,
    pub subnet: String,
    pub gateway: Option<String>,
    pub is_default: bool,
    pub valid: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeView {
    pub candidates: Vec<ScopeCandidate>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditScope {
    pub interface: String,
    pub host_ip: Ipv4Addr,
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
}

impl AuditScope {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        if !within_subnet(address, self.network, self.prefix) {
            return false;
        }
        if self.prefix <= 30
            && (address == self.network || address == broadcast_address(self.network, self.prefix))
        {
            return false;
        }
        true
    }

    pub fn target(&self, address: Ipv4Addr) -> Result<String, AppError> {
        if !self.contains(address) {
            return Err(AppError::invalid(
                "target is outside the audit subnet or is not a usable host",
            ));
        }
        Ok(address.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressAssignment {
    pub interface: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub interface: String,
    pub gateway: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    pub interface: String,
    pub operstate: String,
    pub carrier: Option<bool>,
    pub gateway: Option<Ipv4Addr>,
}

pub fn parse_ip_addresses(output: &str) -> Vec<AddressAssignment> {
    let mut assignments = Vec::new();
    for line in output.lines().take(512) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(interface) = fields.get(1).map(|value| value.trim_end_matches(':')) else {
            continue;
        };
        if interface.is_empty() {
            continue;
        }
        let Some(position) = fields.iter().position(|field| *field == "inet") else {
            continue;
        };
        let Some(value) = fields.get(position + 1) else {
            continue;
        };
        let Some((address, prefix)) = value.split_once('/') else {
            continue;
        };
        let (Ok(address), Ok(prefix)) = (address.parse::<Ipv4Addr>(), prefix.parse::<u8>()) else {
            continue;
        };
        if prefix > 32 {
            continue;
        }
        assignments.push(AddressAssignment {
            interface: interface.to_string(),
            address,
            prefix,
        });
    }
    assignments
}

pub fn parse_ip_routes(output: &str) -> Vec<DefaultRoute> {
    let mut routes = Vec::new();
    for line in output.lines().take(512) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() != Some(&"default") {
            continue;
        }
        let Some(gateway) = fields
            .iter()
            .position(|field| *field == "via")
            .and_then(|position| fields.get(position + 1))
            .and_then(|value| value.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        let Some(interface) = fields
            .iter()
            .position(|field| *field == "dev")
            .and_then(|position| fields.get(position + 1))
        else {
            continue;
        };
        if interface.is_empty() {
            continue;
        }
        routes.push(DefaultRoute {
            interface: (*interface).to_string(),
            gateway,
        });
    }
    routes
}

pub fn parse_proc_routes(table: &str) -> Vec<DefaultRoute> {
    let mut routes = Vec::new();
    for line in table.lines().skip(1).take(512) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [interface, destination, gateway, flags, ..] = fields.as_slice() else {
            continue;
        };
        if *destination != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags, 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        let Ok(gateway) = u32::from_str_radix(gateway, 16) else {
            continue;
        };
        routes.push(DefaultRoute {
            interface: (*interface).to_string(),
            gateway: Ipv4Addr::from(gateway.to_le_bytes()),
        });
    }
    routes
}

fn is_rfc1918(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

fn is_cgnat(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn network_address(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let shift = 32_u32.saturating_sub(u32::from(prefix));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    Ipv4Addr::from(u32::from(address) & mask)
}

fn broadcast_address(network: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    if prefix == 32 {
        return network;
    }
    if prefix == 31 {
        return Ipv4Addr::from(u32::from(network) | 1);
    }
    let host_bits = 32_u32.saturating_sub(u32::from(prefix));
    let host_mask = (1_u32 << host_bits).saturating_sub(1);
    Ipv4Addr::from(u32::from(network) | host_mask)
}

pub fn within_subnet(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    if prefix > 32 {
        return false;
    }
    let shift = 32_u32.saturating_sub(u32::from(prefix));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    (u32::from(address) & mask) == (u32::from(network) & mask)
}

pub fn usable_host(network: Ipv4Addr, address: Ipv4Addr, prefix: u8) -> bool {
    if prefix > 32 || !within_subnet(address, network, prefix) {
        return false;
    }
    if prefix <= 30 {
        return address != network && address != broadcast_address(network, prefix);
    }
    true
}

pub fn scope_policy_allows(network: Ipv4Addr, prefix: u8, gateway: Option<Ipv4Addr>) -> bool {
    if !(24..=32).contains(&prefix) || !is_rfc1918(network) {
        return false;
    }
    match gateway {
        Some(gateway) => usable_host(network, gateway, prefix),
        None => true,
    }
}

fn merge_candidate(candidates: &mut Vec<ScopeCandidate>, candidate: ScopeCandidate) {
    if let Some(existing) = candidates
        .iter_mut()
        .find(|existing| existing.subnet == candidate.subnet)
    {
        let replaces_invalid = candidate.valid && !existing.valid;
        let replaces_non_default = candidate.valid && candidate.is_default && !existing.is_default;
        if replaces_invalid || replaces_non_default {
            *existing = candidate;
        }
        return;
    }
    candidates.push(candidate);
}

fn interface_is_virtual(name: &str) -> bool {
    VIRTUAL_INTERFACE_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn read_sys(interface: &str, attribute: &str) -> Option<String> {
    std::fs::read_to_string(Path::new("/sys/class/net").join(interface).join(attribute))
        .ok()
        .map(|value| value.trim().to_string())
}

fn interface_reason(interface: &str) -> Option<String> {
    if interface == "lo" || interface.starts_with("lo:") {
        return Some("loopback is not a home network".to_string());
    }
    if interface_is_virtual(interface) {
        return Some("tunnels and virtual interfaces are not audited".to_string());
    }
    if let Some(kind) = read_sys(interface, "type")
        && kind == "772"
    {
        return Some("loopback is not a home network".to_string());
    }
    let operstate = read_sys(interface, "operstate").unwrap_or_default();
    if operstate == "down" || operstate == "notpresent" || operstate == "lowerlayerdown" {
        return Some(format!("interface is {operstate}"));
    }
    if let Some(carrier) = read_sys(interface, "carrier")
        && carrier == "0"
    {
        return Some("interface has no carrier".to_string());
    }
    None
}

fn candidate_from(assignment: &AddressAssignment, routes: &[DefaultRoute]) -> ScopeCandidate {
    let network = network_address(assignment.address, assignment.prefix);
    let subnet = format!("{network}/{}", assignment.prefix);
    let route = routes
        .iter()
        .find(|route| route.interface == assignment.interface);
    let is_default = route.is_some();
    let gateway = route.map(|route| route.gateway);
    let mut reason = interface_reason(&assignment.interface);
    if reason.is_none() && assignment.prefix < 24 {
        reason = Some("subnet is wider than /24; narrow the audit".to_string());
    }
    if reason.is_none() && assignment.address.is_loopback() {
        reason = Some("loopback is not a home network".to_string());
    }
    if reason.is_none() && !is_rfc1918(network) {
        if is_cgnat(network) {
            reason = Some("CGNAT ranges are not audited".to_string());
        } else if network.is_link_local() {
            reason = Some("link-local ranges are not audited".to_string());
        } else if network.is_multicast() || network.is_broadcast() {
            reason = Some("multicast and broadcast ranges are not audited".to_string());
        } else {
            reason = Some("subnet is not RFC1918 private space".to_string());
        }
    }
    if reason.is_none()
        && let Some(gateway) = gateway
        && !within_subnet(gateway, network, assignment.prefix)
    {
        reason = Some("default gateway is outside the subnet".to_string());
    }
    if reason.is_none()
        && let Some(gateway) = gateway
        && !usable_host(network, gateway, assignment.prefix)
    {
        reason = Some("default gateway is not a usable host".to_string());
    }
    ScopeCandidate {
        interface: assignment.interface.clone(),
        address: assignment.address.to_string(),
        subnet,
        gateway: gateway.map(|gateway| gateway.to_string()),
        is_default,
        valid: reason.is_none(),
        reason,
    }
}

pub async fn probe() -> Result<ScopeView, AppError> {
    let mut notes = Vec::new();
    let ip = match crate::tools::locate_binary("ip") {
        Some(path) => path,
        None => {
            notes.push(
                "ip is not installed or not trusted; interface discovery is unavailable"
                    .to_string(),
            );
            return Ok(ScopeView {
                candidates: Vec::new(),
                notes,
            });
        }
    };
    let addresses = match crate::command::capture_argv(
        &ip,
        &["-4", "-o", "addr", "show"],
        IP_PATIENCE,
        MAX_OUTPUT_BYTES,
    )
    .await
    {
        Ok(captured) => parse_ip_addresses(&String::from_utf8_lossy(&captured.stdout)),
        Err(error) => {
            notes.push(format!("ip address discovery failed: {}", error.message));
            Vec::new()
        }
    };
    let routes = match crate::command::capture_argv(
        &ip,
        &["-4", "route", "show", "default"],
        IP_PATIENCE,
        MAX_OUTPUT_BYTES,
    )
    .await
    {
        Ok(captured) => parse_ip_routes(&String::from_utf8_lossy(&captured.stdout)),
        Err(error) => {
            notes.push(format!("default route discovery failed: {}", error.message));
            Vec::new()
        }
    };
    let mut candidates: Vec<ScopeCandidate> = Vec::new();
    for assignment in &addresses {
        let candidate = candidate_from(assignment, &routes);
        merge_candidate(&mut candidates, candidate);
    }
    candidates.sort_by(|left, right| {
        right
            .valid
            .cmp(&left.valid)
            .then_with(|| right.is_default.cmp(&left.is_default))
            .then_with(|| left.interface.cmp(&right.interface))
            .then_with(|| left.subnet.cmp(&right.subnet))
    });
    if candidates.is_empty() && notes.is_empty() {
        notes.push("no IPv4 interface was found".to_string());
    }
    if candidates.iter().all(|candidate| !candidate.valid) && notes.is_empty() {
        notes.push("no RFC1918 /24-or-narrower interface is ready for an audit".to_string());
    }
    Ok(ScopeView { candidates, notes })
}

pub async fn resolve(subnet: &str) -> Result<AuditScope, AppError> {
    let (network, prefix) = crate::lan::validate_subnet(subnet)?;
    let view = probe().await?;
    let expected = format!("{network}/{prefix}");
    let matching: Vec<&ScopeCandidate> = view
        .candidates
        .iter()
        .filter(|candidate| candidate.subnet == expected)
        .collect();
    let Some(candidate) = matching
        .iter()
        .find(|candidate| candidate.valid)
        .copied()
        .or_else(|| matching.first().copied())
    else {
        return Err(AppError::invalid(format!(
            "subnet {expected} is not configured on an up RFC1918 interface"
        )));
    };
    if !candidate.valid {
        return Err(AppError::invalid(format!(
            "subnet {expected} is not auditable: {}",
            candidate
                .reason
                .clone()
                .unwrap_or_else(|| "unknown scope error".to_string())
        )));
    }
    let host_ip: Ipv4Addr = candidate
        .address
        .parse()
        .map_err(|_| AppError::invalid("scope address is invalid"))?;
    let gateway = match &candidate.gateway {
        Some(gateway) => Some(
            gateway
                .parse()
                .map_err(|_| AppError::invalid("scope gateway is invalid"))?,
        ),
        None => None,
    };
    Ok(AuditScope {
        interface: candidate.interface.clone(),
        host_ip,
        network,
        prefix,
        gateway,
    })
}

pub fn read_link_state(interface: &str, gateway: Option<Ipv4Addr>) -> LinkState {
    let operstate = read_sys(interface, "operstate").unwrap_or_else(|| "unknown".to_string());
    let carrier = read_sys(interface, "carrier").and_then(|value| match value.as_str() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    });
    let observed_gateway = match std::fs::read_to_string("/proc/net/route") {
        Ok(proc_routes) => parse_proc_routes(&proc_routes)
            .into_iter()
            .find(|route| route.interface == interface)
            .map(|route| route.gateway),
        Err(_) => gateway,
    };
    LinkState {
        interface: interface.to_string(),
        operstate,
        carrier,
        gateway: observed_gateway,
    }
}

pub fn link_changed(before: &LinkState, after: &LinkState) -> bool {
    before.interface != after.interface
        || before.operstate != after.operstate
        || before.carrier != after.carrier
        || before.gateway != after.gateway
        || after.operstate == "down"
        || after.carrier == Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment(interface: &str, address: &str, prefix: u8) -> AddressAssignment {
        AddressAssignment {
            interface: interface.to_string(),
            address: address.parse().expect("address"),
            prefix,
        }
    }

    #[test]
    fn parses_ip_address_output() {
        let output = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: wlo1    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic wlo1\\       valid_lft 86391sec preferred_lft 86391sec
3: wlx1    inet 10.42.0.10/24 brd 10.42.0.255 scope global wlx1
";
        let assignments = parse_ip_addresses(output);
        assert_eq!(assignments.len(), 3);
        assert_eq!(assignments[1].interface, "wlo1");
        assert_eq!(assignments[1].address, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(assignments[1].prefix, 24);
    }

    #[test]
    fn parses_default_routes_and_proc_table() {
        let output = "default via 192.168.1.1 dev wlo1 proto dhcp src 192.168.1.50 metric 600\ndefault via 10.8.0.1 dev tun0\n";
        let routes = parse_ip_routes(output);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].interface, "wlo1");
        assert_eq!(routes[0].gateway, Ipv4Addr::new(192, 168, 1, 1));

        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\nwlo1\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        let routes = parse_proc_routes(table);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway, Ipv4Addr::new(192, 168, 1, 1));
    }

    #[test]
    fn only_private_narrow_non_loopback_interfaces_are_valid() {
        let route = DefaultRoute {
            interface: "test0".to_string(),
            gateway: Ipv4Addr::new(192, 168, 1, 1),
        };
        let private = candidate_from(
            &assignment("test0", "192.168.1.50", 24),
            std::slice::from_ref(&route),
        );
        assert!(private.valid, "{:?}", private.reason);

        let public = candidate_from(
            &assignment("test0", "203.0.113.10", 24),
            &[DefaultRoute {
                interface: "test0".to_string(),
                gateway: Ipv4Addr::new(203, 0, 113, 1),
            }],
        );
        assert!(!public.valid);

        let cgnat = candidate_from(
            &assignment("test0", "100.64.0.10", 24),
            &[DefaultRoute {
                interface: "test0".to_string(),
                gateway: Ipv4Addr::new(100, 64, 0, 1),
            }],
        );
        assert!(!cgnat.valid);

        let wide = candidate_from(
            &assignment("test0", "10.0.0.10", 16),
            std::slice::from_ref(&route),
        );
        assert!(!wide.valid);

        let loopback = candidate_from(&assignment("lo", "127.0.0.1", 8), &[]);
        assert!(!loopback.valid);
    }

    #[test]
    fn a_gateway_outside_the_subnet_invalidates_the_candidate() {
        let candidate = candidate_from(
            &assignment("test0", "192.168.1.50", 24),
            &[DefaultRoute {
                interface: "test0".to_string(),
                gateway: Ipv4Addr::new(192, 168, 2, 1),
            }],
        );
        assert!(!candidate.valid);
        assert!(candidate.reason.unwrap_or_default().contains("outside"));
    }

    #[test]
    fn contains_excludes_network_and_broadcast_for_normal_prefixes() {
        let scope = AuditScope {
            interface: "wlo1".to_string(),
            host_ip: Ipv4Addr::new(192, 168, 1, 50),
            network: Ipv4Addr::new(192, 168, 1, 0),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        };
        assert!(scope.contains(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(scope.contains(Ipv4Addr::new(192, 168, 1, 254)));
        assert!(!scope.contains(Ipv4Addr::new(192, 168, 1, 0)));
        assert!(!scope.contains(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!scope.contains(Ipv4Addr::new(192, 168, 2, 1)));
        assert!(scope.target(Ipv4Addr::new(192, 168, 1, 42)).is_ok());
        assert!(scope.target(Ipv4Addr::new(192, 168, 2, 42)).is_err());
    }

    #[test]
    fn duplicate_subnet_candidates_prefer_valid_and_default_interfaces() {
        let mut candidates = Vec::new();
        let mut lan1 = candidate_from(&assignment("lan1", "10.60.0.2", 24), &[]);
        lan1.valid = false;
        lan1.reason = Some("not default".to_string());
        merge_candidate(&mut candidates, lan1);
        let route = DefaultRoute {
            interface: "lan0".to_string(),
            gateway: Ipv4Addr::new(10, 60, 0, 254),
        };
        let lan0 = candidate_from(&assignment("lan0", "10.60.0.1", 24), &[route]);
        merge_candidate(&mut candidates, lan0);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].interface, "lan0");
        assert!(candidates[0].is_default);
        assert!(candidates[0].valid);
        let alias = candidate_from(&assignment("lan1", "10.60.0.3", 24), &[]);
        merge_candidate(&mut candidates, alias);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].interface, "lan0");
    }

    #[test]
    fn link_changes_detected() {
        let before = LinkState {
            interface: "wlo1".to_string(),
            operstate: "up".to_string(),
            carrier: Some(true),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        };
        assert!(!link_changed(&before, &before.clone()));
        let mut after = before.clone();
        after.carrier = Some(false);
        assert!(link_changed(&before, &after));
        let mut after = before.clone();
        after.gateway = Some(Ipv4Addr::new(192, 168, 1, 254));
        assert!(link_changed(&before, &after));
    }
}

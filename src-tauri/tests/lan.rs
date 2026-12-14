use std::net::Ipv4Addr;

use crucible_lib::lan::{
    LanHost, LanReport, discover, filter_hosts, merge_hosts, parse_arp, parse_nmap_xml,
    validate_subnet,
};

fn host(
    ip: &str,
    mac: Option<&str>,
    hostname: Option<&str>,
    vendor: Option<&str>,
    sources: &[&str],
) -> LanHost {
    LanHost {
        ip: ip.to_string(),
        mac: mac.map(str::to_string),
        hostname: hostname.map(str::to_string),
        vendor: vendor.map(str::to_string),
        sources: sources.iter().map(|source| (*source).to_string()).collect(),
    }
}

const NMAP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.99 scan initiated by a fixture -->
<nmaprun scanner="nmap" args="nmap -sn -n -oX - 192.168.1.0/24">
  <host starttime="1" endtime="2">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme Networks"/>
    <hostnames>
      <hostname name="printer.local" type="PTR"/>
    </hostnames>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="192.168.1.11" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.1.12" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <address addr="aa:bb:cc:dd:ee:01" addrtype="mac" vendor="Duplicate Vendor"/>
  </host>
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="fe80::1" addrtype="ipv6"/>
  </host>
  <host>
    <status state="up" reason="echo-reply"/>
  </host>
</nmaprun>
"#;

const ARP_TABLE: &str =
    "IP address       HW type     Flags       HW address            Mask     Device
192.168.1.10     0x1         0x2         AA:BB:CC:DD:EE:FF     *        eth0
192.168.1.11     0x1         0x0         11:22:33:44:55:66     *        eth0
192.168.1.12     0x1         0x2         00:00:00:00:00:00     *        eth0
192.168.1.13     0x1         0x2         not-a-mac             *        eth0
10.0.0.5         0x1         0x2         22:33:44:55:66:77     *        eth0
192.168.1.10     0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.255    0x1         0x2         33:44:55:66:77:88     *        eth0
";

#[test]
fn subnet_accepts_private_cidrs_and_normalizes_the_network() {
    for (input, octets, prefix) in [
        ("192.168.1.0/24", [192, 168, 1, 0], 24),
        ("192.168.1.77/24", [192, 168, 1, 0], 24),
        ("192.168.255.0/24", [192, 168, 255, 0], 24),
        ("10.0.0.0/24", [10, 0, 0, 0], 24),
        ("10.255.255.0/24", [10, 255, 255, 0], 24),
        ("10.1.2.3/28", [10, 1, 2, 0], 28),
        ("10.1.2.3/32", [10, 1, 2, 3], 32),
        ("172.16.0.0/24", [172, 16, 0, 0], 24),
        ("172.31.255.0/24", [172, 31, 255, 0], 24),
        ("127.0.0.1/32", [127, 0, 0, 1], 32),
    ] {
        let (network, accepted_prefix) = validate_subnet(input).expect(input);
        assert_eq!(network, Ipv4Addr::from(octets), "network for {input}");
        assert_eq!(accepted_prefix, prefix, "prefix for {input}");
    }
}

#[test]
fn subnet_rejects_public_hostnames_lists_and_wide_ranges() {
    for input in [
        "",
        "8.8.8.0/24",
        "1.1.1.0/24",
        "100.64.0.0/24",
        "169.254.1.0/24",
        "224.0.0.0/24",
        "239.255.255.0/24",
        "0.0.0.0/24",
        "192.168.0.0/16",
        "192.168.0.0/23",
        "10.0.0.0/8",
        "10.0.0.0/16",
        "172.16.0.0/12",
        "172.16.0.0/23",
        "172.15.255.0/24",
        "172.32.0.0/24",
        "192.169.1.0/24",
        "127.0.0.2/32",
        "127.0.0.0/24",
        "127.0.0.1/24",
        "192.168.1.0",
        "192.168.1.0/",
        "/24",
        "192.168.1.0/33",
        "192.168.1.0/024",
        "192.168.1.0/-1",
        "192.168.1.0/x",
        "192.168.1.0/+24",
        "192.168.1.0/24/32",
        "example.com/24",
        "192.168.1.1,192.168.1.2/24",
        "192.168.1.1 192.168.1.2/24",
        " 192.168.1.0/24",
        "192.168.1.0/24 ",
        "2001:db8::/32",
        "::1/128",
        "192.168.01.0/24",
    ] {
        assert!(
            validate_subnet(input).is_err(),
            "accepted invalid subnet {input:?}"
        );
    }
}

#[test]
fn nmap_xml_keeps_up_hosts_with_mac_vendor_and_hostname() {
    let hosts = parse_nmap_xml(NMAP_XML).expect("parse nmap xml");

    assert_eq!(
        hosts.len(),
        2,
        "down, duplicate and ipv6-only hosts are skipped"
    );
    assert_eq!(hosts[0].ip, "192.168.1.10");
    assert_eq!(hosts[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(hosts[0].vendor.as_deref(), Some("Acme Networks"));
    assert_eq!(hosts[0].hostname.as_deref(), Some("printer.local"));
    assert_eq!(hosts[0].sources, vec!["nmap".to_string()]);

    assert_eq!(hosts[1].ip, "192.168.1.12");
    assert!(hosts[1].mac.is_none());
    assert!(hosts[1].vendor.is_none());
    assert!(hosts[1].hostname.is_none());
    assert_eq!(hosts[1].sources, vec!["nmap".to_string()]);
}

#[test]
fn nmap_xml_rejects_malformed_documents() {
    for xml in [
        "",
        "not xml",
        "<nmaprun><host>",
        "<nmaprun></nmaprun><extra/>",
        "<nmaprun><host><status state=\"up\"/></nmaprun>",
    ] {
        assert!(
            parse_nmap_xml(xml).is_err(),
            "accepted malformed XML {xml:?}"
        );
    }
}

#[test]
fn nmap_xml_caps_size_host_count_and_field_lengths() {
    let oversized = " ".repeat(4 * 1024 * 1024 + 1);
    assert!(parse_nmap_xml(&oversized).is_err());

    let mut many = String::from("<nmaprun>");
    for index in 0..4100_u32 {
        many.push_str(&format!(
            "<host><status state=\"up\"/><address addr=\"10.0.{}.{}\" addrtype=\"ipv4\"/></host>",
            index / 256,
            index % 256
        ));
    }
    many.push_str("</nmaprun>");
    let capped = parse_nmap_xml(&many).expect("parse capped xml");
    assert_eq!(capped.len(), 4096);

    let hostname = "a".repeat(300);
    let vendor = "v".repeat(300);
    let xml = format!(
        "<nmaprun><host><status state=\"up\"/><address addr=\"192.168.1.50\" addrtype=\"ipv4\"/><address addr=\"AA:BB:CC:DD:EE:FF\" addrtype=\"mac\" vendor=\"{vendor}\"/><hostnames><hostname name=\"{hostname}\"/></hostnames></host></nmaprun>"
    );
    let hosts = parse_nmap_xml(&xml).expect("parse long fields");
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].hostname.as_deref().map(str::len), Some(253));
    assert_eq!(hosts[0].vendor.as_deref().map(str::len), Some(128));
}

#[test]
fn arp_keeps_only_complete_on_link_entries() {
    let subnet = Ipv4Addr::new(192, 168, 1, 0);
    let hosts = parse_arp(ARP_TABLE, subnet, 24);

    assert_eq!(
        hosts.len(),
        2,
        "off-link, incomplete and invalid entries drop"
    );
    assert_eq!(hosts[0].ip, "192.168.1.10");
    assert_eq!(hosts[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert!(hosts[0].hostname.is_none());
    assert!(hosts[0].vendor.is_none());
    assert_eq!(hosts[0].sources, vec!["arp".to_string()]);
    assert_eq!(hosts[1].ip, "192.168.1.255");

    let single = parse_arp(ARP_TABLE, Ipv4Addr::new(192, 168, 1, 255), 32);
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].ip, "192.168.1.255");
}

#[test]
fn merge_dedupes_by_ip_unions_sources_and_sorts_numerically() {
    let nmap = vec![
        host("192.168.1.20", None, Some("nas.local"), None, &["nmap"]),
        host(
            "192.168.1.3",
            Some("aa:bb:cc:dd:ee:03"),
            None,
            None,
            &["nmap"],
        ),
        host("192.168.1.20", None, None, None, &["nmap"]),
        host("not-an-ip", None, None, None, &["nmap"]),
    ];
    let arp = vec![
        host(
            "192.168.1.20",
            Some("aa:bb:cc:dd:ee:20"),
            None,
            Some("Synology"),
            &["arp"],
        ),
        host(
            "192.168.1.2",
            Some("aa:bb:cc:dd:ee:02"),
            None,
            None,
            &["arp"],
        ),
        host(
            "192.168.1.2",
            Some("aa:bb:cc:dd:ee:02"),
            None,
            None,
            &["arp"],
        ),
    ];

    let merged = merge_hosts(nmap, arp);
    let ips: Vec<&str> = merged.iter().map(|host| host.ip.as_str()).collect();
    assert_eq!(ips, vec!["192.168.1.2", "192.168.1.3", "192.168.1.20"]);

    let nas = &merged[2];
    assert_eq!(nas.mac.as_deref(), Some("aa:bb:cc:dd:ee:20"));
    assert_eq!(nas.hostname.as_deref(), Some("nas.local"));
    assert_eq!(nas.vendor.as_deref(), Some("Synology"));
    assert_eq!(nas.sources, vec!["nmap".to_string(), "arp".to_string()]);
    assert_eq!(merged[0].sources, vec!["arp".to_string()]);
}

#[test]
fn report_serializes_for_the_frontend() {
    let report = LanReport {
        subnet: "192.168.1.0/24".to_string(),
        hosts: vec![host("192.168.1.10", None, None, None, &["nmap"])],
        notes: vec!["nmap found no hosts".to_string()],
    };
    let value = serde_json::to_value(&report).expect("serialize report");

    assert_eq!(value["subnet"], "192.168.1.0/24");
    assert_eq!(value["hosts"][0]["ip"], "192.168.1.10");
    assert!(value["hosts"][0]["mac"].is_null());
    assert!(value["hosts"][0]["hostname"].is_null());
    assert!(value["hosts"][0]["vendor"].is_null());
    assert_eq!(value["hosts"][0]["sources"][0], "nmap");
    assert_eq!(value["notes"][0], "nmap found no hosts");
}

#[tokio::test]
#[ignore = "manual loopback discovery"]
async fn manual_discover_loopback() {
    let report = discover("127.0.0.1/32").await.expect("loopback discovery");
    eprintln!("{report:?}");
    assert_eq!(report.subnet, "127.0.0.1/32");
}

#[tokio::test]
async fn discover_rejects_invalid_subnets_before_looking_for_nmap() {
    for subnet in [
        "8.8.8.0/24",
        "100.64.0.0/24",
        "169.254.1.0/24",
        "224.0.0.0/24",
        "0.0.0.0/24",
        "192.168.0.0/16",
        "example.com/24",
        "192.168.1.1,192.168.1.2/24",
        "127.0.0.2/32",
    ] {
        assert!(
            discover(subnet).await.is_err(),
            "discovery accepted invalid subnet {subnet:?}"
        );
    }
}

#[test]
fn xml_entities_and_out_of_scope_hosts_are_rejected() {
    let entity = r#"<!DOCTYPE nmaprun [<!ENTITY x "boom">]><nmaprun><host><status state="up"/><address addrtype="ipv4" addr="192.168.1.2"/></host></nmaprun>"#;
    assert!(parse_nmap_xml(entity).is_err());

    let xml = r#"<nmaprun><host><status state="up"/><address addrtype="ipv4" addr="203.0.113.9"/></host></nmaprun>"#;
    let hosts = parse_nmap_xml(xml).expect("xml");
    assert!(filter_hosts(hosts, "192.168.1.0".parse().expect("network"), 24).is_empty());
}

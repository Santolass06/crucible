use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use crate::command::capture_argv;
use crate::error::AppError;

const IW_PATIENCE: Duration = Duration::from_secs(5);
const IW_OUTPUT_LIMIT: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Bus {
    Usb,
    Pci,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Adapter {
    pub name: String,
    pub driver: String,
    pub bus: Bus,
    pub mac: String,
    pub modes: Vec<String>,
    pub internal: bool,
}

#[tauri::command]
pub async fn list_adapters() -> Result<Vec<Adapter>, AppError> {
    collect_adapters().await
}

pub async fn collect_adapters() -> Result<Vec<Adapter>, AppError> {
    let phy_modes = read_phy_modes().await;
    let default_routes = read_default_routes();
    let net_root = Path::new("/sys/class/net");
    let entries = fs::read_dir(net_root).map_err(|error| {
        AppError::new(format!("failed to read {}: {error}", net_root.display()))
    })?;
    let mut adapters = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        let interface = entry.path();
        let phy = phy_name(&interface);
        if !interface.join("device").exists() && phy.is_none() {
            continue;
        }
        let mac = read_trimmed(&interface.join("address"))
            .unwrap_or_else(|| "unknown".to_string())
            .to_ascii_lowercase();
        let driver = read_driver(&interface).unwrap_or_else(|| "unknown".to_string());
        let bus = detect_bus(&interface);
        let modes = phy
            .as_ref()
            .and_then(|phy| phy_modes.get(phy))
            .cloned()
            .unwrap_or_default();
        adapters.push(Adapter {
            internal: default_routes.contains(&name),
            name,
            driver,
            bus,
            mac,
            modes,
        });
    }
    adapters.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(adapters)
}

async fn read_phy_modes() -> HashMap<String, Vec<String>> {
    let Ok(iw) = which::which("iw") else {
        return HashMap::new();
    };
    let Ok(captured) = capture_argv(&iw, &["phy"], IW_PATIENCE, IW_OUTPUT_LIMIT).await else {
        return HashMap::new();
    };
    parse_phy_modes(&String::from_utf8_lossy(&captured.stdout))
}

fn parse_phy_modes(output: &str) -> HashMap<String, Vec<String>> {
    let mut modes: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<String> = None;
    let mut in_modes = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Wiphy ") {
            let name = rest.split_whitespace().next().unwrap_or_default();
            if !name.is_empty() {
                current = Some(name.to_string());
            }
            in_modes = false;
            continue;
        }
        if trimmed.starts_with("Supported interface modes:") {
            in_modes = true;
            continue;
        }
        if in_modes {
            if let Some(mode) = trimmed.strip_prefix('*') {
                let mode = mode.trim();
                if !mode.is_empty()
                    && let Some(phy) = &current
                {
                    modes.entry(phy.clone()).or_default().push(mode.to_string());
                }
                continue;
            }
            if !trimmed.is_empty() {
                in_modes = false;
            }
        }
    }
    modes
}

fn phy_name(interface: &Path) -> Option<String> {
    let link = fs::read_link(interface.join("phy80211")).ok()?;
    link.file_name()
        .map(|name| name.to_string_lossy().into_owned())
}

fn read_driver(interface: &Path) -> Option<String> {
    if let Ok(driver) = fs::read_link(interface.join("device/driver"))
        && let Some(name) = driver.file_name()
    {
        return Some(name.to_string_lossy().into_owned());
    }
    let uevent = fs::read_to_string(interface.join("device/uevent")).ok()?;
    uevent.lines().find_map(|line| {
        line.strip_prefix("DRIVER=")
            .map(|driver| driver.trim().to_string())
            .filter(|driver| !driver.is_empty())
    })
}

fn detect_bus(interface: &Path) -> Bus {
    let uevent = fs::read_to_string(interface.join("device/uevent")).unwrap_or_default();
    if uevent
        .lines()
        .any(|line| line.starts_with("MODALIAS=usb:") || line.starts_with("DEVTYPE=usb"))
    {
        return Bus::Usb;
    }
    if uevent
        .lines()
        .any(|line| line.starts_with("MODALIAS=pci:") || line.starts_with("PCI_"))
    {
        return Bus::Pci;
    }
    match fs::canonicalize(interface.join("device")) {
        Ok(path) => bus_from_path(&path),
        Err(_) => Bus::Other,
    }
}

fn bus_from_path(path: &Path) -> Bus {
    let components: Vec<String> = path
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    if components
        .iter()
        .any(|component| component == "usb" || component.starts_with("usb"))
    {
        return Bus::Usb;
    }
    if components
        .iter()
        .any(|component| component.starts_with("pci"))
    {
        return Bus::Pci;
    }
    Bus::Other
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn read_default_routes() -> HashSet<String> {
    fs::read_to_string("/proc/net/route")
        .map(|table| parse_default_routes(&table))
        .unwrap_or_default()
}

fn parse_default_routes(table: &str) -> HashSet<String> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let interface = fields.next()?;
            let destination = fields.next()?;
            let _gateway = fields.next()?;
            let flags = u16::from_str_radix(fields.next()?, 16).ok()?;
            if destination == "00000000" && flags & 0x0001 != 0 {
                Some(interface.to_string())
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_modes_are_grouped_by_phy() {
        let output = "\
Wiphy phy0
\tmax # scan SSIDs: 4
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * monitor
\tBand 1:
\t\tCapabilities: 0x9ff
Wiphy phy1
\tSupported interface modes:
\t\t * managed
\t\t * AP
";
        let modes = parse_phy_modes(output);
        assert_eq!(
            modes.get("phy0"),
            Some(&vec![
                "IBSS".to_string(),
                "managed".to_string(),
                "monitor".to_string()
            ])
        );
        assert_eq!(
            modes.get("phy1"),
            Some(&vec!["managed".to_string(), "AP".to_string()])
        );
    }

    #[test]
    fn default_route_interface_is_internal() {
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
docker0\t00000000\t00000000\t0000\t0\t0\t0\t00000000\t0\t0\t0
wlo1\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp0s31f6\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let routes = parse_default_routes(table);
        assert!(routes.contains("wlo1"));
        assert!(!routes.contains("docker0"));
        assert!(!routes.contains("enp0s31f6"));
    }

    #[test]
    fn bus_detection_uses_sysfs_components() {
        assert_eq!(
            bus_from_path(Path::new("/sys/devices/pci0000:00/usb1/1-2/1-2:1.0")),
            Bus::Usb
        );
        assert_eq!(
            bus_from_path(Path::new("/sys/devices/pci0000:00/0000:00:14.3")),
            Bus::Pci
        );
        assert_eq!(
            bus_from_path(Path::new("/sys/devices/virtual/net/virbr0")),
            Bus::Other
        );
    }
}

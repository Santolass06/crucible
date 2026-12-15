use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nix::sys::signal::{Signal, kill as signal_pid};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};

use crate::command::{TRUSTED_PATH, capture_argv_blocking, capture_argv_blocking_graceful};
use crate::error::AppError;
use crate::helper::{HelperResponse, Request};
use crate::wifi::policy::{
    ATTACK_NAMESPACE, AdapterIdentity, SHARED_MONITOR_INTERFACE, capability_matrix, is_unicast_mac,
    normalize_mac, parse_default_route_interfaces, parse_iw_phy_features, parse_reg_country,
    parse_rfkill_list, rfkill_for_phy, shared_mac_change_allowed, usb_path_from_device_path,
    valid_channel, validate_bssid, validate_capture_prefix, validate_deauth, validate_duration,
};

pub const RUN_DIR: &str = "/run/crucible";
const JOURNAL_FILE: &str = "wifi-journal.json";
const AUDIT_FILE: &str = "helper-audit.jsonl";
const COMMAND_OUTPUT_LIMIT: usize = 1024 * 1024;
const QUICK_TIMEOUT: Duration = Duration::from_secs(5);
const CAPTURE_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

pub trait Host: Send + Sync {
    fn run(
        &self,
        binary: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<CommandOutput, AppError>;
    fn run_graceful(
        &self,
        binary: &str,
        args: &[String],
        timeout: Duration,
        grace: Duration,
    ) -> Result<CommandOutput, AppError>;
    fn resolve_tool(&self, name: &str) -> Result<String, AppError>;
    fn read(&self, path: &str) -> Result<String, AppError>;
    fn read_link(&self, path: &str) -> Result<Option<String>, AppError>;
    fn list_dir(&self, path: &str) -> Result<Vec<String>, AppError>;
    fn exists(&self, path: &str) -> bool;
    fn write_private(&self, path: &str, bytes: &[u8]) -> Result<(), AppError>;
    fn append_private(&self, path: &str, bytes: &[u8]) -> Result<(), AppError>;
    fn create_private_dir(&self, path: &str) -> Result<(), AppError>;
    fn remove_file(&self, path: &str) -> Result<(), AppError>;
    fn uid_gid(&self) -> Result<(u32, u32), AppError>;
    fn kill(&self, pid: i32) -> Result<(), AppError>;
}

pub struct RealHost;

impl Host for RealHost {
    fn run(
        &self,
        binary: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<CommandOutput, AppError> {
        let path = resolve_real_tool(binary)?;
        let captured = capture_argv_blocking(&path, args, timeout, COMMAND_OUTPUT_LIMIT)?;
        Ok(CommandOutput {
            stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&captured.stderr).into_owned(),
            exit_code: captured.exit_code,
            timed_out: captured.timed_out,
        })
    }

    fn run_graceful(
        &self,
        binary: &str,
        args: &[String],
        timeout: Duration,
        grace: Duration,
    ) -> Result<CommandOutput, AppError> {
        let path = resolve_real_tool(binary)?;
        let captured =
            capture_argv_blocking_graceful(&path, args, timeout, grace, COMMAND_OUTPUT_LIMIT)?;
        Ok(CommandOutput {
            stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&captured.stderr).into_owned(),
            exit_code: captured.exit_code,
            timed_out: captured.timed_out,
        })
    }

    fn resolve_tool(&self, name: &str) -> Result<String, AppError> {
        resolve_real_tool(name).map(|path| path.display().to_string())
    }

    fn read(&self, path: &str) -> Result<String, AppError> {
        fs::read_to_string(path)
            .map_err(|error| AppError::new(format!("failed to read {path}: {error}")))
    }

    fn read_link(&self, path: &str) -> Result<Option<String>, AppError> {
        match fs::read_link(path) {
            Ok(target) => {
                let resolved = if target.is_absolute() {
                    target
                } else {
                    Path::new(path)
                        .parent()
                        .map(|parent| parent.join(&target))
                        .unwrap_or(target)
                };
                let canonical = fs::canonicalize(&resolved).unwrap_or(resolved);
                Ok(Some(canonical.display().to_string()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(AppError::new(format!(
                "failed to read link {path}: {error}"
            ))),
        }
    }

    fn list_dir(&self, path: &str) -> Result<Vec<String>, AppError> {
        let entries = fs::read_dir(path)
            .map_err(|error| AppError::new(format!("failed to read {path}: {error}")))?;
        let mut names = Vec::new();
        for entry in entries.flatten() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    fn exists(&self, path: &str) -> bool {
        fs::symlink_metadata(path).is_ok()
    }

    fn write_private(&self, path: &str, bytes: &[u8]) -> Result<(), AppError> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let target = Path::new(path);
        if let Some(parent) = target.parent() {
            self.create_private_dir(&parent.display().to_string())?;
        }
        let name = target
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "journal".to_string());
        let temporary = target.with_file_name(format!(
            ".{name}.tmp-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, target)?;
            fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
            if let Some(parent) = target.parent()
                && let Ok(directory) = fs::File::open(parent)
            {
                let _ = directory.sync_all();
            }
            Ok::<(), std::io::Error>(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result.map_err(AppError::from)
    }

    fn append_private(&self, path: &str, bytes: &[u8]) -> Result<(), AppError> {
        let target = Path::new(path);
        if let Some(parent) = target.parent() {
            self.create_private_dir(&parent.display().to_string())?;
        }
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(target)?;
        file.write_all(bytes)?;
        file.flush()?;
        fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn create_private_dir(&self, path: &str) -> Result<(), AppError> {
        let target = Path::new(path);
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(target)?;
        let metadata = fs::symlink_metadata(target)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(AppError::new(format!("{path} is not a real directory")));
        }
        if metadata.uid() != nix::unistd::geteuid().as_raw() {
            return Err(AppError::new(format!("{path} is not owned by the helper")));
        }
        fs::set_permissions(target, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    fn remove_file(&self, path: &str) -> Result<(), AppError> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(AppError::from(error)),
        }
    }

    fn uid_gid(&self) -> Result<(u32, u32), AppError> {
        let uid_text = std::env::var("PKEXEC_UID")
            .or_else(|_| std::env::var("SUDO_UID"))
            .map_err(|_| {
                AppError::new("helper must be invoked via pkexec or sudo with an invoking user")
            })?;
        let uid: u32 = uid_text
            .parse()
            .map_err(|_| AppError::new("invoking user id is invalid"))?;
        if uid == 0 {
            return Err(AppError::new("helper refuses root as the invoking user"));
        }
        let gid = std::env::var("SUDO_GID")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .or_else(|| {
                nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map(|user| user.gid.as_raw())
            })
            .ok_or_else(|| AppError::new("invoking user group is unavailable"))?;
        Ok((uid, gid))
    }

    fn kill(&self, pid: i32) -> Result<(), AppError> {
        match signal_pid(Pid::from_raw(pid), Signal::SIGKILL) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
            Err(error) => Err(AppError::new(format!("failed to kill {pid}: {error}"))),
        }
    }
}

fn resolve_real_tool(name: &str) -> Result<PathBuf, AppError> {
    let candidate = if name.contains('/') {
        PathBuf::from(name)
    } else {
        TRUSTED_PATH
            .split(':')
            .map(|directory| Path::new(directory).join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| {
                AppError::new(format!("{name} is not installed in a trusted directory"))
            })?
    };
    let canonical = fs::canonicalize(&candidate).map_err(|error| {
        AppError::new(format!(
            "failed to resolve {}: {error}",
            candidate.display()
        ))
    })?;
    crate::tools::trusted_binary(&canonical)
        .then_some(canonical)
        .ok_or_else(|| AppError::new(format!("{name} is not a trusted binary")))
}

pub fn inventory(host: &dyn Host) -> Result<Vec<crate::wifi::policy::WifiAdapter>, AppError> {
    let adapters = discover_adapters(host)?;
    let routes = default_routes(host);
    let mut output = Vec::new();
    for adapter in adapters {
        let rfkill = adapter.rfkill.clone();
        let hard_blocked = rfkill.as_ref().is_some_and(|entry| entry.hard_blocked);
        let is_protected = adapter.internal || adapter.name == "wlo1" || adapter.bus != "usb";
        let eligible_isolated = !is_protected
            && adapter.features.monitor
            && adapter.features.set_wiphy_netns
            && !hard_blocked
            && !routes.is_empty();
        let eligible_shared = !hard_blocked;
        let reason = if eligible_isolated {
            None
        } else if hard_blocked {
            Some("adapter is hard-blocked by rfkill".to_string())
        } else if adapter.internal || adapter.name == "wlo1" {
            Some(
                "internal or default-route adapter: use Shared adapter with explicit opt-in"
                    .to_string(),
            )
        } else if adapter.bus != "usb" {
            Some("not a USB adapter".to_string())
        } else if !adapter.features.monitor || !adapter.features.set_wiphy_netns {
            Some("monitor mode or set_wiphy_netns is not advertised".to_string())
        } else if routes.is_empty() {
            Some("no host default route to preserve".to_string())
        } else {
            None
        };
        let modes = adapter.features.modes.clone();
        output.push(crate::wifi::policy::WifiAdapter {
            name: adapter.name,
            driver: adapter.driver,
            bus: adapter.bus,
            mac: adapter.mac,
            permanent_mac: adapter.permanent_mac,
            phy: adapter.phy,
            usb_path: adapter.usb_path,
            modes,
            internal: adapter.internal,
            monitor_supported: adapter.features.monitor,
            netns_supported: adapter.features.set_wiphy_netns,
            rfkill_index: rfkill.as_ref().map(|entry| entry.index),
            rfkill_soft: rfkill.as_ref().is_some_and(|entry| entry.soft_blocked),
            rfkill_hard: hard_blocked,
            eligible_isolated,
            eligible_shared,
            reason,
        });
    }
    Ok(output)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Journal {
    adapter: AdapterIdentity,
    iface: String,
    shared: bool,
    phase: String,
    monitor_iface: Option<String>,
    monitor_available: bool,
    channel: Option<u32>,
    original_type: String,
    original_mac: String,
    was_up: bool,
    nm_managed: bool,
    #[serde(default)]
    nm_unmanaged: bool,
    nm_was_connected: bool,
    nm_connection: Option<String>,
    rfkill_index: Option<u32>,
    rfkill_was_soft_blocked: bool,
    rfkill_unblocked: bool,
    reg_country: Option<String>,
    injection_proven: bool,
    mac_changed: bool,
    internal_default_iface: Option<String>,
    created_at: i64,
}

struct LiveAdapter {
    name: String,
    driver: String,
    bus: String,
    mac: String,
    permanent_mac: String,
    phy: String,
    usb_path: String,
    features: crate::wifi::policy::WifiPhyFeatures,
    internal: bool,
    rfkill: Option<crate::wifi::policy::RfkillEntry>,
}

fn iso_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn journal_path(run_dir: &Path) -> PathBuf {
    run_dir.join(JOURNAL_FILE)
}

fn audit_path(run_dir: &Path) -> PathBuf {
    run_dir.join(AUDIT_FILE)
}

fn read_journal(host: &dyn Host, run_dir: &Path) -> Result<Option<Journal>, AppError> {
    let path = journal_path(run_dir);
    if !host.exists(&path.display().to_string()) {
        return Ok(None);
    }
    let text = host.read(&path.display().to_string())?;
    let journal: Journal = serde_json::from_str(&text)
        .map_err(|error| AppError::new(format!("wifi journal is unreadable: {error}")))?;
    Ok(Some(journal))
}

fn write_journal(host: &dyn Host, run_dir: &Path, journal: &Journal) -> Result<(), AppError> {
    host.create_private_dir(&run_dir.display().to_string())?;
    let bytes = serde_json::to_vec_pretty(journal)?;
    host.write_private(&journal_path(run_dir).display().to_string(), &bytes)
}

fn discover_adapters(host: &dyn Host) -> Result<Vec<LiveAdapter>, AppError> {
    let routes = host
        .read("/proc/net/route")
        .map(|table| parse_default_route_interfaces(&table))
        .unwrap_or_default();
    let rfkill_entries = host
        .run("rfkill", &["list".to_string()], Duration::from_secs(2))
        .map(|output| parse_rfkill_list(&output.stdout))
        .unwrap_or_default();
    let names = host.list_dir("/sys/class/net")?;
    let mut adapters = Vec::new();
    for name in names {
        if name == "lo" {
            continue;
        }
        let phy_path = format!("/sys/class/net/{name}/phy80211/name");
        let Ok(phy) = host.read(&phy_path) else {
            continue;
        };
        let phy = phy.trim().to_string();
        if phy.is_empty() {
            continue;
        }
        let mac = host
            .read(&format!("/sys/class/net/{name}/address"))
            .ok()
            .and_then(|value| normalize_mac(&value))
            .unwrap_or_else(|| "00:00:00:00:00:00".to_string());
        let device_path = host
            .read_link(&format!("/sys/class/net/{name}/device"))
            .ok()
            .flatten()
            .unwrap_or_default();
        let usb_path = usb_path_from_device_path(&device_path);
        let bus = if usb_path.is_some() {
            "usb"
        } else if device_path.contains("pci") {
            "pci"
        } else {
            "other"
        };
        let path_value = usb_path.clone().unwrap_or_else(|| {
            device_path
                .trim_start_matches("/sys/devices/")
                .trim_start_matches('/')
                .to_string()
        });
        let driver = host
            .read_link(&format!("/sys/class/net/{name}/device/driver"))
            .ok()
            .flatten()
            .and_then(|path| path.rsplit('/').next().map(str::to_string))
            .or_else(|| {
                host.read(&format!("/sys/class/net/{name}/device/uevent"))
                    .ok()
                    .and_then(|text| {
                        text.lines().find_map(|line| {
                            line.strip_prefix("DRIVER=")
                                .map(|value| value.trim().to_string())
                        })
                    })
            })
            .unwrap_or_else(|| "unknown".to_string());
        let permanent_mac = permanent_mac_for(host, &name, &mac);
        let features = host
            .run(
                "iw",
                &["phy".to_string(), phy.clone(), "info".to_string()],
                Duration::from_secs(3),
            )
            .map(|output| parse_iw_phy_features(&output.stdout))
            .unwrap_or_else(|_| parse_iw_phy_features(""));
        let rfkill = rfkill_for_phy(&rfkill_entries, &phy);
        adapters.push(LiveAdapter {
            internal: routes.contains(&name),
            name,
            driver,
            bus: bus.to_string(),
            mac,
            permanent_mac,
            phy,
            usb_path: path_value,
            features,
            rfkill,
        });
    }
    adapters.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(adapters)
}

#[allow(clippy::collapsible_if)]
fn permanent_mac_for(host: &dyn Host, iface: &str, current: &str) -> String {
    let output = host.run(
        "ethtool",
        &["-P".to_string(), iface.to_string()],
        Duration::from_secs(2),
    );
    if let Ok(output) = output {
        for line in output.stdout.lines() {
            if let Some(value) = line.strip_prefix("Permanent address:") {
                if let Some(mac) = normalize_mac(value) {
                    return mac;
                }
            }
        }
    }
    current.to_string()
}

fn find_adapter<'a>(
    adapters: &'a [LiveAdapter],
    identity: &AdapterIdentity,
) -> Option<&'a LiveAdapter> {
    adapters.iter().find(|adapter| {
        adapter.phy == identity.phy
            && adapter.usb_path == identity.usb_path
            && (adapter.mac == identity.mac || adapter.permanent_mac == identity.mac)
    })
}

fn default_routes(host: &dyn Host) -> HashSet<String> {
    host.read("/proc/net/route")
        .map(|table| parse_default_route_interfaces(&table))
        .unwrap_or_default()
}

fn state_data(journal: &Journal, namespace_exists: bool) -> serde_json::Value {
    serde_json::json!({
        "active": true,
        "shared": journal.shared,
        "phase": journal.phase,
        "adapter": journal.adapter,
        "monitor": journal.phase == "monitor",
        "monitorAvailable": journal.shared && journal.monitor_iface.is_some() || !journal.shared && journal.phase == "monitor",
        "channel": journal.channel,
        "injectionProven": journal.injection_proven,
        "namespaceExists": namespace_exists,
    })
}

fn host_state_data(host: &dyn Host) -> serde_json::Value {
    serde_json::json!({
        "active": false,
        "shared": false,
        "phase": "host",
        "adapter": serde_json::Value::Null,
        "monitor": false,
        "monitorAvailable": false,
        "channel": serde_json::Value::Null,
        "injectionProven": false,
        "namespaceExists": host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")),
    })
}

fn response_ok(verb: &str, data: serde_json::Value) -> HelperResponse {
    HelperResponse::success(verb, data)
}

fn response_err(verb: &str, message: impl Into<String>) -> HelperResponse {
    HelperResponse::error(verb, message)
}

fn response_command(verb: &str, output: CommandOutput, data: serde_json::Value) -> HelperResponse {
    let ok = output.exit_code == Some(0) || output.timed_out;
    let mut response = HelperResponse::success(verb, data);
    response.stdout = Some(output.stdout);
    response.stderr = Some(output.stderr);
    response.exit_code = output.exit_code;
    response.timed_out = Some(output.timed_out);
    if !ok {
        response.ok = false;
        response.error = Some(format!(
            "{verb} failed with exit code {}",
            output.exit_code.unwrap_or(-1)
        ));
    }
    response
}

pub fn execute(request: &Request, host: &dyn Host, run_dir: &Path) -> HelperResponse {
    let verb = request.verb_name();
    let (uid, gid) = match host.uid_gid() {
        Ok(pair) => pair,
        Err(error) => return response_err(verb, error.message),
    };
    let result = match request {
        Request::NetnsStart { .. }
        | Request::NetnsMonitor { .. }
        | Request::NetnsScan
        | Request::NetnsProbe
        | Request::NetnsCapture { .. }
        | Request::NetnsDeauth { .. }
        | Request::NetnsWps { .. }
        | Request::NetnsMac { .. }
        | Request::NetnsStop
        | Request::NetnsRecover
        | Request::NetnsState => execute_net(request, host, run_dir, uid, gid),
        _ => Err(AppError::new("unsupported helper request")),
    };
    let response = match result {
        Ok(response) => response,
        Err(error) => response_err(verb, error.message),
    };
    let audit = serde_json::json!({
        "at": iso_now(),
        "uid": uid,
        "verb": verb,
        "ok": response.ok,
        "error": response.error,
    });
    let mut line = serde_json::to_vec(&audit).unwrap_or_default();
    line.push(b'\n');
    let _ = host.create_private_dir(&run_dir.display().to_string());
    let _ = host.append_private(&audit_path(run_dir).display().to_string(), &line);
    response
}

fn execute_net(
    request: &Request,
    host: &dyn Host,
    run_dir: &Path,
    uid: u32,
    gid: u32,
) -> Result<HelperResponse, AppError> {
    match request {
        Request::NetnsStart {
            adapter,
            shared,
            shared_ack,
        } => start_session(host, run_dir, adapter, *shared, *shared_ack),
        Request::NetnsMonitor { channel } => monitor_session(host, run_dir, *channel),
        Request::NetnsScan => scan_network(host, run_dir, uid, gid),
        Request::NetnsProbe => probe_injection(host, run_dir, uid, gid),
        Request::NetnsCapture {
            prefix,
            bssid,
            duration_ms,
        } => capture_packets(
            host,
            run_dir,
            uid,
            gid,
            prefix,
            bssid.as_deref(),
            *duration_ms,
        ),
        Request::NetnsDeauth {
            bssid,
            client,
            count,
            broadcast,
            channel,
        } => deauth_target(
            host,
            run_dir,
            uid,
            gid,
            bssid,
            client.as_deref(),
            *count,
            *broadcast,
            *channel,
        ),
        Request::NetnsWps {
            bssid,
            channel,
            duration_ms,
        } => run_wps(host, run_dir, uid, gid, bssid, *channel, *duration_ms),
        Request::NetnsMac { mac } => change_mac(host, run_dir, mac),
        Request::NetnsStop => stop_session(host, run_dir, false),
        Request::NetnsRecover => recover_session(host, run_dir),
        Request::NetnsState => {
            let verb = "netns.state";
            match read_journal(host, run_dir)? {
                Some(journal) => Ok(response_ok(
                    verb,
                    state_data(
                        &journal,
                        host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")),
                    ),
                )),
                None => Ok(response_ok(verb, host_state_data(host))),
            }
        }
        _ => Err(AppError::new("unsupported helper request")),
    }
}

fn start_session(
    host: &dyn Host,
    run_dir: &Path,
    identity: &AdapterIdentity,
    shared: bool,
    shared_ack: bool,
) -> Result<HelperResponse, AppError> {
    let verb = "netns.start";
    identity.validate().map_err(AppError::invalid)?;
    if shared && !shared_ack {
        return Err(AppError::invalid(
            "shared adapter mode requires explicit acknowledgement",
        ));
    }
    if read_journal(host, run_dir)?.is_some() {
        return Err(AppError::invalid(
            "a WiFi session already exists; run recovery or stop it first",
        ));
    }
    if !shared && host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")) {
        return Err(AppError::invalid(
            "a stale attack namespace exists; run recovery first",
        ));
    }
    let adapters = discover_adapters(host)?;
    let adapter = find_adapter(&adapters, identity).ok_or_else(|| {
        let discovered: Vec<String> = adapters
            .iter()
            .map(|adapter| format!("{}({}/{})", adapter.name, adapter.phy, adapter.usb_path))
            .collect();
        AppError::invalid(format!(
            "enrolled adapter fingerprint does not match a live adapter; discovered {} for {}@{}@{}",
            discovered.join(", "),
            identity.mac,
            identity.phy,
            identity.usb_path
        ))
    })?;
    let routes = default_routes(host);
    let internal_default_iface = routes.iter().min().cloned();
    if !shared {
        if routes.is_empty() {
            return Err(AppError::invalid(
                "no host default route is available to preserve",
            ));
        }
        if adapter.internal {
            return Err(AppError::invalid(
                "the default-route adapter cannot be isolated",
            ));
        }
        if adapter.name == "wlo1" {
            return Err(AppError::invalid("the internal interface is protected"));
        }
        if adapter.bus != "usb" {
            return Err(AppError::invalid("isolated mode requires a USB adapter"));
        }
        if !adapter.features.monitor || !adapter.features.set_wiphy_netns {
            return Err(AppError::invalid(
                "adapter lacks monitor mode or set_wiphy_netns",
            ));
        }
        if adapter
            .rfkill
            .as_ref()
            .is_some_and(|entry| entry.hard_blocked)
        {
            return Err(AppError::invalid("adapter is hard-blocked by rfkill"));
        }
    } else if adapter
        .rfkill
        .as_ref()
        .is_some_and(|entry| entry.hard_blocked)
    {
        return Err(AppError::invalid("adapter is hard-blocked by rfkill"));
    }
    let original_type = interface_type(host, &adapter.name, shared, None)?;
    let was_up = host
        .read(&format!("/sys/class/net/{}/flags", adapter.name))
        .ok()
        .and_then(|value| {
            let trimmed = value.trim().trim_start_matches("0x");
            u32::from_str_radix(trimmed, 16).ok()
        })
        .map(|flags| flags & 0x1 != 0)
        .unwrap_or_else(|| {
            host.read(&format!("/sys/class/net/{}/operstate", adapter.name))
                .map(|state| matches!(state.trim(), "up" | "unknown"))
                .unwrap_or(false)
        });
    let (nm_managed, nm_was_connected, nm_connection) = nm_state(host, &adapter.name);
    let nm_unmanaged = nm_managed && (nm_was_connected || nm_connecting(host, &adapter.name));
    let rfkill = adapter.rfkill.clone();
    let reg_country = host
        .run("iw", &["reg".to_string(), "get".to_string()], QUICK_TIMEOUT)
        .ok()
        .and_then(|output| parse_reg_country(&output.stdout));
    let mut journal = Journal {
        adapter: identity.clone(),
        iface: adapter.name.clone(),
        shared,
        phase: "preparing".to_string(),
        monitor_iface: None,
        monitor_available: false,
        channel: None,
        original_type,
        original_mac: adapter.mac.clone(),
        was_up,
        nm_managed,
        nm_unmanaged,
        nm_was_connected,
        nm_connection,
        rfkill_index: rfkill.as_ref().map(|entry| entry.index),
        rfkill_was_soft_blocked: rfkill.as_ref().is_some_and(|entry| entry.soft_blocked),
        rfkill_unblocked: false,
        reg_country,
        injection_proven: false,
        mac_changed: false,
        internal_default_iface,
        created_at: iso_now(),
    };
    write_journal(host, run_dir, &journal)?;
    if shared {
        journal.phase = "isolated".to_string();
        write_journal(host, run_dir, &journal)?;
        let data = state_data(
            &journal,
            host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")),
        );
        return Ok(response_ok(verb, data));
    }
    let result = (|| -> Result<(), AppError> {
        if journal.rfkill_was_soft_blocked
            && let Some(index) = journal.rfkill_index
        {
            run_required(
                host,
                "rfkill",
                &["unblock".to_string(), index.to_string()],
                QUICK_TIMEOUT,
                "target rfkill unblock",
            )?;
            journal.rfkill_unblocked = true;
            write_journal(host, run_dir, &journal)?;
        }
        if journal.nm_unmanaged {
            run_required(
                host,
                "nmcli",
                &[
                    "device".to_string(),
                    "set".to_string(),
                    journal.iface.clone(),
                    "managed".to_string(),
                    "no".to_string(),
                ],
                QUICK_TIMEOUT,
                "NetworkManager unmanage",
            )?;
        }
        let wiphy_ifaces = wiphy_interfaces(host, &journal.adapter.phy)?;
        for iface in wiphy_ifaces {
            run_required(
                host,
                "ip",
                &[
                    "link".to_string(),
                    "set".to_string(),
                    iface,
                    "down".to_string(),
                ],
                QUICK_TIMEOUT,
                "bring wiphy interface down",
            )?;
        }
        run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "add".to_string(),
                ATTACK_NAMESPACE.to_string(),
            ],
            QUICK_TIMEOUT,
            "create attack namespace",
        )?;
        run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "ip".to_string(),
                "link".to_string(),
                "set".to_string(),
                "lo".to_string(),
                "up".to_string(),
            ],
            QUICK_TIMEOUT,
            "bring namespace loopback up",
        )?;
        run_required(
            host,
            "iw",
            &[
                "phy".to_string(),
                journal.adapter.phy.clone(),
                "set".to_string(),
                "netns".to_string(),
                "name".to_string(),
                ATTACK_NAMESPACE.to_string(),
            ],
            QUICK_TIMEOUT,
            "move wiphy into attack namespace",
        )?;
        let inside = run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "iw".to_string(),
                "dev".to_string(),
            ],
            QUICK_TIMEOUT,
            "verify namespace interfaces",
        )?;
        if !inside.stdout.contains(&journal.iface) {
            return Err(AppError::new(
                "attack namespace does not contain the enrolled interface",
            ));
        }
        if inside.stdout.contains("wlo1") {
            return Err(AppError::new(
                "attack namespace contains the protected interface",
            ));
        }
        journal.phase = "isolated".to_string();
        write_journal(host, run_dir, &journal)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = cleanup_failed_start(host, run_dir, &journal);
        return Err(error);
    }
    let data = state_data(
        &journal,
        host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")),
    );
    Ok(response_ok(verb, data))
}

fn cleanup_failed_start(
    host: &dyn Host,
    run_dir: &Path,
    journal: &Journal,
) -> Result<(), AppError> {
    if host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")) {
        if journal.phase == "preparing" {
            let _ = host.run(
                "ip",
                &[
                    "netns".to_string(),
                    "exec".to_string(),
                    ATTACK_NAMESPACE.to_string(),
                    "iw".to_string(),
                    "phy".to_string(),
                    journal.adapter.phy.clone(),
                    "set".to_string(),
                    "netns".to_string(),
                    "1".to_string(),
                ],
                QUICK_TIMEOUT,
            );
        }
        let _ = host.run(
            "ip",
            &[
                "netns".to_string(),
                "del".to_string(),
                ATTACK_NAMESPACE.to_string(),
            ],
            QUICK_TIMEOUT,
        );
    }
    if journal.nm_unmanaged {
        let _ = host.run(
            "nmcli",
            &[
                "device".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "managed".to_string(),
                "yes".to_string(),
            ],
            QUICK_TIMEOUT,
        );
    }
    if journal.rfkill_unblocked
        && let Some(index) = journal.rfkill_index
    {
        let _ = host.run(
            "rfkill",
            &["block".to_string(), index.to_string()],
            QUICK_TIMEOUT,
        );
    }
    let _ = host.remove_file(&journal_path(run_dir).display().to_string());
    Ok(())
}

fn interface_type(
    host: &dyn Host,
    iface: &str,
    shared: bool,
    run_dir: Option<&Path>,
) -> Result<String, AppError> {
    let output = if shared {
        host.run(
            "iw",
            &["dev".to_string(), iface.to_string(), "info".to_string()],
            QUICK_TIMEOUT,
        )
    } else if let Some(run_dir) = run_dir {
        let journal = read_journal(host, run_dir)?
            .ok_or_else(|| AppError::invalid("no active WiFi session"))?;
        host.run(
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "iw".to_string(),
                "dev".to_string(),
                journal.iface,
                "info".to_string(),
            ],
            QUICK_TIMEOUT,
        )
    } else {
        Ok(CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: Some(0),
            timed_out: false,
        })
    }?;
    for line in output.stdout.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("type ") {
            return Ok(value.trim().to_string());
        }
    }
    Ok("managed".to_string())
}

fn nm_state(host: &dyn Host, iface: &str) -> (bool, bool, Option<String>) {
    let output = host.run(
        "nmcli",
        &[
            "-t".to_string(),
            "-f".to_string(),
            "DEVICE,STATE,CONNECTION".to_string(),
            "device".to_string(),
            "status".to_string(),
        ],
        QUICK_TIMEOUT,
    );
    let Ok(output) = output else {
        return (false, false, None);
    };
    for line in output.stdout.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(device) = parts.next() else { continue };
        if device != iface {
            continue;
        }
        let state = parts.next().unwrap_or("");
        let connection = parts
            .next()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty() && value != "--");
        let managed = state != "unmanaged";
        let connected = state.starts_with("connected");
        return (managed, connected, connection);
    }
    (false, false, None)
}

fn nm_connecting(host: &dyn Host, iface: &str) -> bool {
    host.run(
        "nmcli",
        &[
            "-t".to_string(),
            "-f".to_string(),
            "DEVICE,STATE,CONNECTION".to_string(),
            "device".to_string(),
            "status".to_string(),
        ],
        QUICK_TIMEOUT,
    )
    .map(|output| {
        output.stdout.lines().any(|line| {
            let mut parts = line.splitn(3, ':');
            parts.next() == Some(iface)
                && parts
                    .next()
                    .is_some_and(|state| state.starts_with("connecting"))
        })
    })
    .unwrap_or(false)
}

fn wiphy_interfaces(host: &dyn Host, phy: &str) -> Result<Vec<String>, AppError> {
    let names = host.list_dir("/sys/class/net")?;
    let mut interfaces = Vec::new();
    for name in names {
        if name == "lo" {
            continue;
        }
        if let Ok(value) = host.read(&format!("/sys/class/net/{name}/phy80211/name"))
            && value.trim() == phy
        {
            interfaces.push(name);
        }
    }
    Ok(interfaces)
}

fn run_required(
    host: &dyn Host,
    binary: &str,
    args: &[String],
    timeout: Duration,
    label: &str,
) -> Result<CommandOutput, AppError> {
    let output = host.run(binary, args, timeout)?;
    if output.exit_code != Some(0) {
        return Err(AppError::new(format!(
            "{label} failed: {}",
            compact_error(&output.stderr, &output.stdout)
        )));
    }
    Ok(output)
}

fn compact_error(stderr: &str, stdout: &str) -> String {
    let text = if !stderr.trim().is_empty() {
        stderr
    } else {
        stdout
    };
    text.trim().chars().take(400).collect()
}

fn ensure_regulatory(host: &dyn Host, journal: &Journal) -> Result<(), AppError> {
    let current = host
        .run("iw", &["reg".to_string(), "get".to_string()], QUICK_TIMEOUT)
        .ok()
        .and_then(|output| parse_reg_country(&output.stdout));
    let (Some(previous), Some(current)) = (journal.reg_country.as_deref(), current.as_deref())
    else {
        return Ok(());
    };
    if previous == current {
        return Ok(());
    }
    if previous.len() != 2 || previous == "00" {
        return Err(AppError::new(format!(
            "regulatory domain changed from {previous} to {current} and cannot be restored safely"
        )));
    }
    let output = host.run(
        "iw",
        &["reg".to_string(), "set".to_string(), previous.to_string()],
        QUICK_TIMEOUT,
    )?;
    if output.exit_code != Some(0) {
        return Err(AppError::new(format!(
            "regulatory domain changed to {current} and restore to {previous} failed"
        )));
    }
    Ok(())
}

fn monitor_session(
    host: &dyn Host,
    run_dir: &Path,
    channel: u32,
) -> Result<HelperResponse, AppError> {
    let verb = "netns.monitor";
    if !valid_channel(channel) {
        return Err(AppError::invalid("channel must be between 1 and 233"));
    }
    let mut journal =
        read_journal(host, run_dir)?.ok_or_else(|| AppError::invalid("no active WiFi session"))?;
    ensure_regulatory(host, &journal)?;
    if journal.shared {
        if journal.monitor_iface.is_none() {
            run_required(
                host,
                "iw",
                &[
                    "dev".to_string(),
                    journal.iface.clone(),
                    "interface".to_string(),
                    "add".to_string(),
                    SHARED_MONITOR_INTERFACE.to_string(),
                    "type".to_string(),
                    "monitor".to_string(),
                ],
                QUICK_TIMEOUT,
                "create transient monitor interface",
            )?;
            journal.monitor_iface = Some(SHARED_MONITOR_INTERFACE.to_string());
            journal.monitor_available = true;
            write_journal(host, run_dir, &journal)?;
        }
        let monitor = journal
            .monitor_iface
            .clone()
            .unwrap_or_else(|| SHARED_MONITOR_INTERFACE.to_string());
        run_required(
            host,
            "ip",
            &[
                "link".to_string(),
                "set".to_string(),
                monitor.clone(),
                "up".to_string(),
            ],
            QUICK_TIMEOUT,
            "bring transient monitor up",
        )?;
        run_required(
            host,
            "iw",
            &[
                "dev".to_string(),
                monitor,
                "set".to_string(),
                "channel".to_string(),
                channel.to_string(),
            ],
            QUICK_TIMEOUT,
            "set monitor channel",
        )?;
    } else {
        let iface = journal.iface.clone();
        run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "ip".to_string(),
                "link".to_string(),
                "set".to_string(),
                iface.clone(),
                "down".to_string(),
            ],
            QUICK_TIMEOUT,
            "bring attack interface down",
        )?;
        run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "iw".to_string(),
                "dev".to_string(),
                iface.clone(),
                "set".to_string(),
                "type".to_string(),
                "monitor".to_string(),
            ],
            QUICK_TIMEOUT,
            "set monitor type",
        )?;
        journal.phase = "monitor".to_string();
        write_journal(host, run_dir, &journal)?;
        run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "ip".to_string(),
                "link".to_string(),
                "set".to_string(),
                iface.clone(),
                "up".to_string(),
            ],
            QUICK_TIMEOUT,
            "bring monitor interface up",
        )?;
        run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "iw".to_string(),
                "dev".to_string(),
                iface,
                "set".to_string(),
                "channel".to_string(),
                channel.to_string(),
            ],
            QUICK_TIMEOUT,
            "set monitor channel",
        )?;
    }
    journal.phase = "monitor".to_string();
    journal.channel = Some(channel);
    write_journal(host, run_dir, &journal)?;
    let data = state_data(
        &journal,
        host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")),
    );
    Ok(response_ok(verb, data))
}

fn cap_flag_list(caps: &[&str]) -> Result<String, AppError> {
    let mut names = Vec::new();
    for cap in caps {
        let name = match *cap {
            "NET_ADMIN" => "net_admin",
            "NET_RAW" => "net_raw",
            "NET_BIND_SERVICE" => "net_bind_service",
            other => return Err(AppError::invalid(format!("unknown capability: {other}"))),
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        return Err(AppError::invalid("at least one capability is required"));
    }
    Ok(names.join(","))
}

fn tool_command(
    host: &dyn Host,
    journal: &Journal,
    tool: &str,
    tool_args: &[String],
    caps: &[&str],
    uid: u32,
    gid: u32,
) -> Result<(String, Vec<String>), AppError> {
    let tool_path = host.resolve_tool(tool)?;
    let setpriv = host.resolve_tool("setpriv")?;
    let cap_list = cap_flag_list(caps)?;
    let positive: String = cap_list
        .split(',')
        .map(|cap| format!("+{cap}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut args = vec![
        "--reuid".to_string(),
        uid.to_string(),
        "--regid".to_string(),
        gid.to_string(),
        "--clear-groups".to_string(),
        "--inh-caps".to_string(),
        positive.clone(),
        "--ambient-caps".to_string(),
        positive.clone(),
        "--bounding-set".to_string(),
        format!("-all,{positive}"),
        tool_path,
    ];
    args.extend(tool_args.iter().cloned());
    if journal.shared {
        Ok((setpriv, args))
    } else {
        let mut wrapped = vec![
            "netns".to_string(),
            "exec".to_string(),
            ATTACK_NAMESPACE.to_string(),
            setpriv,
        ];
        wrapped.extend(args);
        Ok(("ip".to_string(), wrapped))
    }
}

fn session_iface(journal: &Journal) -> Result<String, AppError> {
    if journal.shared {
        journal.monitor_iface.clone().ok_or_else(|| {
            AppError::invalid("monitor mode has not been enabled on the shared adapter")
        })
    } else {
        Ok(journal.iface.clone())
    }
}

fn scan_network(
    host: &dyn Host,
    run_dir: &Path,
    uid: u32,
    gid: u32,
) -> Result<HelperResponse, AppError> {
    let verb = "netns.scan";
    let journal =
        read_journal(host, run_dir)?.ok_or_else(|| AppError::invalid("no active WiFi session"))?;
    ensure_regulatory(host, &journal)?;
    if !journal.shared && journal.phase != "isolated" {
        return Err(AppError::invalid(
            "scan needs the managed interface; start a new session after monitor use",
        ));
    }
    let args = vec!["dev".to_string(), journal.iface.clone(), "scan".to_string()];
    let (binary, full_args) = tool_command(host, &journal, "iw", &args, &["NET_ADMIN"], uid, gid)?;
    let output = host.run(&binary, &full_args, Duration::from_secs(25))?;
    Ok(response_command(verb, output, serde_json::Value::Null))
}

fn probe_injection(
    host: &dyn Host,
    run_dir: &Path,
    uid: u32,
    gid: u32,
) -> Result<HelperResponse, AppError> {
    let verb = "netns.probe";
    let mut journal =
        read_journal(host, run_dir)?.ok_or_else(|| AppError::invalid("no active WiFi session"))?;
    ensure_regulatory(host, &journal)?;
    if journal.phase != "monitor" {
        return Err(AppError::invalid(
            "enable monitor mode before probing injection",
        ));
    }
    let iface = session_iface(&journal)?;
    let args = vec!["--test".to_string(), iface];
    let (binary, full_args) = tool_command(
        host,
        &journal,
        "aireplay-ng",
        &args,
        &["NET_RAW", "NET_ADMIN"],
        uid,
        gid,
    )?;
    let output = host.run_graceful(&binary, &full_args, Duration::from_secs(12), CAPTURE_GRACE)?;
    let combined = format!("{}\n{}", output.stdout, output.stderr).to_ascii_lowercase();
    let proven = combined.contains("injection is working")
        || combined.contains("injection test passed")
        || combined.contains("injection is possible");
    journal.injection_proven = proven;
    write_journal(host, run_dir, &journal)?;
    let mut response = response_ok(
        verb,
        state_data(
            &journal,
            host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")),
        ),
    );
    response.stdout = Some(output.stdout);
    response.stderr = Some(output.stderr);
    response.exit_code = output.exit_code;
    response.timed_out = Some(output.timed_out);
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::collapsible_if)]
fn capture_packets(
    host: &dyn Host,
    run_dir: &Path,
    uid: u32,
    gid: u32,
    prefix: &str,
    bssid: Option<&str>,
    duration_ms: u64,
) -> Result<HelperResponse, AppError> {
    let verb = "netns.capture";
    validate_capture_prefix(prefix).map_err(AppError::invalid)?;
    validate_duration(duration_ms).map_err(AppError::invalid)?;
    let bssid = bssid
        .map(validate_bssid)
        .transpose()
        .map_err(AppError::invalid)?;
    let journal =
        read_journal(host, run_dir)?.ok_or_else(|| AppError::invalid("no active WiFi session"))?;
    ensure_regulatory(host, &journal)?;
    if journal.phase != "monitor" {
        return Err(AppError::invalid("capture requires monitor mode"));
    }
    let channel = journal
        .channel
        .ok_or_else(|| AppError::invalid("monitor channel is not set"))?;
    let iface = session_iface(&journal)?;
    if let Some(parent) = Path::new(prefix).parent() {
        if !host.exists(&parent.display().to_string()) {
            return Err(AppError::invalid("capture output directory does not exist"));
        }
    }
    let mut args = vec![
        "--write".to_string(),
        prefix.to_string(),
        "--output-format".to_string(),
        "pcap,csv".to_string(),
        "--update".to_string(),
        "1".to_string(),
        "--channel".to_string(),
        channel.to_string(),
    ];
    if let Some(bssid) = bssid {
        args.push("--bssid".to_string());
        args.push(bssid);
    }
    args.push(iface);
    let (binary, full_args) = tool_command(
        host,
        &journal,
        "airodump-ng",
        &args,
        &["NET_RAW", "NET_ADMIN"],
        uid,
        gid,
    )?;
    let output = host.run_graceful(
        &binary,
        &full_args,
        Duration::from_millis(duration_ms),
        CAPTURE_GRACE,
    )?;
    let data = serde_json::json!({ "timedOut": output.timed_out });
    Ok(response_command(verb, output, data))
}

#[allow(clippy::too_many_arguments)]
fn deauth_target(
    host: &dyn Host,
    run_dir: &Path,
    uid: u32,
    gid: u32,
    bssid: &str,
    client: Option<&str>,
    count: u32,
    broadcast: bool,
    channel: u32,
) -> Result<HelperResponse, AppError> {
    let verb = "netns.deauth";
    let (bssid, client) =
        validate_deauth(bssid, client, count, broadcast).map_err(AppError::invalid)?;
    if !valid_channel(channel) {
        return Err(AppError::invalid("channel must be between 1 and 233"));
    }
    let journal =
        read_journal(host, run_dir)?.ok_or_else(|| AppError::invalid("no active WiFi session"))?;
    ensure_regulatory(host, &journal)?;
    if journal.phase != "monitor" {
        return Err(AppError::invalid("deauth requires monitor mode"));
    }
    if !journal.injection_proven {
        return Err(AppError::invalid(
            "deauth requires a passing injection probe",
        ));
    }
    if journal.channel != Some(channel) {
        return Err(AppError::invalid(
            "deauth channel must match the monitor channel",
        ));
    }
    let iface = session_iface(&journal)?;
    let mut args = vec![
        "--deauth".to_string(),
        count.to_string(),
        "-a".to_string(),
        bssid,
    ];
    if let Some(client) = client {
        args.push("-c".to_string());
        args.push(client);
    }
    args.push(iface);
    let (binary, full_args) = tool_command(
        host,
        &journal,
        "aireplay-ng",
        &args,
        &["NET_RAW", "NET_ADMIN"],
        uid,
        gid,
    )?;
    let output = host.run(&binary, &full_args, Duration::from_secs(30))?;
    Ok(response_command(verb, output, serde_json::Value::Null))
}

fn run_wps(
    host: &dyn Host,
    run_dir: &Path,
    uid: u32,
    gid: u32,
    bssid: &str,
    channel: u32,
    duration_ms: u64,
) -> Result<HelperResponse, AppError> {
    let verb = "netns.wps";
    let bssid = validate_bssid(bssid).map_err(AppError::invalid)?;
    if !valid_channel(channel) {
        return Err(AppError::invalid("channel must be between 1 and 233"));
    }
    validate_duration(duration_ms).map_err(AppError::invalid)?;
    let journal =
        read_journal(host, run_dir)?.ok_or_else(|| AppError::invalid("no active WiFi session"))?;
    ensure_regulatory(host, &journal)?;
    if journal.phase != "monitor" {
        return Err(AppError::invalid("WPS requires monitor mode"));
    }
    if !journal.injection_proven {
        return Err(AppError::invalid("WPS requires a passing injection probe"));
    }
    if journal.channel != Some(channel) {
        return Err(AppError::invalid(
            "WPS channel must match the monitor channel",
        ));
    }
    let iface = session_iface(&journal)?;
    let args = vec![
        "-i".to_string(),
        iface,
        "-b".to_string(),
        bssid,
        "-c".to_string(),
        channel.to_string(),
        "-K".to_string(),
        "1".to_string(),
        "-vv".to_string(),
    ];
    let (binary, full_args) = tool_command(
        host,
        &journal,
        "reaver",
        &args,
        &["NET_RAW", "NET_ADMIN"],
        uid,
        gid,
    )?;
    let output = host.run_graceful(
        &binary,
        &full_args,
        Duration::from_millis(duration_ms),
        CAPTURE_GRACE,
    )?;
    let data = serde_json::json!({ "timedOut": output.timed_out });
    Ok(response_command(verb, output, data))
}

fn change_mac(host: &dyn Host, run_dir: &Path, mac: &str) -> Result<HelperResponse, AppError> {
    let verb = "netns.mac";
    let mac = normalize_mac(mac).ok_or_else(|| AppError::invalid("MAC address is invalid"))?;
    if !is_unicast_mac(&mac) {
        return Err(AppError::invalid(
            "MAC address must be a unicast non-zero address",
        ));
    }
    let mut journal =
        read_journal(host, run_dir)?.ok_or_else(|| AppError::invalid("no active WiFi session"))?;
    ensure_regulatory(host, &journal)?;
    if journal.shared {
        let caps = capability_matrix(
            true,
            journal.monitor_available,
            journal.injection_proven,
            false,
        );
        if !shared_mac_change_allowed(true, &caps) {
            return Err(AppError::invalid(
                "shared adapter MAC change requires a proven monitor and injection probe",
            ));
        }
        if journal.nm_managed {
            run_required(
                host,
                "nmcli",
                &[
                    "device".to_string(),
                    "set".to_string(),
                    journal.iface.clone(),
                    "managed".to_string(),
                    "no".to_string(),
                ],
                QUICK_TIMEOUT,
                "NetworkManager unmanage before MAC change",
            )?;
        }
        run_required(
            host,
            "ip",
            &[
                "link".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "down".to_string(),
            ],
            QUICK_TIMEOUT,
            "bring interface down",
        )?;
        run_required(
            host,
            "ip",
            &[
                "link".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "address".to_string(),
                mac.clone(),
            ],
            QUICK_TIMEOUT,
            "set MAC address",
        )?;
        if journal.was_up || journal.nm_was_connected {
            run_required(
                host,
                "ip",
                &[
                    "link".to_string(),
                    "set".to_string(),
                    journal.iface.clone(),
                    "up".to_string(),
                ],
                QUICK_TIMEOUT,
                "bring interface up",
            )?;
        }
    } else {
        let iface = journal.iface.clone();
        let netns = |args: Vec<String>| {
            let mut full = vec![
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
            ];
            full.extend(args);
            full
        };
        run_required(
            host,
            "ip",
            &netns(vec![
                "ip".to_string(),
                "link".to_string(),
                "set".to_string(),
                iface.clone(),
                "down".to_string(),
            ]),
            QUICK_TIMEOUT,
            "bring monitor interface down",
        )?;
        run_required(
            host,
            "ip",
            &netns(vec![
                "ip".to_string(),
                "link".to_string(),
                "set".to_string(),
                iface.clone(),
                "address".to_string(),
                mac,
            ]),
            QUICK_TIMEOUT,
            "set MAC address",
        )?;
        run_required(
            host,
            "ip",
            &netns(vec![
                "ip".to_string(),
                "link".to_string(),
                "set".to_string(),
                iface.clone(),
                "up".to_string(),
            ]),
            QUICK_TIMEOUT,
            "bring monitor interface up",
        )?;
        if journal.phase == "monitor"
            && let Some(channel) = journal.channel
        {
            run_required(
                host,
                "ip",
                &netns(vec![
                    "iw".to_string(),
                    "dev".to_string(),
                    iface,
                    "set".to_string(),
                    "channel".to_string(),
                    channel.to_string(),
                ]),
                QUICK_TIMEOUT,
                "restore monitor channel",
            )?;
        }
    }
    journal.mac_changed = true;
    write_journal(host, run_dir, &journal)?;
    Ok(response_ok(
        verb,
        state_data(
            &journal,
            host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")),
        ),
    ))
}

fn stop_session(
    host: &dyn Host,
    run_dir: &Path,
    recovered: bool,
) -> Result<HelperResponse, AppError> {
    let verb = if recovered {
        "netns.recover"
    } else {
        "netns.stop"
    };
    let Some(journal) = read_journal(host, run_dir)? else {
        if recovered {
            return recover_stale_namespace(host, run_dir, verb);
        }
        return Ok(response_ok(verb, host_state_data(host)));
    };
    let mut errors: Vec<String> = Vec::new();
    if journal.shared {
        cleanup_shared(host, &journal, &mut errors);
    } else {
        cleanup_isolated(host, &journal, &mut errors);
    }
    if let (Some(previous), Some(current)) =
        (journal.reg_country.as_deref(), current_reg_country(host))
        && previous != current
        && previous.len() == 2
        && previous != "00"
    {
        match host.run(
            "iw",
            &["reg".to_string(), "set".to_string(), previous.to_string()],
            QUICK_TIMEOUT,
        ) {
            Ok(output) if output.exit_code == Some(0) => {}
            Ok(output) => errors.push(format!(
                "regulatory restore failed: {}",
                compact_error(&output.stderr, &output.stdout)
            )),
            Err(error) => errors.push(format!("regulatory restore failed: {}", error.message)),
        }
    }
    let routes = default_routes(host);
    let internal_intact = journal
        .internal_default_iface
        .as_ref()
        .is_none_or(|iface| routes.contains(iface));
    if errors.is_empty() {
        let _ = host.remove_file(&journal_path(run_dir).display().to_string());
        let mut data = host_state_data(host);
        if let Some(object) = data.as_object_mut() {
            object.insert("recovered".to_string(), serde_json::Value::Bool(recovered));
            object.insert(
                "internalDefaultIntact".to_string(),
                serde_json::Value::Bool(internal_intact),
            );
        }
        Ok(response_ok(verb, data))
    } else {
        Err(AppError::new(errors.join("; ")))
    }
}

fn current_reg_country(host: &dyn Host) -> Option<String> {
    host.run("iw", &["reg".to_string(), "get".to_string()], QUICK_TIMEOUT)
        .ok()
        .and_then(|output| parse_reg_country(&output.stdout))
}

#[allow(clippy::collapsible_if)]
fn cleanup_shared(host: &dyn Host, journal: &Journal, errors: &mut Vec<String>) {
    if let Some(monitor) = &journal.monitor_iface {
        let _ = host.run(
            "ip",
            &[
                "link".to_string(),
                "set".to_string(),
                monitor.clone(),
                "down".to_string(),
            ],
            QUICK_TIMEOUT,
        );
        let _ = host.run(
            "iw",
            &["dev".to_string(), monitor.clone(), "del".to_string()],
            QUICK_TIMEOUT,
        );
    }
    if journal.mac_changed {
        if let Err(error) = run_required(
            host,
            "ip",
            &[
                "link".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "down".to_string(),
            ],
            QUICK_TIMEOUT,
            "bring shared interface down",
        ) {
            errors.push(error.message);
        }
        if let Err(error) = run_required(
            host,
            "ip",
            &[
                "link".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "address".to_string(),
                journal.original_mac.clone(),
            ],
            QUICK_TIMEOUT,
            "restore original MAC",
        ) {
            errors.push(error.message);
        }
        if journal.was_up || journal.nm_was_connected {
            if let Err(error) = run_required(
                host,
                "ip",
                &[
                    "link".to_string(),
                    "set".to_string(),
                    journal.iface.clone(),
                    "up".to_string(),
                ],
                QUICK_TIMEOUT,
                "restore shared link",
            ) {
                errors.push(error.message);
            }
        }
    }
    if journal.nm_managed || journal.mac_changed {
        if let Err(error) = run_required(
            host,
            "nmcli",
            &[
                "device".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "managed".to_string(),
                "yes".to_string(),
            ],
            QUICK_TIMEOUT,
            "NetworkManager handback",
        ) {
            errors.push(error.message);
        }
        if journal.nm_was_connected
            && let Some(connection) = &journal.nm_connection
        {
            if let Err(error) = run_required(
                host,
                "nmcli",
                &[
                    "connection".to_string(),
                    "up".to_string(),
                    connection.clone(),
                ],
                Duration::from_secs(15),
                "reconnect shared adapter",
            ) {
                errors.push(error.message);
            }
        }
    }
    if journal.rfkill_unblocked
        && let Some(index) = journal.rfkill_index
    {
        let _ = host.run(
            "rfkill",
            &["block".to_string(), index.to_string()],
            QUICK_TIMEOUT,
        );
    }
}

#[allow(clippy::collapsible_if)]
fn cleanup_isolated(host: &dyn Host, journal: &Journal, errors: &mut Vec<String>) {
    if let Ok(output) = host.run(
        "ip",
        &[
            "netns".to_string(),
            "pids".to_string(),
            ATTACK_NAMESPACE.to_string(),
        ],
        QUICK_TIMEOUT,
    ) {
        for line in output.stdout.lines() {
            if let Ok(pid) = line.trim().parse::<i32>()
                && pid > 1
            {
                let _ = host.kill(pid);
            }
        }
    }
    if host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")) {
        let _ = host.run(
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "ip".to_string(),
                "link".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "down".to_string(),
            ],
            QUICK_TIMEOUT,
        );
        if let Err(error) = run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "iw".to_string(),
                "dev".to_string(),
                journal.iface.clone(),
                "set".to_string(),
                "type".to_string(),
                "managed".to_string(),
            ],
            QUICK_TIMEOUT,
            "restore managed type inside namespace",
        ) {
            errors.push(error.message);
        }
        if journal.mac_changed {
            let _ = host.run(
                "ip",
                &[
                    "netns".to_string(),
                    "exec".to_string(),
                    ATTACK_NAMESPACE.to_string(),
                    "ip".to_string(),
                    "link".to_string(),
                    "set".to_string(),
                    journal.iface.clone(),
                    "address".to_string(),
                    journal.original_mac.clone(),
                ],
                QUICK_TIMEOUT,
            );
        }
        let moved = host.run(
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "iw".to_string(),
                "phy".to_string(),
                journal.adapter.phy.clone(),
                "set".to_string(),
                "netns".to_string(),
                "1".to_string(),
            ],
            QUICK_TIMEOUT,
        );
        match moved {
            Ok(output) if output.exit_code == Some(0) => {}
            Ok(output) => errors.push(format!(
                "move wiphy back failed: {}",
                compact_error(&output.stderr, &output.stdout)
            )),
            Err(error) => errors.push(format!("move wiphy back failed: {}", error.message)),
        }
        if let Err(error) = run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "del".to_string(),
                ATTACK_NAMESPACE.to_string(),
            ],
            QUICK_TIMEOUT,
            "delete attack namespace",
        ) {
            errors.push(error.message);
        }
    }
    if host.exists(&format!("/sys/class/net/{}", journal.iface)) {
        let iface = &journal.iface;
        let _ = host.run(
            "ip",
            &[
                "link".to_string(),
                "set".to_string(),
                iface.clone(),
                "down".to_string(),
            ],
            QUICK_TIMEOUT,
        );
        if let Err(error) = run_required(
            host,
            "iw",
            &[
                "dev".to_string(),
                iface.clone(),
                "set".to_string(),
                "type".to_string(),
                "managed".to_string(),
            ],
            QUICK_TIMEOUT,
            "restore managed type",
        ) {
            errors.push(error.message);
        }
        let current_mac = host
            .read(&format!("/sys/class/net/{iface}/address"))
            .ok()
            .and_then(|value| normalize_mac(&value));
        if journal.mac_changed || current_mac.as_deref() != Some(journal.original_mac.as_str()) {
            if let Err(error) = run_required(
                host,
                "ip",
                &[
                    "link".to_string(),
                    "set".to_string(),
                    iface.clone(),
                    "address".to_string(),
                    journal.original_mac.clone(),
                ],
                QUICK_TIMEOUT,
                "restore original MAC",
            ) {
                errors.push(error.message);
            }
        }
        if journal.was_up {
            let _ = host.run(
                "ip",
                &[
                    "link".to_string(),
                    "set".to_string(),
                    iface.clone(),
                    "up".to_string(),
                ],
                QUICK_TIMEOUT,
            );
        }
    }
    if journal.nm_unmanaged {
        if let Err(error) = run_required(
            host,
            "nmcli",
            &[
                "device".to_string(),
                "set".to_string(),
                journal.iface.clone(),
                "managed".to_string(),
                "yes".to_string(),
            ],
            QUICK_TIMEOUT,
            "NetworkManager handback",
        ) {
            errors.push(error.message);
        }
        if journal.nm_was_connected
            && let Some(connection) = &journal.nm_connection
        {
            if let Err(error) = run_required(
                host,
                "nmcli",
                &[
                    "connection".to_string(),
                    "up".to_string(),
                    connection.clone(),
                ],
                Duration::from_secs(15),
                "reconnect adapter",
            ) {
                errors.push(error.message);
            }
        }
    }
    if journal.rfkill_unblocked
        && let Some(index) = journal.rfkill_index
    {
        let _ = host.run(
            "rfkill",
            &["block".to_string(), index.to_string()],
            QUICK_TIMEOUT,
        );
    }
}

fn recover_session(host: &dyn Host, run_dir: &Path) -> Result<HelperResponse, AppError> {
    if read_journal(host, run_dir)?.is_some() {
        return stop_session(host, run_dir, true);
    }
    recover_stale_namespace(host, run_dir, "netns.recover")
}

fn recover_stale_namespace(
    host: &dyn Host,
    _run_dir: &Path,
    verb: &str,
) -> Result<HelperResponse, AppError> {
    if !host.exists(&format!("/run/netns/{ATTACK_NAMESPACE}")) {
        let mut data = host_state_data(host);
        if let Some(object) = data.as_object_mut() {
            object.insert("recovered".to_string(), serde_json::Value::Bool(false));
            object.insert(
                "internalDefaultIntact".to_string(),
                serde_json::Value::Bool(true),
            );
        }
        return Ok(response_ok(verb, data));
    }
    if let Ok(output) = host.run(
        "ip",
        &[
            "netns".to_string(),
            "pids".to_string(),
            ATTACK_NAMESPACE.to_string(),
        ],
        QUICK_TIMEOUT,
    ) {
        for line in output.stdout.lines() {
            if let Ok(pid) = line.trim().parse::<i32>()
                && pid > 1
            {
                let _ = host.kill(pid);
            }
        }
    }
    let phys = host.run(
        "ip",
        &[
            "netns".to_string(),
            "exec".to_string(),
            ATTACK_NAMESPACE.to_string(),
            "iw".to_string(),
            "phy".to_string(),
        ],
        QUICK_TIMEOUT,
    )?;
    for line in phys.stdout.lines() {
        let trimmed = line.trim();
        let Some(phy) = trimmed.strip_prefix("Wiphy ") else {
            continue;
        };
        let phy = phy.split_whitespace().next().unwrap_or("");
        if phy.is_empty() {
            continue;
        }
        let device = host
            .read_link(&format!("/sys/class/ieee80211/{phy}/device"))?
            .unwrap_or_default();
        if usb_path_from_device_path(&device).is_none() {
            return Err(AppError::new(format!(
                "stale namespace contains a non-USB phy ({phy}); manual recovery required"
            )));
        }
        run_required(
            host,
            "ip",
            &[
                "netns".to_string(),
                "exec".to_string(),
                ATTACK_NAMESPACE.to_string(),
                "iw".to_string(),
                "phy".to_string(),
                phy.to_string(),
                "set".to_string(),
                "netns".to_string(),
                "1".to_string(),
            ],
            QUICK_TIMEOUT,
            "return stale wiphy to host",
        )?;
    }
    run_required(
        host,
        "ip",
        &[
            "netns".to_string(),
            "del".to_string(),
            ATTACK_NAMESPACE.to_string(),
        ],
        QUICK_TIMEOUT,
        "delete stale namespace",
    )?;
    let mut data = host_state_data(host);
    if let Some(object) = data.as_object_mut() {
        object.insert("recovered".to_string(), serde_json::Value::Bool(true));
        object.insert(
            "internalDefaultIntact".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    Ok(response_ok(verb, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeHost {
        files: Mutex<HashMap<String, String>>,
        links: Mutex<HashMap<String, String>>,
        dirs: Mutex<HashSet<String>>,
        paths: Mutex<HashSet<String>>,
        responses: Mutex<Vec<(Vec<String>, CommandOutput)>>,
        commands: Mutex<Vec<Vec<String>>>,
        killed: Mutex<Vec<i32>>,
        uid: u32,
        gid: u32,
    }

    impl FakeHost {
        fn new() -> Self {
            Self {
                uid: 1000,
                gid: 1000,
                ..Self::default()
            }
        }
        fn file(&self, path: &str, content: &str) {
            self.files
                .lock()
                .expect("files")
                .insert(path.to_string(), content.to_string());
            self.paths.lock().expect("paths").insert(path.to_string());
        }
        fn link(&self, path: &str, target: &str) {
            self.links
                .lock()
                .expect("links")
                .insert(path.to_string(), target.to_string());
            self.paths.lock().expect("paths").insert(path.to_string());
        }
        fn path(&self, path: &str) {
            self.paths.lock().expect("paths").insert(path.to_string());
        }
        fn response(&self, needle: &[&str], stdout: &str, exit_code: i32) {
            self.responses.lock().expect("responses").push((
                needle.iter().map(|value| (*value).to_string()).collect(),
                CommandOutput {
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                    exit_code: Some(exit_code),
                    timed_out: false,
                },
            ));
        }
        fn response_timeout(&self, needle: &[&str], stdout: &str) {
            self.responses.lock().expect("responses").push((
                needle.iter().map(|value| (*value).to_string()).collect(),
                CommandOutput {
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                    exit_code: None,
                    timed_out: true,
                },
            ));
        }
        fn commands(&self) -> Vec<Vec<String>> {
            self.commands.lock().expect("commands").clone()
        }
        fn command_text(&self) -> String {
            self.commands()
                .iter()
                .map(|line| line.join(" "))
                .collect::<Vec<_>>()
                .join("\n")
        }
        fn has_command(&self, parts: &[&str]) -> bool {
            self.commands().iter().any(|line| {
                parts.iter().all(|part| {
                    line.iter()
                        .any(|arg| arg == part || arg.rsplit('/').next() == Some(*part))
                })
            })
        }
    }

    impl Host for FakeHost {
        fn run(
            &self,
            binary: &str,
            args: &[String],
            _timeout: Duration,
        ) -> Result<CommandOutput, AppError> {
            let mut line = vec![binary.to_string()];
            line.extend(args.iter().cloned());
            self.commands.lock().expect("commands").push(line.clone());
            let ns_path = format!("/run/netns/{ATTACK_NAMESPACE}");
            if line.iter().any(|arg| arg == "netns") && line.iter().any(|arg| arg == "add") {
                self.paths.lock().expect("paths").insert(ns_path.clone());
            }
            if line.iter().any(|arg| arg == "netns") && line.iter().any(|arg| arg == "del") {
                self.paths.lock().expect("paths").remove(&ns_path);
            }
            let responses = self.responses.lock().expect("responses");
            for (needle, output) in responses.iter().rev() {
                if needle
                    .iter()
                    .all(|part| line.iter().any(|arg| arg.contains(part)))
                {
                    return Ok(output.clone());
                }
            }
            Ok(CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: Some(0),
                timed_out: false,
            })
        }
        fn run_graceful(
            &self,
            binary: &str,
            args: &[String],
            timeout: Duration,
            _grace: Duration,
        ) -> Result<CommandOutput, AppError> {
            self.run(binary, args, timeout)
        }
        fn resolve_tool(&self, name: &str) -> Result<String, AppError> {
            Ok(format!("/usr/bin/{name}"))
        }
        fn read(&self, path: &str) -> Result<String, AppError> {
            self.files
                .lock()
                .expect("files")
                .get(path)
                .cloned()
                .ok_or_else(|| AppError::new(format!("missing file {path}")))
        }
        fn read_link(&self, path: &str) -> Result<Option<String>, AppError> {
            Ok(self.links.lock().expect("links").get(path).cloned())
        }
        fn list_dir(&self, path: &str) -> Result<Vec<String>, AppError> {
            if path != "/sys/class/net" {
                return Ok(Vec::new());
            }
            let mut names: HashSet<String> = HashSet::new();
            for key in self.files.lock().expect("files").keys() {
                if let Some(rest) = key.strip_prefix("/sys/class/net/")
                    && let Some(name) = rest.split('/').next()
                {
                    names.insert(name.to_string());
                }
            }
            let mut names: Vec<String> = names.into_iter().collect();
            names.sort();
            Ok(names)
        }
        fn exists(&self, path: &str) -> bool {
            if self.paths.lock().expect("paths").contains(path) {
                return true;
            }
            self.files.lock().expect("files").contains_key(path)
                || self.links.lock().expect("links").contains_key(path)
                || self.dirs.lock().expect("dirs").contains(path)
        }
        fn write_private(&self, path: &str, bytes: &[u8]) -> Result<(), AppError> {
            self.files.lock().expect("files").insert(
                path.to_string(),
                String::from_utf8_lossy(bytes).into_owned(),
            );
            self.paths.lock().expect("paths").insert(path.to_string());
            Ok(())
        }
        fn append_private(&self, path: &str, bytes: &[u8]) -> Result<(), AppError> {
            let mut files = self.files.lock().expect("files");
            files
                .entry(path.to_string())
                .or_default()
                .push_str(&String::from_utf8_lossy(bytes));
            Ok(())
        }
        fn create_private_dir(&self, path: &str) -> Result<(), AppError> {
            self.dirs.lock().expect("dirs").insert(path.to_string());
            self.paths.lock().expect("paths").insert(path.to_string());
            Ok(())
        }
        fn remove_file(&self, path: &str) -> Result<(), AppError> {
            self.files.lock().expect("files").remove(path);
            self.paths.lock().expect("paths").remove(path);
            Ok(())
        }
        fn uid_gid(&self) -> Result<(u32, u32), AppError> {
            Ok((self.uid, self.gid))
        }
        fn kill(&self, pid: i32) -> Result<(), AppError> {
            self.killed.lock().expect("killed").push(pid);
            Ok(())
        }
    }

    fn base_io() -> FakeHost {
        let host = FakeHost::new();
        host.file(
            "/proc/net/route",
            "Iface\tDestination\tGateway\tFlags\nwlo1\t00000000\t0101A8C0\t0003\n",
        );
        host.file("/sys/class/net/wlo1/phy80211/name", "phy1\n");
        host.file("/sys/class/net/wlo1/address", "cc:47:40:5a:00:1a\n");
        host.link(
            "/sys/class/net/wlo1/device",
            "/sys/devices/pci0000:00/0000:02:00.0",
        );
        host.file("/sys/class/net/wlo1/device/uevent", "DRIVER=rtw89\n");
        host.file("/sys/class/net/wlo1/operstate", "up\n");
        host.file("/sys/class/net/wlan1/phy80211/name", "phy0\n");
        host.file("/sys/class/net/wlan1/address", "02:00:00:00:00:01\n");
        host.link(
            "/sys/class/net/wlan1/device",
            "/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0",
        );
        host.file("/sys/class/net/wlan1/device/uevent", "DRIVER=mt76x2u\n");
        host.file("/sys/class/net/wlan1/operstate", "down\n");
        host.file("/sys/class/net/wlan1/flags", "0x1003\n");
        host.file("/sys/class/net/wlan1/phy80211/name", "phy0\n");
        host.path("/run/crucible");
        host.response(&["phy", "phy0", "info"], "Wiphy phy0\n\tSupported interface modes:\n\t\t * managed\n\t\t * monitor\n\tSupported commands:\n\t\t * set_wiphy_netns\n", 0);
        host.response(
            &["ethtool", "-P", "wlan1"],
            "Permanent address: 00:c0:ca:00:00:01\n",
            0,
        );
        host.response(
            &["nmcli", "device", "status"],
            "wlo1:connected:Home WiFi\nwlan1:disconnected:\n",
            0,
        );
        host.response(
            &["nmcli", "-t", "-f", "DEVICE,STATE,CONNECTION"],
            "wlo1:connected:Home WiFi\nwlan1:disconnected:\n",
            0,
        );
        host.response(&["rfkill", "list"], "0: hci0: Bluetooth\n\tSoft blocked: no\n\tHard blocked: no\n1: phy1: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no\n2: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no\n", 0);
        host.response(&["iw", "reg", "get"], "global\ncountry PT: DFS-ETSI\n", 0);
        host.response(
            &["iw", "dev"],
            "phy#0\n\tInterface wlan1\n\t\ttype monitor\n",
            0,
        );
        host.response(
            &["iw", "dev", "wlan1", "info"],
            "Interface wlan1\n\ttype managed\n",
            0,
        );
        host.response(&["iw", "dev", "wlan1", "scan"], "BSS 02:00:00:00:00:01\n\tfreq: 2437\n\tsignal: -42 dBm\n\tcapability: ESS Privacy\n\tSSID: Lab\n", 0);
        host.response(&["aireplay-ng", "--test"], "Injection is working!\n", 0);
        host.response(
            &["ip", "netns", "exec", "crucible-attack", "iw", "dev"],
            "phy#0\n\tInterface wlan1\n",
            0,
        );
        host.response(&["ip", "netns", "pids"], "", 0);
        host.response(
            &["ip", "netns", "exec", "crucible-attack", "iw", "phy"],
            "Wiphy phy0\n",
            0,
        );
        host.link(
            "/sys/class/ieee80211/phy0/device",
            "/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0",
        );
        host.path("/sys/class/net/wlan1");
        host
    }

    fn identity() -> AdapterIdentity {
        AdapterIdentity {
            mac: "00:c0:ca:00:00:01".to_string(),
            phy: "phy0".to_string(),
            usb_path: "usb2/2-1/2-1:1.0".to_string(),
        }
    }

    fn start_isolated(host: &FakeHost, run: &Path) -> HelperResponse {
        execute(
            &Request::NetnsStart {
                adapter: identity(),
                shared: false,
                shared_ack: false,
            },
            host,
            run,
        )
    }

    #[test]
    fn isolated_start_moves_whole_wiphy_with_iw_and_never_netdev_netns() {
        let host = base_io();
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run");
        let response = start_isolated(&host, &run);
        assert!(response.ok, "{:?}", response.error);
        let text = host.command_text();
        assert!(
            text.contains("iw phy phy0 set netns name crucible-attack"),
            "{text}"
        );
        assert!(!host.has_command(&["ip", "link", "set", "wlan1", "netns"]));
        assert!(host.has_command(&["ip", "link", "set", "wlan1", "down"]));
        assert!(host.has_command(&["ip", "netns", "add", "crucible-attack"]));
        let journal = read_journal(&host, &run)
            .expect("journal")
            .expect("present");
        assert_eq!(journal.phase, "isolated");
        assert!(!journal.shared);
        assert_eq!(journal.adapter.phy, "phy0");
        assert!(response.data.expect("data").get("active").is_some());
        let audit = host
            .read(&run.join("helper-audit.jsonl").display().to_string())
            .expect("audit");
        assert!(audit.contains("\"uid\":1000"));
        assert!(audit.contains("\"verb\":\"netns.start\""));
    }

    #[test]
    fn internal_and_pci_adapters_cannot_be_isolated_and_shared_needs_ack() {
        let host = base_io();
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run");
        let internal = AdapterIdentity {
            mac: "cc:47:40:5a:00:1a".to_string(),
            phy: "phy1".to_string(),
            usb_path: "pci0000:00/0000:02:00.0".to_string(),
        };
        let response = execute(
            &Request::NetnsStart {
                adapter: internal.clone(),
                shared: false,
                shared_ack: false,
            },
            &host,
            &run,
        );
        assert!(!response.ok);
        let message = response.error.unwrap_or_default();
        assert!(
            message.contains("default-route") || message.contains("protected"),
            "{message}"
        );

        let response = execute(
            &Request::NetnsStart {
                adapter: identity(),
                shared: true,
                shared_ack: false,
            },
            &host,
            &run,
        );
        assert!(!response.ok);
        assert!(
            response
                .error
                .unwrap_or_default()
                .contains("acknowledgement")
        );

        let response = execute(
            &Request::NetnsStart {
                adapter: internal,
                shared: true,
                shared_ack: true,
            },
            &host,
            &run,
        );
        assert!(response.ok, "{:?}", response.error);
        let journal = read_journal(&host, &run)
            .expect("journal")
            .expect("present");
        assert!(journal.shared);
        assert!(!host.has_command(&["ip", "netns", "add"]));
    }

    #[test]
    fn monitor_capture_probe_deauth_and_wps_are_capability_and_channel_gated() {
        let host = base_io();
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run");
        assert!(start_isolated(&host, &run).ok);
        let capture_prefix = dir.path().join("captures/hs-1").display().to_string();
        host.path(&dir.path().join("captures").display().to_string());

        let response = execute(
            &Request::NetnsCapture {
                prefix: capture_prefix.clone(),
                bssid: None,
                duration_ms: 2_000,
            },
            &host,
            &run,
        );
        assert!(!response.ok);
        assert!(response.error.unwrap_or_default().contains("monitor"));

        let response = execute(&Request::NetnsMonitor { channel: 6 }, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&["iw", "dev", "wlan1", "set", "type", "monitor"]));
        assert!(host.has_command(&["iw", "dev", "wlan1", "set", "channel", "6"]));
        let journal = read_journal(&host, &run)
            .expect("journal")
            .expect("present");
        assert_eq!(journal.phase, "monitor");
        assert_eq!(journal.channel, Some(6));

        let response = execute(
            &Request::NetnsDeauth {
                bssid: "02:00:00:00:00:01".to_string(),
                client: Some("02:00:00:00:00:02".to_string()),
                count: 3,
                broadcast: false,
                channel: 6,
            },
            &host,
            &run,
        );
        assert!(!response.ok);
        assert!(response.error.unwrap_or_default().contains("injection"));

        let response = execute(&Request::NetnsProbe, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&["aireplay-ng", "--test", "wlan1"]));
        let journal = read_journal(&host, &run)
            .expect("journal")
            .expect("present");
        assert!(journal.injection_proven);

        let response = execute(
            &Request::NetnsDeauth {
                bssid: "02:00:00:00:00:01".to_string(),
                client: None,
                count: 3,
                broadcast: false,
                channel: 6,
            },
            &host,
            &run,
        );
        assert!(!response.ok);
        assert!(response.error.unwrap_or_default().contains("broadcast"));

        let response = execute(
            &Request::NetnsDeauth {
                bssid: "02:00:00:00:00:01".to_string(),
                client: Some("02:00:00:00:00:02".to_string()),
                count: 3,
                broadcast: false,
                channel: 11,
            },
            &host,
            &run,
        );
        assert!(!response.ok);
        assert!(response.error.unwrap_or_default().contains("channel"));

        let response = execute(
            &Request::NetnsDeauth {
                bssid: "02:00:00:00:00:01".to_string(),
                client: Some("02:00:00:00:00:02".to_string()),
                count: 3,
                broadcast: false,
                channel: 6,
            },
            &host,
            &run,
        );
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&[
            "aireplay-ng",
            "--deauth",
            "3",
            "-a",
            "02:00:00:00:00:01",
            "-c",
            "02:00:00:00:00:02",
            "wlan1"
        ]));

        host.response_timeout(&["airodump-ng"], "");
        let response = execute(
            &Request::NetnsCapture {
                prefix: capture_prefix.clone(),
                bssid: Some("02:00:00:00:00:01".to_string()),
                duration_ms: 2_000,
            },
            &host,
            &run,
        );
        assert!(response.ok, "{:?}", response.error);
        assert!(response.timed_out.unwrap_or(false));
        assert!(host.has_command(&[
            "airodump-ng",
            "--write",
            &capture_prefix,
            "--output-format",
            "pcap,csv",
            "--update",
            "1",
            "--channel",
            "6",
            "--bssid",
            "02:00:00:00:00:01",
            "wlan1"
        ]));
        let airodump_cmd = host
            .commands()
            .into_iter()
            .find(|line| line.iter().any(|arg| arg.ends_with("airodump-ng")))
            .expect("airodump command");
        let tool_index = airodump_cmd
            .iter()
            .position(|arg| arg.ends_with("airodump-ng"))
            .expect("tool");
        assert!(
            airodump_cmd[..tool_index]
                .windows(2)
                .any(|pair| pair[0] == "--reuid" && pair[1] == "1000")
        );
        assert!(
            airodump_cmd[..tool_index]
                .windows(2)
                .any(|pair| pair[0] == "--ambient-caps" && pair[1] == "+net_raw,+net_admin")
        );
        assert!(
            airodump_cmd[..tool_index]
                .windows(2)
                .any(|pair| pair[0] == "--bounding-set" && pair[1] == "-all,+net_raw,+net_admin")
        );

        host.response_timeout(
            &["reaver"],
            "M1/M2 received\nM3 received\nPixie Dust succeeded: vulnerable\n",
        );
        let response = execute(
            &Request::NetnsWps {
                bssid: "02:00:00:00:00:01".to_string(),
                channel: 6,
                duration_ms: 5_000,
            },
            &host,
            &run,
        );
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&[
            "reaver",
            "-i",
            "wlan1",
            "-b",
            "02:00:00:00:00:01",
            "-c",
            "6",
            "-K",
            "1",
            "-vv"
        ]));
        let text = host.command_text().to_ascii_lowercase();
        assert!(!text.contains("airmon-ng check kill"));
        assert!(
            !text.contains("wpa_supplicant") || text.contains("wpa_supplicant_test_mode_absent")
        );
    }

    #[test]
    fn stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg() {
        let host = base_io();
        host.file("/sys/class/net/wlan1/address", "00:c0:ca:00:00:01\n");
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run");
        host.response(
            &["nmcli", "-t", "-f", "DEVICE,STATE,CONNECTION"],
            "wlo1:connected:Home WiFi\nwlan1:connected:Lab WiFi\n",
            0,
        );
        host.response(
            &["rfkill", "list"],
            "2: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n",
            0,
        );
        host.response(&["iw", "reg", "get"], "global\ncountry PT: DFS-ETSI\n", 0);
        assert!(
            start_isolated(&host, &run).ok,
            "{:?}",
            start_isolated(&host, &run).error
        );
        assert!(host.has_command(&["rfkill", "unblock", "2"]));
        let response = execute(&Request::NetnsMonitor { channel: 6 }, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        host.response(
            &["iw", "dev", "wlan1", "info"],
            "Interface wlan1\n\ttype monitor\n",
            0,
        );
        let response = execute(
            &Request::NetnsMac {
                mac: "02:00:00:00:00:99".to_string(),
            },
            &host,
            &run,
        );
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&["ip", "link", "set", "wlan1", "address", "02:00:00:00:00:99"]));

        host.response(&["iw", "reg", "get"], "global\ncountry US: DFS-FCC\n", 0);
        host.response(&["ip", "netns", "pids"], "4321\n", 0);
        host.response(&["ip", "netns", "del"], "", 0);
        host.response(&["rfkill", "block", "2"], "", 0);
        let response = execute(&Request::NetnsStop, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert_eq!(*host.killed.lock().expect("killed"), vec![4321]);
        assert!(host.has_command(&["iw", "phy", "phy0", "set", "netns", "1"]));
        assert!(host.has_command(&["iw", "dev", "wlan1", "set", "type", "managed"]));
        assert!(host.has_command(&["ip", "link", "set", "wlan1", "address", "00:c0:ca:00:00:01"]));
        assert!(host.has_command(&["nmcli", "device", "set", "wlan1", "managed", "no"]));
        assert!(host.has_command(&["nmcli", "device", "set", "wlan1", "managed", "yes"]));
        assert!(host.has_command(&["nmcli", "connection", "up", "Lab WiFi"]));
        assert!(host.has_command(&["rfkill", "block", "2"]));
        assert!(host.has_command(&["iw", "reg", "set", "PT"]));
        assert!(read_journal(&host, &run).expect("journal").is_none());
        let audit = host
            .read(&run.join("helper-audit.jsonl").display().to_string())
            .expect("audit");
        assert!(audit.contains("\"verb\":\"netns.stop\""));
    }

    #[test]
    fn shared_mode_uses_transient_monitor_and_restores_primary_link() {
        let host = base_io();
        host.response(
            &["nmcli", "device", "status"],
            "wlo1:connected:Home WiFi\nwlan1:disconnected:\n",
            0,
        );
        host.response(
            &["nmcli", "-t", "-f", "DEVICE,STATE,CONNECTION"],
            "wlo1:connected:Home WiFi\nwlan1:disconnected:\n",
            0,
        );
        host.response(
            &["iw", "dev", "wlo1", "info"],
            "Interface wlo1\n\ttype managed\n",
            0,
        );
        host.response(&["iw", "dev", "wlo1", "interface", "add"], "", 0);
        host.response(&["ip", "link", "set", "crucible-mon"], "", 0);
        host.response(&["iw", "dev", "crucible-mon", "set", "channel"], "", 0);
        let shared = AdapterIdentity {
            mac: "cc:47:40:5a:00:1a".to_string(),
            phy: "phy1".to_string(),
            usb_path: "pci0000:00/0000:02:00.0".to_string(),
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run");
        let response = execute(
            &Request::NetnsStart {
                adapter: shared,
                shared: true,
                shared_ack: true,
            },
            &host,
            &run,
        );
        assert!(response.ok, "{:?}", response.error);
        assert!(!host.has_command(&["ip", "netns", "add"]));
        assert!(!host.has_command(&["nmcli", "device", "set", "wlo1", "managed", "no"]));

        let response = execute(&Request::NetnsMonitor { channel: 6 }, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&[
            "iw",
            "dev",
            "wlo1",
            "interface",
            "add",
            "crucible-mon",
            "type",
            "monitor"
        ]));
        assert!(!host.has_command(&["iw", "dev", "wlo1", "set", "type", "monitor"]));

        let response = execute(
            &Request::NetnsMac {
                mac: "02:00:00:00:00:55".to_string(),
            },
            &host,
            &run,
        );
        assert!(!response.ok);
        assert!(response.error.unwrap_or_default().contains("proven"));

        let response = execute(&Request::NetnsProbe, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&["aireplay-ng", "--test", "crucible-mon"]));

        let response = execute(
            &Request::NetnsMac {
                mac: "02:00:00:00:00:55".to_string(),
            },
            &host,
            &run,
        );
        assert!(response.ok, "{:?}", response.error);

        let response = execute(&Request::NetnsStop, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&["iw", "dev", "crucible-mon", "del"]));
        assert!(host.has_command(&["ip", "link", "set", "wlo1", "address", "cc:47:40:5a:00:1a"]));
        assert!(host.has_command(&["nmcli", "device", "set", "wlo1", "managed", "yes"]));
        assert!(host.has_command(&["nmcli", "connection", "up", "Home WiFi"]));
    }

    #[test]
    fn recovery_restores_journal_or_stale_namespace_and_refuses_protected_phy() {
        let host = base_io();
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run");
        assert!(start_isolated(&host, &run).ok);
        let response = execute(&Request::NetnsRecover, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&["iw", "phy", "phy0", "set", "netns", "1"]));
        assert!(read_journal(&host, &run).expect("journal").is_none());
        let data = response.data.expect("data");
        assert_eq!(
            data.get("recovered").and_then(|value| value.as_bool()),
            Some(true)
        );

        let stale = base_io();
        stale.path("/run/netns/crucible-attack");
        stale.response(&["ip", "netns", "pids"], "999\n", 0);
        stale.response(
            &["ip", "netns", "exec", "crucible-attack", "iw", "phy"],
            "Wiphy phy0\n",
            0,
        );
        stale.response(&["ip", "netns", "del"], "", 0);
        stale.link(
            "/sys/class/ieee80211/phy0/device",
            "/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0",
        );
        let response = execute(&Request::NetnsRecover, &stale, &run);
        assert!(response.ok, "{:?}", response.error);
        assert_eq!(*stale.killed.lock().expect("killed"), vec![999]);
        assert!(stale.has_command(&["iw", "phy", "phy0", "set", "netns", "1"]));

        let protected = base_io();
        protected.path("/run/netns/crucible-attack");
        protected.response(
            &["ip", "netns", "exec", "crucible-attack", "iw", "phy"],
            "Wiphy phy1\n",
            0,
        );
        protected.link(
            "/sys/class/ieee80211/phy1/device",
            "/sys/devices/pci0000:00/0000:02:00.0",
        );
        let response = execute(&Request::NetnsRecover, &protected, &run);
        assert!(!response.ok);
        assert!(
            response
                .error
                .unwrap_or_default()
                .contains("manual recovery")
        );
    }

    #[test]
    fn regulatory_change_is_watched_and_restored_before_operations() {
        let host = base_io();
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run");
        assert!(start_isolated(&host, &run).ok);
        host.response(&["iw", "reg", "get"], "global\ncountry US: DFS-FCC\n", 0);
        host.response(&["iw", "reg", "set", "PT"], "", 0);
        let response = execute(&Request::NetnsMonitor { channel: 6 }, &host, &run);
        assert!(response.ok, "{:?}", response.error);
        assert!(host.has_command(&["iw", "reg", "set", "PT"]));
        let journal = read_journal(&host, &run)
            .expect("journal")
            .expect("present");
        assert_eq!(journal.reg_country.as_deref(), Some("PT"));
        assert_eq!(journal.channel, Some(6));
    }

    #[test]
    fn helper_ops_reject_bad_caps_and_targets_before_commands() {
        assert!(cap_flag_list(&["NET_RAW", "SYS_ADMIN"]).is_err());
        assert!(cap_flag_list(&[]).is_err());
        assert_eq!(
            cap_flag_list(&["NET_RAW", "NET_ADMIN", "NET_RAW"]).expect("caps"),
            "net_raw,net_admin"
        );
        assert_eq!(
            cap_flag_list(&["NET_BIND_SERVICE"]).expect("bind"),
            "net_bind_service"
        );
    }

    #[test]
    fn real_host_is_not_used_by_unit_tests_and_distinct_paths_stay_under_run_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run = dir.path().join("run with space");
        assert!(journal_path(&run).starts_with(&run));
        assert!(audit_path(&run).starts_with(&run));
        let names = RealHost.list_dir("/sys/class/net").unwrap_or_default();
        assert!(names.iter().all(|name| !name.contains('/')));
    }
}

use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;

use super::scope::{self, LinkState};

pub struct LinkMonitor {
    child: Child,
    pid: i32,
}

impl LinkMonitor {
    pub fn start(
        interface: &str,
        gateway: Option<Ipv4Addr>,
        before: LinkState,
        cancelled: Arc<AtomicBool>,
    ) -> Option<Self> {
        let binary = crate::tools::locate_binary("ip")?;
        let mut command = Command::new(binary);
        command
            .args(["monitor", "link", "route"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear()
            .env("PATH", crate::command::TRUSTED_PATH)
            .env("LC_ALL", "C.UTF-8")
            .env("TERM", "dumb");
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command.spawn().ok()?;
        let pid = i32::try_from(child.id()).ok()?;
        let stdout = child.stdout.take()?;
        let interface = interface.to_string();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let Ok(line) = line else {
                    break;
                };
                if line.trim().is_empty() {
                    continue;
                }
                let after = scope::read_link_state(&interface, gateway);
                if scope::link_changed(&before, &after) {
                    cancelled.store(true, Ordering::Release);
                    break;
                }
            }
        });
        Some(Self { child, pid })
    }
}

impl Drop for LinkMonitor {
    fn drop(&mut self) {
        let _ = killpg(Pid::from_raw(self.pid), Signal::SIGKILL);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_monitor_handles_a_missing_binary_without_panicking() {
        let before = LinkState {
            interface: "test0".to_string(),
            operstate: "up".to_string(),
            carrier: Some(true),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let monitor = LinkMonitor::start("test0", before.gateway, before, Arc::clone(&cancelled));
        if crate::tools::locate_binary("ip").is_some() {
            assert!(monitor.is_some());
        }
        drop(monitor);
        assert!(!cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn dropping_the_monitor_kills_and_reaps_the_ip_process() {
        let Some(ip) = crate::tools::locate_binary("ip") else {
            return;
        };
        assert!(ip.is_file());
        let before = LinkState {
            interface: "test0".to_string(),
            operstate: "up".to_string(),
            carrier: Some(true),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let monitor = LinkMonitor::start("test0", before.gateway, before, Arc::clone(&cancelled))
            .expect("monitor starts when trusted ip exists");
        let pid = Pid::from_raw(monitor.pid);
        drop(monitor);
        assert!(
            matches!(
                nix::sys::signal::kill(pid, None),
                Err(nix::errno::Errno::ESRCH)
            ),
            "monitor child {pid} survived drop"
        );
    }
}

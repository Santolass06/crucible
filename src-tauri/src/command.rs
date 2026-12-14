use std::ffi::OsStr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use nix::sys::signal::{Signal, kill as signal_pid, killpg};
use nix::unistd::Pid;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::timeout;

use crate::error::AppError;

pub const TRUSTED_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub struct Captured {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub fn sanitize_environment(command: &mut Command) {
    command.env_clear();
    command.env("PATH", TRUSTED_PATH);
    command.env("LC_ALL", "C.UTF-8");
    command.env("TERM", "dumb");
    if let Some(home) = std::env::var_os("HOME").filter(|home| Path::new(home).is_absolute()) {
        command.env("HOME", home);
    }
}

pub fn signal_group(pid: u32, signal: Signal) -> Result<(), AppError> {
    let raw = i32::try_from(pid).map_err(|_| AppError::new("process id is out of range"))?;
    match killpg(Pid::from_raw(raw), signal) {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
        Err(error) => Err(AppError::new(format!(
            "failed to signal process group: {error}"
        ))),
    }
}

pub fn signal_process(pid: u32, signal: Signal) -> Result<(), AppError> {
    let raw = i32::try_from(pid).map_err(|_| AppError::new("process id is out of range"))?;
    match signal_pid(Pid::from_raw(raw), signal) {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
        Err(error) => Err(AppError::new(format!("failed to signal process: {error}"))),
    }
}

pub async fn capture_argv<S>(
    binary: &Path,
    args: &[S],
    patience: Duration,
    limit: usize,
) -> Result<Captured, AppError>
where
    S: AsRef<OsStr>,
{
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    sanitize_environment(&mut command);
    let mut child = command
        .spawn()
        .map_err(|error| AppError::new(format!("failed to run {}: {error}", binary.display())))?;
    let pid = child
        .id()
        .ok_or_else(|| AppError::new("process id is unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::new("stdout pipe is unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::new("stderr pipe is unavailable"))?;
    let joined = async {
        let (status, stdout, stderr) = tokio::join!(
            child.wait(),
            read_capped(stdout, limit),
            read_capped(stderr, limit)
        );
        (status, stdout, stderr)
    };
    match timeout(patience, joined).await {
        Ok((Ok(_), stdout, stderr)) => Ok(Captured { stdout, stderr }),
        Ok((Err(error), _, _)) => Err(AppError::new(format!(
            "failed to wait for {}: {error}",
            binary.display()
        ))),
        Err(_) => {
            let _ = signal_process(pid, Signal::SIGKILL);
            let _ = signal_group(pid, Signal::SIGKILL);
            let _ = child.wait().await;
            Err(AppError::new(format!(
                "{} did not finish within {} ms",
                binary.display(),
                patience.as_millis()
            )))
        }
    }
}

pub(crate) async fn read_capped<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => {
                let room = limit.saturating_sub(bytes.len());
                if room > 0 {
                    bytes.extend_from_slice(&chunk[..read.min(room)]);
                }
            }
            Err(_) => break,
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn capped_reader_drains_overflow_and_keeps_the_prefix() {
        let data = vec![b'x'; 100_000];
        let captured = read_capped(&data[..], 1024).await;
        assert_eq!(captured.len(), 1024);
        assert!(captured.iter().all(|byte| *byte == b'x'));
    }

    #[tokio::test]
    async fn capture_uses_a_deterministic_scrubbed_environment() {
        let env = which::which("env").expect("env binary");
        let captured = capture_argv(&env, &[] as &[&str], Duration::from_secs(5), 64 * 1024)
            .await
            .expect("capture env");
        let text = String::from_utf8_lossy(&captured.stdout);
        assert!(text.lines().any(|line| line == "LC_ALL=C.UTF-8"));
        assert!(
            text.lines()
                .any(|line| line.starts_with("PATH=/usr/local/sbin:"))
        );
        assert!(!text.lines().any(|line| line.starts_with("LD_PRELOAD=")));
    }
}

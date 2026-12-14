use std::ffi::OsStr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::timeout;

use crate::error::AppError;

pub struct Captured {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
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
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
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

async fn read_capped<R: AsyncRead + Unpin>(reader: R, limit: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut limited = reader.take(u64::try_from(limit).unwrap_or(u64::MAX));
    let _ = limited.read_to_end(&mut bytes).await;
    bytes
}

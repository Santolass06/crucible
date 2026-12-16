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

#[derive(Debug)]
pub struct Captured {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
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
    capture_argv_with_env(binary, args, &[], patience, limit).await
}

pub async fn capture_argv_with_env<S>(
    binary: &Path,
    args: &[S],
    envs: &[(&str, std::ffi::OsString)],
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
    for (key, value) in envs {
        command.env(key, value);
    }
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
        Ok((Ok(status), stdout, stderr)) => Ok(Captured {
            stdout,
            stderr,
            exit_code: status.code(),
            timed_out: false,
        }),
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

pub fn capture_argv_blocking<S>(
    binary: &Path,
    args: &[S],
    patience: Duration,
    limit: usize,
) -> Result<Captured, AppError>
where
    S: AsRef<OsStr>,
{
    use std::os::unix::process::CommandExt;
    use std::process::{Command as BlockingCommand, Stdio as BlockingStdio};
    use std::sync::mpsc;
    use std::thread;

    let mut command = BlockingCommand::new(binary);
    command
        .args(args)
        .stdin(BlockingStdio::null())
        .stdout(BlockingStdio::piped())
        .stderr(BlockingStdio::piped())
        .process_group(0)
        .env_clear()
        .env("PATH", TRUSTED_PATH)
        .env("LC_ALL", "C.UTF-8")
        .env("TERM", "dumb");
    if let Some(home) = std::env::var_os("HOME").filter(|home| Path::new(home).is_absolute()) {
        command.env("HOME", home);
    }
    let mut child = command
        .spawn()
        .map_err(|error| AppError::new(format!("failed to run {}: {error}", binary.display())))?;
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::new("stdout pipe is unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::new("stderr pipe is unavailable"))?;
    let stdout_reader = thread::spawn(move || read_capped_blocking(stdout, limit));
    let stderr_reader = thread::spawn(move || read_capped_blocking(stderr, limit));
    let (sender, receiver) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let status = child.wait();
        let _ = sender.send(status);
    });
    match receiver.recv_timeout(patience) {
        Ok(Ok(status)) => {
            let stdout = stdout_reader.join().unwrap_or_default();
            let stderr = stderr_reader.join().unwrap_or_default();
            let _ = waiter.join();
            Ok(Captured {
                stdout,
                stderr,
                exit_code: status.code(),
                timed_out: false,
            })
        }
        Ok(Err(error)) => {
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            let _ = waiter.join();
            Err(AppError::new(format!(
                "failed to wait for {}: {error}",
                binary.display()
            )))
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let _ = signal_process(pid, Signal::SIGKILL);
            let _ = signal_group(pid, Signal::SIGKILL);
            let _ = waiter.join();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            Err(AppError::new(format!(
                "{} did not finish within {} ms",
                binary.display(),
                patience.as_millis()
            )))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = waiter.join();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            Err(AppError::new(format!(
                "failed to wait for {}: process channel closed",
                binary.display()
            )))
        }
    }
}

pub fn capture_argv_blocking_graceful<S>(
    binary: &Path,
    args: &[S],
    patience: Duration,
    grace: Duration,
    limit: usize,
) -> Result<Captured, AppError>
where
    S: AsRef<OsStr>,
{
    use std::os::unix::process::CommandExt;
    use std::process::{Command as BlockingCommand, Stdio as BlockingStdio};
    use std::sync::mpsc;
    use std::thread;

    let mut command = BlockingCommand::new(binary);
    command
        .args(args)
        .stdin(BlockingStdio::null())
        .stdout(BlockingStdio::piped())
        .stderr(BlockingStdio::piped())
        .process_group(0)
        .env_clear()
        .env("PATH", TRUSTED_PATH)
        .env("LC_ALL", "C.UTF-8")
        .env("TERM", "dumb");
    if let Some(home) = std::env::var_os("HOME").filter(|home| Path::new(home).is_absolute()) {
        command.env("HOME", home);
    }
    let mut child = command
        .spawn()
        .map_err(|error| AppError::new(format!("failed to run {}: {error}", binary.display())))?;
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::new("stdout pipe is unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::new("stderr pipe is unavailable"))?;
    let stdout_reader = thread::spawn(move || read_capped_blocking(stdout, limit));
    let stderr_reader = thread::spawn(move || read_capped_blocking(stderr, limit));
    let (sender, receiver) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let status = child.wait();
        let _ = sender.send(status);
    });
    let mut exit_code = None;
    let mut timed_out = false;
    let mut wait_error = None;
    match receiver.recv_timeout(patience) {
        Ok(Ok(status)) => exit_code = status.code(),
        Ok(Err(error)) => wait_error = Some(error.to_string()),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            timed_out = true;
            let _ = signal_process(pid, Signal::SIGINT);
            let _ = signal_group(pid, Signal::SIGINT);
            match receiver.recv_timeout(grace) {
                Ok(Ok(status)) => exit_code = status.code(),
                Ok(Err(error)) => wait_error = Some(error.to_string()),
                Err(_) => {
                    let _ = signal_process(pid, Signal::SIGKILL);
                    let _ = signal_group(pid, Signal::SIGKILL);
                    if let Ok(Ok(status)) = receiver.recv_timeout(grace) {
                        exit_code = status.code();
                    }
                }
            }
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            wait_error = Some("process channel closed".to_string());
        }
    }
    let _ = waiter.join();
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    if let Some(error) = wait_error {
        return Err(AppError::new(format!(
            "failed to wait for {}: {error}",
            binary.display()
        )));
    }
    Ok(Captured {
        stdout,
        stderr,
        exit_code,
        timed_out,
    })
}

pub fn capture_argv_blocking_with_input<S>(
    binary: &Path,
    args: &[S],
    input: &[u8],
    patience: Duration,
    limit: usize,
) -> Result<Captured, AppError>
where
    S: AsRef<OsStr>,
{
    use std::io::Write as _;
    use std::os::unix::process::CommandExt;
    use std::process::{Command as BlockingCommand, Stdio as BlockingStdio};
    use std::sync::mpsc;
    use std::thread;

    let mut command = BlockingCommand::new(binary);
    command
        .args(args)
        .stdin(BlockingStdio::piped())
        .stdout(BlockingStdio::piped())
        .stderr(BlockingStdio::piped())
        .process_group(0)
        .env_clear()
        .env("PATH", TRUSTED_PATH)
        .env("LC_ALL", "C.UTF-8")
        .env("TERM", "dumb");
    if let Some(home) = std::env::var_os("HOME").filter(|home| Path::new(home).is_absolute()) {
        command.env("HOME", home);
    }
    let mut child = command
        .spawn()
        .map_err(|error| AppError::new(format!("failed to run {}: {error}", binary.display())))?;
    let pid = child.id();
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::new("stdin pipe is unavailable"))?;
    let input = input.to_vec();
    let stdin_writer = thread::spawn(move || {
        let _ = stdin.write_all(&input);
        let _ = stdin.flush();
    });
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::new("stdout pipe is unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::new("stderr pipe is unavailable"))?;
    let stdout_reader = thread::spawn(move || read_capped_blocking(stdout, limit));
    let stderr_reader = thread::spawn(move || read_capped_blocking(stderr, limit));
    let (sender, receiver) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let status = child.wait();
        let _ = sender.send(status);
    });
    let mut exit_code = None;
    let mut timed_out = false;
    let mut wait_error = None;
    match receiver.recv_timeout(patience) {
        Ok(Ok(status)) => exit_code = status.code(),
        Ok(Err(error)) => wait_error = Some(error.to_string()),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            timed_out = true;
            let _ = signal_process(pid, Signal::SIGTERM);
            let _ = signal_group(pid, Signal::SIGTERM);
            match receiver.recv_timeout(Duration::from_millis(500)) {
                Ok(Ok(status)) => exit_code = status.code(),
                Ok(Err(error)) => wait_error = Some(error.to_string()),
                Err(_) => {
                    let _ = signal_process(pid, Signal::SIGKILL);
                    let _ = signal_group(pid, Signal::SIGKILL);
                    if let Ok(Ok(status)) = receiver.recv_timeout(Duration::from_millis(500)) {
                        exit_code = status.code();
                    }
                }
            }
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            wait_error = Some("process channel closed".to_string());
        }
    }
    let _ = waiter.join();
    let _ = stdin_writer.join();
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    if let Some(error) = wait_error {
        return Err(AppError::new(format!(
            "failed to wait for {}: {error}",
            binary.display()
        )));
    }
    Ok(Captured {
        stdout,
        stderr,
        exit_code,
        timed_out,
    })
}

fn read_capped_blocking<R: std::io::Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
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

    #[test]
    fn blocking_capture_reads_output_and_times_out() {
        let env = which::which("env").expect("env binary");
        let captured =
            capture_argv_blocking(&env, &[] as &[&str], Duration::from_secs(5), 64 * 1024)
                .expect("capture env");
        let text = String::from_utf8_lossy(&captured.stdout);
        assert!(text.lines().any(|line| line == "LC_ALL=C.UTF-8"));
        let python = which::which("python3").expect("python");
        let started = std::time::Instant::now();
        let error = capture_argv_blocking(
            &python,
            &["-c", "import time; time.sleep(10)"],
            Duration::from_millis(150),
            1024,
        )
        .expect_err("timeout");
        assert!(
            error.message.contains("did not finish"),
            "{}",
            error.message
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn capture_with_env_passes_the_wire_runtime_directory_after_scrubbing() {
        let env = which::which("env").expect("env binary");
        let captured = capture_argv_with_env(
            &env,
            &[] as &[&str],
            &[(
                "XDG_RUNTIME_DIR",
                std::ffi::OsString::from("/run/user/1000"),
            )],
            Duration::from_secs(5),
            64 * 1024,
        )
        .await
        .expect("capture env");
        let text = String::from_utf8_lossy(&captured.stdout);
        assert!(
            text.lines()
                .any(|line| line == "XDG_RUNTIME_DIR=/run/user/1000")
        );
        assert!(text.lines().any(|line| line == "LC_ALL=C.UTF-8"));
        assert!(!text.lines().any(|line| line.starts_with("LD_PRELOAD=")));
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

    #[test]
    fn blocking_capture_with_input_feeds_stdin_and_caps_output() {
        let python = which::which("python3").expect("python");
        let captured = capture_argv_blocking_with_input(
            &python,
            &[
                "-c",
                "import sys; data = sys.stdin.read(); print(len(data)); print('x' * 5000)",
            ],
            b"abcdef",
            Duration::from_secs(5),
            64,
        )
        .expect("capture");
        let stdout = String::from_utf8_lossy(&captured.stdout);
        assert!(stdout.starts_with("6\n"));
        assert!(captured.stdout.len() <= 64);
        assert_eq!(captured.exit_code, Some(0));
    }
}

//! Daemon-side helper for the `daemon` crate's real lifecycle.
//!
//! This is the process [`daemon::start_daemon`] spawns. It is a thin
//! shell over [`daemon::run_daemon_loop`]: take the single-instance
//! lock, create the ready indicator, poll for the stop indicator,
//! exit cleanly.
//!
//! Usage: `daemon-helper --work-dir <dir>` (the work directory may
//! also come from the `DAEMON_RS_WORK_DIR` environment variable,
//! which `start_daemon` sets).
//!
//! Exit codes: `0` clean stop, `2` usage error, `3` another daemon
//! already holds the lock, `1` any other lifecycle/I-O error.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let mut work_dir: Option<PathBuf> = std::env::var_os(daemon::WORK_DIR_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--work-dir" => match args.next() {
                Some(value) => work_dir = Some(PathBuf::from(value)),
                None => {
                    eprintln!("daemon-helper: --work-dir requires a value");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("daemon-helper: unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }
    let work_dir = match work_dir {
        Some(dir) => dir,
        None => {
            eprintln!(
                "daemon-helper: no work directory (pass --work-dir or set {})",
                daemon::WORK_DIR_ENV
            );
            return ExitCode::from(2);
        }
    };
    match daemon::run_daemon_loop(&work_dir, Duration::from_millis(25)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(daemon::LifecycleError::AlreadyRunning { .. }) => {
            eprintln!("daemon-helper: another daemon already holds the lock");
            ExitCode::from(3)
        }
        Err(err) => {
            eprintln!("daemon-helper: {err}");
            ExitCode::from(1)
        }
    }
}

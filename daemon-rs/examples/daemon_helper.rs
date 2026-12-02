//! Example daemon-side helper: the same watch loop as the
//! `daemon-helper` binary, in example form.
//!
//! Run with: `cargo run --example daemon_helper -- --work-dir <dir>`
//! (or set `DAEMON_RS_WORK_DIR`). It takes the single-instance lock,
//! writes the ready indicator, polls for the stop indicator, and
//! exits cleanly — see [`daemon::run_daemon_loop`].
//!
//! The integration tests use the `daemon-helper` **binary target**
//! (located via `CARGO_BIN_EXE_daemon-helper`) rather than this
//! example, because Cargo only exposes that variable for binaries.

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
                    eprintln!("daemon_helper: --work-dir requires a value");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("daemon_helper: unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }
    let work_dir = match work_dir {
        Some(dir) => dir,
        None => {
            eprintln!(
                "daemon_helper: no work directory (pass --work-dir or set {})",
                daemon::WORK_DIR_ENV
            );
            return ExitCode::from(2);
        }
    };
    match daemon::run_daemon_loop(&work_dir, Duration::from_millis(25)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("daemon_helper: {err}");
            ExitCode::from(1)
        }
    }
}

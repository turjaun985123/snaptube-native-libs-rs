//! End-to-end tests for the real daemon lifecycle (api21 model).
//!
//! These spawn the crate's `daemon-helper` binary target, located
//! with `CARGO_BIN_EXE_daemon-helper` (Cargo sets that variable for
//! integration tests of the package that builds the binary).
//! Synchronisation is always polling with generous deadlines — never
//! a fixed sleep as the only synchronisation.
//!
//! Run by CI (`cargo test`); not run locally per the project's
//! CI-only verification rule.

use daemon::{
    daemon_status, start_daemon, stop_daemon, DaemonConfig, DaemonStatus, LifecycleError,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn unique_work_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "daemon-rs-lifecycle-{}-{}-{}",
        tag,
        std::process::id(),
        n
    ))
}

fn helper_config(work_dir: PathBuf) -> DaemonConfig {
    DaemonConfig::new(
        work_dir,
        PathBuf::from(env!("CARGO_BIN_EXE_daemon-helper")),
    )
    .with_timeouts(Duration::from_secs(15), Duration::from_secs(15))
}

/// Poll `condition` every 25 ms until it holds or `timeout` elapses.
fn wait_for(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return condition();
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn full_lifecycle_start_refuse_second_stop() {
    let work_dir = unique_work_dir("full");
    let config = helper_config(work_dir.clone());

    // Nothing started yet.
    assert_eq!(daemon_status(&config).unwrap(), DaemonStatus::Stopped);

    // Start: handshake completes, indicator exists, status is Running.
    let mut handle = start_daemon(&config).expect("first start must succeed");
    assert!(config.ready_path().exists(), "ready indicator must exist");
    assert!(config.lock_path().exists(), "lock file must exist");
    assert!(handle.child_id() > 0);
    assert!(wait_for(Duration::from_secs(10), || {
        matches!(daemon_status(&config), Ok(DaemonStatus::Running))
    }));
    assert!(handle.is_running().unwrap());

    // Single instance: a second start for the same work dir is refused.
    match start_daemon(&config) {
        Err(LifecycleError::AlreadyRunning { .. }) => {}
        Err(other) => panic!("second start refused with wrong error: {other}"),
        Ok(_) => panic!("second start must be refused (single instance)"),
    }
    // The original daemon is undisturbed by the refused start.
    assert!(handle.is_running().unwrap());

    // Graceful stop: the daemon exits by itself, status flips to Stopped.
    handle.stop().expect("graceful stop must succeed");
    assert!(wait_for(Duration::from_secs(10), || !matches!(
        handle.is_running(),
        Ok(true)
    )));
    assert!(wait_for(Duration::from_secs(10), || {
        matches!(daemon_status(&config), Ok(DaemonStatus::Stopped))
    }));
    assert!(
        !config.ready_path().exists(),
        "daemon must remove its ready indicator on exit"
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn stop_daemon_is_idempotent_and_status_starts_stopped() {
    let work_dir = unique_work_dir("idle");
    let config = helper_config(work_dir.clone());

    assert_eq!(daemon_status(&config).unwrap(), DaemonStatus::Stopped);
    // Stopping a daemon that was never started is a no-op success.
    stop_daemon(&config).expect("stop of a stopped daemon must succeed");
    assert_eq!(daemon_status(&config).unwrap(), DaemonStatus::Stopped);

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn detached_daemon_stops_via_stop_file() {
    // A daemon whose handle is dropped keeps running (by design);
    // the free-function stop path must still shut it down cleanly.
    let work_dir = unique_work_dir("detached");
    let config = helper_config(work_dir.clone());

    let handle = start_daemon(&config).expect("start must succeed");
    assert!(wait_for(Duration::from_secs(10), || {
        matches!(daemon_status(&config), Ok(DaemonStatus::Running))
    }));
    drop(handle);

    stop_daemon(&config).expect("detached stop must succeed");
    assert_eq!(daemon_status(&config).unwrap(), DaemonStatus::Stopped);

    let _ = std::fs::remove_dir_all(&work_dir);
}

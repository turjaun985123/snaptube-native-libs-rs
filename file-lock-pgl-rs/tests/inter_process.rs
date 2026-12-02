//! Behavioural tests for the inter-process whole-file lock
//! ([`InterProcessFileLock`]), built on std's flock-style file
//! locking (Rust 1.89+).
//!
//! Written for CI (GitHub Actions); not executed locally during the
//! write-only pass. Zero external dependencies: unique temp files
//! are made by hand.
//!
//! No child processes are needed: flock-style locks are associated
//! with the *open file description*, so two independent opens of
//! the same file are two separate lock owners that conflict with
//! each other, even inside one process. Every test therefore opens
//! the file twice (or more) and locks through separate handles.

use file_lock_pgl::InterProcessFileLock;
use std::fs::TryLockError;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::Duration;

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn temp_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "file_lock_pgl_rs_ip_{}_{}_{}.lock",
        std::process::id(),
        tag,
        n
    ));
    let _ = std::fs::remove_file(&p);
    p
}

fn cleanup(p: &PathBuf) {
    let _ = std::fs::remove_file(p);
}

#[test]
fn open_creates_the_file() {
    let p = temp_path("create");
    assert!(!p.exists());
    let lock = InterProcessFileLock::open(&p).expect("open");
    assert!(p.exists());
    drop(lock);
    cleanup(&p);
}

#[test]
fn second_try_lock_fails_while_first_guard_held_and_succeeds_after_drop() {
    let p = temp_path("try");
    // Two separate opens: separate open file descriptions, hence
    // separate lock owners under flock semantics.
    let a = InterProcessFileLock::open(&p).expect("a");
    let b = InterProcessFileLock::open(&p).expect("b");

    let guard = a.try_lock_exclusive().expect("first try_lock must succeed");
    match b.try_lock_exclusive() {
        Err(TryLockError::WouldBlock) => {}
        Err(TryLockError::Error(e)) => panic!("unexpected lock error: {e}"),
        Ok(_) => panic!("second try_lock succeeded while the first guard was held"),
    }

    drop(guard);
    let guard_b = b
        .try_lock_exclusive()
        .expect("try_lock must succeed after the first guard is dropped");
    drop(guard_b);
    cleanup(&p);
}

#[test]
fn explicit_unlock_releases_the_lock() {
    let p = temp_path("unlock");
    let a = InterProcessFileLock::open(&p).expect("a");
    let b = InterProcessFileLock::open(&p).expect("b");

    let guard = a.lock_exclusive().expect("lock_exclusive");
    assert!(matches!(
        b.try_lock_exclusive(),
        Err(TryLockError::WouldBlock)
    ));
    guard.unlock().expect("explicit unlock");
    let guard_b = b.try_lock_exclusive().expect("try_lock after unlock");
    drop(guard_b);
    cleanup(&p);
}

#[test]
fn shared_locks_coexist() {
    let p = temp_path("shared");
    let a = InterProcessFileLock::open(&p).expect("a");
    let b = InterProcessFileLock::open(&p).expect("b");
    let c = InterProcessFileLock::open(&p).expect("c");

    // Both the non-blocking and the blocking shared variants must
    // be able to coexist on separate opens.
    let ga = a.try_lock_shared().expect("first shared lock");
    let gb = b.lock_shared().expect("second shared lock must coexist");

    // While any shared lock is held, an exclusive attempt through a
    // third open must be refused.
    assert!(matches!(
        c.try_lock_exclusive(),
        Err(TryLockError::WouldBlock)
    ));

    drop(ga);
    drop(gb);
    let gc = c
        .try_lock_exclusive()
        .expect("exclusive lock after all shared guards dropped");
    drop(gc);
    cleanup(&p);
}

#[test]
fn exclusive_lock_blocks_shared_and_exclusive() {
    let p = temp_path("exclusive");
    let a = InterProcessFileLock::open(&p).expect("a");
    let b = InterProcessFileLock::open(&p).expect("b");

    let guard = a.try_lock_exclusive().expect("exclusive lock");
    assert!(
        matches!(
            b.try_lock_shared(),
            Err(TryLockError::WouldBlock)
        ),
        "shared try-lock must be refused while an exclusive lock is held"
    );
    assert!(matches!(
        b.try_lock_exclusive(),
        Err(TryLockError::WouldBlock)
    ));

    drop(guard);
    let gb = b
        .try_lock_shared()
        .expect("shared lock must succeed after the exclusive guard is dropped");
    drop(gb);
    cleanup(&p);
}

#[test]
fn blocking_exclusive_lock_waits_for_guard_drop() {
    let p = temp_path("blocking");
    let a = InterProcessFileLock::open(&p).expect("a");
    let guard = a.lock_exclusive().expect("lock_exclusive");

    let (tx, rx) = mpsc::channel::<()>();
    let p2 = p.clone();
    let worker = std::thread::spawn(move || {
        // A separate open inside the worker: a separate lock owner,
        // so the blocking call must wait for the main guard.
        let b = InterProcessFileLock::open(&p2).expect("b");
        let gb = b.lock_exclusive().expect("blocking lock_exclusive");
        tx.send(()).expect("signal");
        drop(gb);
    });

    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "blocking lock acquired while another guard was still held"
    );
    drop(guard);
    rx.recv_timeout(Duration::from_secs(10))
        .expect("blocking lock never acquired after the guard was dropped");
    worker.join().expect("worker panicked");
    cleanup(&p);
}

#[test]
fn different_files_do_not_conflict() {
    let p = temp_path("file_a");
    let q = temp_path("file_b");
    let a = InterProcessFileLock::open(&p).expect("a");
    let b = InterProcessFileLock::open(&q).expect("b");
    let ga = a.try_lock_exclusive().expect("lock on first file");
    let gb = b
        .try_lock_exclusive()
        .expect("lock on a different file must not conflict");
    drop(ga);
    drop(gb);
    cleanup(&p);
    cleanup(&q);
}

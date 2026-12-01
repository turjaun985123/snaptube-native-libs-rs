//! Behavioural tests for the recovered `libfile_lock_pgl.so`
//! semantics, against this crate's documented in-process lock model.
//!
//! Written for CI (GitHub Actions); not executed locally during the
//! write-only RE/port pass. Zero external dependencies: unique temp
//! files are made by hand.

use file_lock_pgl::FileLock;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::Duration;

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn temp_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "file_lock_pgl_rs_{}_{}_{}.lock",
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
fn get_fd_creates_the_file() {
    let p = temp_path("create");
    assert!(!p.exists());
    let lock = FileLock::get_fd(&p).expect("get_fd");
    assert!(p.exists());
    lock.release();
    cleanup(&p);
}

#[test]
fn try_lock_succeeds_when_free_and_blocks_second_handle() {
    let p = temp_path("try");
    let a = FileLock::get_fd(&p).expect("a");
    let b = FileLock::get_fd(&p).expect("b");
    assert!(a.try_lock());
    // POSIX write lock held by another open file description:
    // a second handle's non-blocking attempt must fail.
    assert!(!b.try_lock());
    a.unlock_file();
    assert!(b.try_lock());
    b.release();
    a.release();
    cleanup(&p);
}

#[test]
fn lock_file_then_unlock_releases_for_others() {
    let p = temp_path("whole");
    let a = FileLock::get_fd(&p).expect("a");
    let b = FileLock::get_fd(&p).expect("b");
    a.lock_file();
    assert!(a.holds_any_lock());
    assert!(!b.try_lock());
    a.unlock_file();
    assert!(!a.holds_any_lock());
    assert!(b.try_lock());
    b.release();
    a.release();
    cleanup(&p);
}

#[test]
fn segment_locks_on_disjoint_bytes_do_not_conflict() {
    let p = temp_path("segments");
    let a = FileLock::get_fd(&p).expect("a");
    let b = FileLock::get_fd(&p).expect("b");
    // nLockFileSegment locks exactly 1 byte at the given offset.
    a.lock_file_segment(10);
    assert!(b.try_lock_range(11, 1), "neighbouring byte must be free");
    assert!(!b.try_lock_range(10, 1), "same byte must conflict");
    assert!(!b.try_lock_range(9, 2), "range covering byte 10 must conflict");
    assert!(!b.try_lock(), "whole-file try-lock must conflict with a held segment");
    a.unlock_file();
    assert!(b.try_lock_range(10, 1));
    b.release();
    a.release();
    cleanup(&p);
}

#[test]
fn same_handle_can_relock_its_own_ranges() {
    // POSIX record locks never self-conflict for the same owner.
    let p = temp_path("self");
    let a = FileLock::get_fd(&p).expect("a");
    assert!(a.try_lock());
    assert!(a.try_lock_range(0, 0));
    a.lock_file_segment(0);
    a.release();
    cleanup(&p);
}

#[test]
fn release_frees_the_lock_for_other_handles() {
    let p = temp_path("release");
    let a = FileLock::get_fd(&p).expect("a");
    let b = FileLock::get_fd(&p).expect("b");
    assert!(a.try_lock());
    assert!(!b.try_lock());
    a.release(); // close(fd) drops the locks, as in POSIX
    assert!(b.try_lock());
    b.release();
    cleanup(&p);
}

#[test]
fn blocking_lock_waits_until_unlock() {
    let p = temp_path("blocking");
    let a = FileLock::get_fd(&p).expect("a");
    a.lock_file();

    let (tx, rx) = mpsc::channel::<()>();
    let p2 = p.clone();
    let worker = std::thread::spawn(move || {
        let b = FileLock::get_fd(&p2).expect("b");
        b.lock_file(); // F_SETLKW analogue: must wait for a's unlock
        tx.send(()).expect("signal");
        b.release();
    });

    // While a holds the lock the worker must not get through.
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "blocking lock acquired while the file was still locked"
    );
    a.unlock_file();
    rx.recv_timeout(Duration::from_secs(10))
        .expect("blocking lock never acquired after unlock");
    worker.join().expect("worker panicked");
    a.release();
    cleanup(&p);
}

#[test]
fn different_files_do_not_conflict() {
    let p = temp_path("file_a");
    let q = temp_path("file_b");
    let a = FileLock::get_fd(&p).expect("a");
    let b = FileLock::get_fd(&q).expect("b");
    assert!(a.try_lock());
    assert!(b.try_lock());
    a.release();
    b.release();
    cleanup(&p);
    cleanup(&q);
}

//! Pure-Rust port of ByteDance Pangle's `libfile_lock_pgl.so` — the
//! tiny GeckoX file-lock library reverse-engineered from the SnapTube
//! APK (see `README.md` for the full RE notes).
//!
//! The original, `com.bykv.vk.openvk.preload.geckox.utils.FileLock`,
//! is a thin JNI wrapper over POSIX `fcntl` record locks
//! (`struct flock`, `F_SETLK` / `F_SETLKW`) — **not** `flock(2)`:
//!
//! | native | fcntl cmd | `l_type` | range | on failure |
//! |---|---|---|---|---|
//! | `nLockFile(fd)` | `F_SETLKW` (blocking) | `F_WRLCK` | whole file | log + throw `RuntimeException(strerror)` |
//! | `nUnlockFile(fd)` | `F_SETLK` | `F_UNLCK` | whole file | log + throw `RuntimeException(strerror)` |
//! | `nTryLock(fd)` | `F_SETLK` | `F_WRLCK` | whole file | returns `false` (no throw) |
//! | `nLockFileSegment(fd, start)` | `F_SETLKW` (blocking) | `F_WRLCK` | 1 byte at `start` | log + throw |
//! | `nGetFD(path)` | — (`open(path, O_RDWR\|O_CREAT\|O_CLOEXEC, 0666)`) | | | throw, return −1 |
//! | `nRelease(fd)` | — (`close(fd)`) | | | throw on close failure |
//!
//! # The lock model in this port
//!
//! Safe std Rust exposes no `fcntl` (in particular no byte-range
//! record locks), and this crate forbids `unsafe`, so the POSIX
//! locks behind [`FileLock`] are *modelled* with a process-wide
//! registry:
//!
//! * A static table maps each locked file (keyed by canonical path)
//!   to the byte ranges held, each tagged with an owner id unique to
//!   one [`FileLock`] handle.
//! * Write locks conflict exactly like POSIX `F_WRLCK` record locks:
//!   a range conflicts iff it overlaps a range owned by a *different*
//!   handle. A length of 0 means "from `start` to EOF, however large
//!   the file grows", as in POSIX.
//! * Blocking operations wait on a condition variable until the
//!   conflicting ranges are released (the `F_SETLKW` analogue);
//!   `try_lock` checks once (the `F_SETLK` analogue).
//!
//! **The gap, precisely:** the registry only coordinates handles
//! created through this crate *in this process*. The original's
//! kernel locks coordinate between processes and against any other
//! `fcntl`/`flock` user of the file; this model cannot see or block
//! those. Within one process using this crate, the observable
//! lock/unlock/try-lock/segment semantics match the original. See
//! README "Port scope / limits".
//!
//! # The inter-process path: [`InterProcessFileLock`]
//!
//! Since Rust 1.89, std exposes flock-style file locking
//! (`File::lock` / `try_lock` / `lock_shared` / `try_lock_shared` /
//! `unlock`), so whole-file locking no longer has to be modelled:
//! [`InterProcessFileLock`] wraps those calls in an RAII guard and
//! gives real inter-process exclusion for the whole file. It is a
//! *different mechanism* from the original's `fcntl` record locks,
//! not a reproduction of them: flock-style locks are whole-file
//! only (no byte ranges — `nLockFileSegment` and the `lock_range`
//! extensions have no inter-process counterpart and stay
//! model-only), are associated with the open file description
//! rather than the process, and on Linux do not interact with
//! `fcntl` locks at all. README §4.1 gives the full mapping and the
//! semantic differences.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

/// One held byte range. `len == 0` means unbounded (to EOF), exactly
/// the POSIX `struct flock` convention the original uses for its
/// whole-file locks (`l_start = 0, l_len = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Segment {
    owner: u64,
    start: u64,
    len: u64,
}

impl Segment {
    /// Exclusive end of the range (`u64::MAX` when unbounded).
    fn end(&self) -> u64 {
        if self.len == 0 {
            u64::MAX
        } else {
            self.start.saturating_add(self.len)
        }
    }

    fn overlaps(&self, start: u64, len: u64) -> bool {
        let other_end = if len == 0 {
            u64::MAX
        } else {
            start.saturating_add(len)
        };
        start < self.end() && self.start < other_end
    }
}

/// Process-wide lock table: canonical path -> held segments.
struct LockTable {
    state: Mutex<HashMap<PathBuf, Vec<Segment>>>,
    released: Condvar,
}

fn table() -> &'static LockTable {
    static TABLE: OnceLock<LockTable> = OnceLock::new();
    TABLE.get_or_init(|| LockTable {
        state: Mutex::new(HashMap::new()),
        released: Condvar::new(),
    })
}

static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

/// A handle to a file opened for locking — the port of the GeckoX
/// `FileLock` class. Create one with [`FileLock::get_fd`] (the
/// `nGetFD` analogue), lock/unlock it with the methods below, and
/// finish with [`FileLock::release`] (the `nRelease` analogue: the
/// handle is closed and all its locks are dropped — which is also
/// what POSIX does when an fd holding record locks is closed).
pub struct FileLock {
    file: File,
    key: PathBuf,
    owner: u64,
}

impl FileLock {
    /// `nGetFD(String path) -> int`: `open(path, O_RDWR | O_CREAT |
    /// O_CLOEXEC, 0666)` and return the descriptor. The original
    /// returns the raw fd and throws `RuntimeException` (returning
    /// −1) on failure; this port returns the owning handle and an
    /// `io::Error`.
    pub fn get_fd(path: impl AsRef<Path>) -> io::Result<FileLock> {
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        // Key the registry by canonical path so two handles opened
        // through different relative spellings of the same file still
        // conflict, as they would on the same inode. Fall back to the
        // path as given if canonicalisation fails.
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Ok(FileLock {
            file,
            key,
            owner: NEXT_OWNER.fetch_add(1, Ordering::SeqCst),
        })
    }

    /// The underlying open file (the descriptor `nGetFD` produced).
    pub fn as_file(&self) -> &File {
        &self.file
    }

    /// Can `owner` take `start..start+len` (write) right now?
    fn can_lock(state: &HashMap<PathBuf, Vec<Segment>>, key: &Path, owner: u64, start: u64, len: u64) -> bool {
        match state.get(key) {
            None => true,
            Some(segs) => segs
                .iter()
                .all(|s| s.owner == owner || !s.overlaps(start, len)),
        }
    }

    fn lock_range_blocking(&self, start: u64, len: u64) {
        let t = table();
        let mut state = t.state.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if Self::can_lock(&state, &self.key, self.owner, start, len) {
                state.entry(self.key.clone()).or_default().push(Segment {
                    owner: self.owner,
                    start,
                    len,
                });
                return;
            }
            state = t.released.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn try_lock_range_impl(&self, start: u64, len: u64) -> bool {
        let t = table();
        let mut state = t.state.lock().unwrap_or_else(|p| p.into_inner());
        if Self::can_lock(&state, &self.key, self.owner, start, len) {
            state.entry(self.key.clone()).or_default().push(Segment {
                owner: self.owner,
                start,
                len,
            });
            true
        } else {
            false
        }
    }

    fn drop_owner_segments(&self) {
        let t = table();
        let mut state = t.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(segs) = state.get_mut(&self.key) {
            segs.retain(|s| s.owner != self.owner);
            if segs.is_empty() {
                state.remove(&self.key);
            }
        }
        t.released.notify_all();
    }

    /// `nLockFile(int fd)`: blocking whole-file write lock
    /// (`F_SETLKW`, `F_WRLCK`, start 0, len 0). Infallible in this
    /// model — the original only fails (and throws) on kernel errors
    /// such as a bad fd, which an owned handle cannot have.
    pub fn lock_file(&self) {
        self.lock_range_blocking(0, 0);
    }

    /// `nUnlockFile(int fd)`: unlock the whole file (`F_SETLK`,
    /// `F_UNLCK`, start 0, len 0). POSIX unlock of the full range
    /// releases every lock this handle holds on the file, and this
    /// port does the same.
    pub fn unlock_file(&self) {
        self.drop_owner_segments();
    }

    /// `nTryLock(int fd) -> boolean`: non-blocking whole-file write
    /// lock (`F_SETLK`). Returns `false` on contention, exactly like
    /// the original, which converts the `fcntl` result to a boolean
    /// (`(~ret) >> 31`) and never throws here.
    pub fn try_lock(&self) -> bool {
        self.try_lock_range_impl(0, 0)
    }

    /// `nLockFileSegment(int fd, int start)`: blocking write lock of
    /// exactly **one byte** at `start` (`F_SETLKW`, `F_WRLCK`,
    /// `l_start = start`, `l_len = 1`) — the recovered native code
    /// sign-extends the 32-bit `start` argument and hard-codes the
    /// length to 1. Negative Java `int` values sign-extend to huge
    /// offsets; this port takes the already-extended `u64` offset.
    pub fn lock_file_segment(&self, start: u64) {
        self.lock_range_blocking(start, 1);
    }

    /// Extension beyond the original (which has no segment-unlock or
    /// segment-try-lock natives): blocking write lock of an arbitrary
    /// byte range. `len == 0` means "to EOF", as in POSIX.
    pub fn lock_range(&self, start: u64, len: u64) {
        self.lock_range_blocking(start, len);
    }

    /// Extension beyond the original: non-blocking write lock of an
    /// arbitrary byte range; `false` on contention.
    pub fn try_lock_range(&self, start: u64, len: u64) -> bool {
        self.try_lock_range_impl(start, len)
    }

    /// Whether this handle currently holds any lock on its file.
    pub fn holds_any_lock(&self) -> bool {
        let t = table();
        let state = t.state.lock().unwrap_or_else(|p| p.into_inner());
        state
            .get(&self.key)
            .is_some_and(|segs| segs.iter().any(|s| s.owner == self.owner))
    }

    /// `nRelease(int fd)`: `close(fd)`. Consuming: all of this
    /// handle's locks are released (POSIX drops a process's record
    /// locks on a file when any fd for it closes; the original's
    /// single-fd design makes the two coincide) and the file is
    /// closed by dropping it. The original throws `RuntimeException`
    /// if `close` fails; a std drop-close cannot report errors, so
    /// this port's release is infallible — see README.
    pub fn release(self) {
        self.drop_owner_segments();
        // self.file is dropped here, closing the descriptor.
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Dropping a handle without release() must not leak its
        // registry entries, mirroring the kernel dropping the locks
        // when the fd goes away.
        self.drop_owner_segments();
    }
}

/// An open file that can be locked **between processes**, using the
/// flock-style whole-file locks std gained in Rust 1.89
/// (`File::lock` and friends — `flock(2)` on Unix, `LockFileEx` on
/// Windows). This is the inter-process counterpart of [`FileLock`]:
/// where `FileLock` *models* the original library's `fcntl` record
/// locks inside one process, this type takes real kernel locks that
/// exclude any other process (or independently opened handle) using
/// the same mechanism.
///
/// Semantics that differ from the original's `fcntl` locks — see
/// README §4.1 for the full discussion:
///
/// * **Whole file only.** There are no byte ranges, so
///   `nLockFileSegment` (and the `lock_range` extensions on
///   [`FileLock`]) cannot be expressed here.
/// * **Per open file description, not per process.** Two separate
///   opens of the same file — even in the same process — are
///   separate lock owners and conflict with each other; duplicated
///   descriptors (`dup`, `fork`, `File::try_clone`) share one owner.
/// * **Close-release.** The lock is released when *every*
///   descriptor referring to the open file description is closed,
///   or on explicit unlock — unlike `fcntl`, where closing *any*
///   descriptor a process holds for the file drops all of that
///   process's locks on it.
/// * **No interaction with `fcntl` locks on Linux.** A process
///   holding the original library's `fcntl` whole-file lock does
///   not exclude this lock, and vice versa; the mapping in README
///   §4.1 is a functional equivalence among flock-style users, not
///   wire-compatibility with the native library.
///
/// Locks are advisory: they only constrain other lock users, never
/// plain readers/writers. Hold at most one guard per handle at a
/// time — re-locking a handle (or a clone of it) that already holds
/// a lock is platform-dependent per the std documentation,
/// including possible deadlock on the blocking calls.
#[derive(Debug)]
pub struct InterProcessFileLock {
    file: File,
}

impl InterProcessFileLock {
    /// Open `path` for inter-process locking, with the same flags
    /// as the original's `nGetFD`: read/write, create if missing
    /// (`O_RDWR | O_CREAT`, mode 0666 before umask). No lock is
    /// taken yet.
    pub fn open(path: impl AsRef<Path>) -> io::Result<InterProcessFileLock> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        Ok(InterProcessFileLock { file })
    }

    /// Wrap an already-open file. The file should have been opened
    /// by a fresh `open` (not `try_clone` of a handle that may
    /// already be locked), so that it is its own lock owner.
    pub fn from_file(file: File) -> InterProcessFileLock {
        InterProcessFileLock { file }
    }

    /// The underlying open file.
    pub fn as_file(&self) -> &File {
        &self.file
    }

    /// Blocking exclusive (write) whole-file lock — the
    /// inter-process analogue of `nLockFile` (`File::lock`,
    /// `flock LOCK_EX`). Waits until any conflicting lock held
    /// through another open file description is released.
    pub fn lock_exclusive(&self) -> io::Result<InterProcessLockGuard<'_>> {
        self.file.lock()?;
        Ok(InterProcessLockGuard { file: Some(&self.file) })
    }

    /// Blocking shared (read) whole-file lock (`File::lock_shared`,
    /// `flock LOCK_SH`). Shared locks coexist with other shared
    /// locks but wait for, and exclude, exclusive locks. The
    /// original library has no shared lock (it only ever requests
    /// `F_WRLCK`); this is an extension std makes natural.
    pub fn lock_shared(&self) -> io::Result<InterProcessLockGuard<'_>> {
        self.file.lock_shared()?;
        Ok(InterProcessLockGuard { file: Some(&self.file) })
    }

    /// Non-blocking exclusive whole-file lock — the inter-process
    /// analogue of `nTryLock` (`File::try_lock`, `flock
    /// LOCK_EX | LOCK_NB`). Unlike the native, which folds every
    /// failure into `false`, this distinguishes contention
    /// ([`TryLockError::WouldBlock`]) from real errors
    /// ([`TryLockError::Error`]).
    pub fn try_lock_exclusive(&self) -> Result<InterProcessLockGuard<'_>, TryLockError> {
        self.file.try_lock()?;
        Ok(InterProcessLockGuard { file: Some(&self.file) })
    }

    /// Non-blocking shared whole-file lock
    /// (`File::try_lock_shared`, `flock LOCK_SH | LOCK_NB`);
    /// [`TryLockError::WouldBlock`] if an exclusive lock is held
    /// through another open file description.
    pub fn try_lock_shared(&self) -> Result<InterProcessLockGuard<'_>, TryLockError> {
        self.file.try_lock_shared()?;
        Ok(InterProcessLockGuard { file: Some(&self.file) })
    }
}

/// RAII guard for a lock taken through [`InterProcessFileLock`].
/// The lock is held for as long as the guard lives: dropping the
/// guard (or calling [`InterProcessLockGuard::unlock`]) releases it
/// with `File::unlock`. If the guard is simply forgotten the lock
/// still ends when the underlying file description is closed, as
/// with any flock-style lock.
#[derive(Debug)]
pub struct InterProcessLockGuard<'a> {
    file: Option<&'a File>,
}

impl InterProcessLockGuard<'_> {
    /// Release the lock now, reporting any error from
    /// `File::unlock`. Consumes the guard; its `Drop` then does
    /// nothing further.
    pub fn unlock(mut self) -> io::Result<()> {
        self.release()
    }

    fn release(&mut self) -> io::Result<()> {
        match self.file.take() {
            Some(file) => file.unlock(),
            None => Ok(()),
        }
    }
}

impl Drop for InterProcessLockGuard<'_> {
    fn drop(&mut self) {
        // A failed unlock during drop has nowhere to go; the lock
        // is in any case released when the file description closes.
        let _ = self.release();
    }
}
